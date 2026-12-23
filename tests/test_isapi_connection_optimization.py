"""Tests for DS-K2604T / Hikvision ISAPI connection optimization:
1. Persistent HTTP/1.1 Keep-Alive pool reuse, limits, and lifespan cleanup
2. Shared DigestAuth nonce, capability cache, preferred major=0, and XML-only AcsWorkStatus cache
3. Per-device priority concurrency gate (max_concurrent=1, interactive > background)
4. Event-driven AlertStream <-> Poller <-> Fast-Poll coordination & deployExceedMax exponential backoff
5. Single-flight coalescing & short-TTL cache for /doors/status (with force=True & invalidation)
6. Anti-flapping Online/Offline hysteresis, fresh-activity probe skip, and immediate 401 circuit breaker
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
import pytest
from sqlalchemy import delete

from app.adapters.device_connection_manager import (
    DEVICE_MAX_CONNECTIONS,
    DEVICE_MAX_KEEPALIVE_CONNECTIONS,
    PRIORITY_BACKGROUND,
    PRIORITY_INTERACTIVE,
    close_all_http_clients,
    device_connection_manager,
)
from app.adapters.hikvision_adapter import HikvisionAdapter
from app.models.access_event import AccessEvent
from app.models.device import Device
from app.models.device_sync_log import DeviceSyncLog
from app.services import alert_stream, backup_service, device_service, poller, sql_server_service
from app.services.alert_stream import (
    FAST_POLL_INTERVAL_SECONDS,
    SLOT_BUSY_RETRY_MAX_SECONDS,
    SLOT_BUSY_RETRY_MIN_SECONDS,
    AlertStreamManager,
)

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


# ============================================================================
# 1. Persistent HTTP Keep-Alive Pool & Clean Shutdown
# ============================================================================

async def test_persistent_http_keepalive_pool_reuse_limits_and_cleanup():
    host = f"192.0.2.{uuid.uuid4().int % 200 + 10}"
    try:
        c1 = device_connection_manager.get_http_client(host, 80, use_https=False)
        c2 = device_connection_manager.get_http_client(host, 80, use_https=False)
        assert c1 is c2
        assert not c1.is_closed
        # Verify conservative embedded MCU pool limits
        pool = getattr(c1._transport, "_pool", None)
        if pool is not None:
            assert pool._max_connections == DEVICE_MAX_CONNECTIONS
            assert pool._max_keepalive_connections == DEVICE_MAX_KEEPALIVE_CONNECTIONS

        # Different host gets its own pooled client
        c_other = device_connection_manager.get_http_client("192.0.2.251", 80, use_https=False)
        assert c_other is not c1

        closed = await close_all_http_clients()
        assert closed >= 2
        assert c1.is_closed
        assert c_other.is_closed
        assert device_connection_manager.get_active_client_count() == 0
    finally:
        await close_all_http_clients()
        device_connection_manager.invalidate_device(host, 80)
        device_connection_manager.invalidate_device("192.0.2.251", 80)


# ============================================================================
# 2. Shared Digest Nonce, Capability Cache, major=0 & XML-only Caching
# ============================================================================

async def test_shared_runtime_caches_caps_nonce_major_and_xml_across_adapters():
    host = f"192.0.2.{uuid.uuid4().int % 180 + 20}"
    device_connection_manager.invalidate_device(host, 80)

    seen_requests: list[tuple[str, str, bool]] = []
    acs_majors: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path_qs = request.url.path + (f"?{request.url.query.decode()}" if request.url.query else "")
        has_auth = "authorization" in {k.lower() for k in request.headers.keys()}
        seen_requests.append((request.method, path_qs, has_auth))
        if not has_auth:
            return httpx.Response(
                401,
                headers={"WWW-Authenticate": 'Digest realm="DS-K2604T", qop="auth", nonce="shared_n1"'},
                text="Unauthorized",
            )
        if request.url.path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 5}}})
        if request.url.path == "/ISAPI/AccessControl/AcsEvent":
            cond = json.loads(request.content.decode("utf-8"))["AcsEventCond"]
            acs_majors.append(int(cond["major"]))
            if int(cond["major"]) == 5:
                return httpx.Response(400, json={"statusCode": 6, "subStatusCode": "badJsonContent"})
            return httpx.Response(
                200,
                json={"AcsEvent": {"responseStatusStrg": "NO MATCH", "numOfMatches": 0, "totalMatches": 0, "InfoList": []}},
            )
        if path_qs == "/ISAPI/AccessControl/AcsWorkStatus?format=json":
            return httpx.Response(400, text="<ResponseStatus><subStatusCode>notSupport</subStatusCode></ResponseStatus>")
        if path_qs == "/ISAPI/AccessControl/AcsWorkStatus":
            return httpx.Response(
                200,
                text="<AcsWorkStatus><doorLockStatus>0</doorLockStatus><doorStatus>4</doorStatus><magneticStatus>0</magneticStatus><cardReaderOnlineStatus>1</cardReaderOnlineStatus></AcsWorkStatus>",
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    dev_dict = {"host": host, "port": 80, "username": "admin", "password": "pw1"}

    try:
        # Adapter #1 populates shared DigestAuth, AcsEvent caps, major=0 fallback, and XML-only AcsWorkStatus
        ad1 = HikvisionAdapter(dev_dict, transport=transport, use_shared_pool=True)
        await ad1.fetch_events_raw(
            start_time=datetime.now(timezone.utc) - timedelta(minutes=5),
            end_time=datetime.now(timezone.utc),
        )
        res_door1 = await ad1.get_door_statuses(door_count=1)
        assert res_door1["ok"] is True
        assert acs_majors == [5, 0]

        # Adapter #2 (simulating a brand-new adapter_for_device() call on the next poll!)
        seen_requests.clear()
        acs_majors.clear()
        ad2 = HikvisionAdapter(dev_dict, transport=transport, use_shared_pool=True)
        await ad2.fetch_events_raw(
            start_time=datetime.now(timezone.utc) - timedelta(minutes=5),
            end_time=datetime.now(timezone.utc),
        )
        res_door2 = await ad2.get_door_statuses(door_count=1)
        assert res_door2["ok"] is True

        # ZERO redundant capabilities calls, ZERO 401 unauthenticated probes, ZERO wasted major=5 or JSON probes!
        assert not any("capabilities" in p for _, p, _ in seen_requests)
        assert all(has_auth for _, _, has_auth in seen_requests)
        assert acs_majors == [0]
        assert not any("format=json" in p and "AcsWorkStatus" in p for _, p, _ in seen_requests)
        # Exactly 1 POST AcsEvent + 1 GET AcsWorkStatus = 2 total HTTP requests!
        assert len(seen_requests) == 2

        # Changing password automatically invalidates shared caches & nonce
        st = device_connection_manager.get_state(host, 80, False)
        assert st.preferred_event_major == 0
        ad3 = HikvisionAdapter(
            {"host": host, "port": 80, "username": "admin", "password": "new_password"},
            transport=transport,
            use_shared_pool=True,
        )
        assert ad3._has_authenticated_ok is False
        assert st.preferred_event_major is None
        assert st.get_cached_cap("event") is None
    finally:
        device_connection_manager.invalidate_device(host, 80)


# ============================================================================
# 3. Per-Device Priority Concurrency Gate
# ============================================================================

async def test_per_device_priority_gate_serializes_and_prioritizes_interactive():
    host = f"192.0.2.{uuid.uuid4().int % 180 + 20}"
    order: list[str] = []
    in_flight = 0
    max_in_flight = 0
    holder_entered = asyncio.Event()
    release_holder = asyncio.Event()

    async def holder():
        nonlocal in_flight, max_in_flight
        async with device_connection_manager.acquire_device_slot(host, 80, priority=PRIORITY_BACKGROUND):
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            order.append("holder")
            holder_entered.set()
            await release_holder.wait()
            in_flight -= 1

    async def bg_waiter(name: str):
        nonlocal in_flight, max_in_flight
        async with device_connection_manager.acquire_device_slot(host, 80, priority=PRIORITY_BACKGROUND):
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            order.append(name)
            await asyncio.sleep(0.01)
            in_flight -= 1

    async def interactive_waiter(name: str):
        nonlocal in_flight, max_in_flight
        async with device_connection_manager.acquire_device_slot(host, 80, priority=PRIORITY_INTERACTIVE):
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            order.append(name)
            await asyncio.sleep(0.01)
            in_flight -= 1

    t_hold = asyncio.create_task(holder())
    await holder_entered.wait()

    t_bg1 = asyncio.create_task(bg_waiter("bg1"))
    t_bg2 = asyncio.create_task(bg_waiter("bg2"))
    await asyncio.sleep(0.01)
    t_ui = asyncio.create_task(interactive_waiter("interactive"))
    await asyncio.sleep(0.01)

    release_holder.set()
    await asyncio.gather(t_hold, t_bg1, t_bg2, t_ui)

    assert max_in_flight == 1
    assert order == ["holder", "interactive", "bg1", "bg2"]


# ============================================================================
# 4. Event-Driven AlertStream <-> Poller <-> Fast-Poll & Backoff
# ============================================================================

async def test_alert_stream_deploy_exceed_max_exponential_backoff():
    """Verify deployExceedMax backs off exponentially (120 -> 240 -> 480 -> 600s) instead of hammering."""
    xml_deploy = (
        b"<ResponseStatus><statusCode>6</statusCode>"
        b"<subStatusCode>deployExceedMax</subStatusCode></ResponseStatus>"
    )
    recorded_waits: list[float] = []

    class FakeBusyResp:
        status_code = 400
        headers = {}

        async def aread(self) -> bytes:
            return xml_deploy

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def stream(self, method: str, url: str, auth=None):
            return FakeBusyResp()

    mgr = AlertStreamManager()
    stop_ev = asyncio.Event()
    dev_info = {
        "id": 910,
        "name": "A.BACKOFF.1",
        "host": "192.0.2.215",
        "port": 80,
        "username": "admin",
        "password": "pw",
        "use_https": False,
    }

    async def fake_wait_for(coro, timeout=None):
        recorded_waits.append(float(timeout or 0.0))
        coro.close()
        if len(recorded_waits) >= 5:
            stop_ev.set()
            return True
        raise asyncio.TimeoutError()

    with patch("app.services.alert_stream.httpx.AsyncClient", FakeClient), patch(
        "app.services.alert_stream.asyncio.wait_for", side_effect=fake_wait_for
    ):
        await mgr._stream_device(dev_info, stop_ev)

    assert recorded_waits == [
        SLOT_BUSY_RETRY_MIN_SECONDS,  # 120s
        240.0,
        480.0,
        SLOT_BUSY_RETRY_MAX_SECONDS,  # 600s
        SLOT_BUSY_RETRY_MAX_SECONDS,  # capped at 600s
    ]
    assert mgr._status[910]["fast_poll_interval"] == FAST_POLL_INTERVAL_SECONDS


async def test_poller_skips_connected_alertstream_until_reconcile_and_skips_slot_busy_overlap(db, monkeypatch):
    """When AlertStream is healthy:
    - Startup backfill runs once.
    - Subsequent poll ticks within RECONCILE_POLL_INTERVAL_SECONDS (300s) skip AcsEvent.
    - A stream reconnect triggers immediate reconciliation.
    - A slot_busy device with a watermark is owned solely by Fast-Poll (skipped by regular Poller).
    """
    dev_stream = Device(
        name=f"StreamAC-{_uid()}",
        host="192.0.2.221",
        port=80,
        username="admin",
        password="pw",
        is_active=True,
        is_online=True,
        status="online",
    )
    dev_busy = Device(
        name=f"SlotBusyAC-{_uid()}",
        host="192.0.2.222",
        port=80,
        username="admin",
        password="pw",
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add_all([dev_stream, dev_busy])
    await db.commit()
    await db.refresh(dev_stream)
    await db.refresh(dev_busy)
    poller.reset_poll_watermarks(dev_stream.id)
    poller.reset_poll_watermarks(dev_busy.id)

    fetched_ids: list[int] = []
    fetched_windows: list[tuple[int, float]] = []

    class FakeCoordAdapter:
        def __init__(self, d: Device):
            self.d = d
            self.auth_failed = False
            self.last_error = None

        async def fetch_events_raw(self, start_time=None, end_time=None):
            if self.d.id in (dev_stream.id, dev_busy.id):
                fetched_ids.append(self.d.id)
                span_min = (end_time - start_time).total_seconds() / 60.0
                fetched_windows.append((self.d.id, span_min))
            return []

    fake_mgr = AlertStreamManager()
    fake_mgr._status[dev_stream.id] = {
        "device_id": dev_stream.id,
        "device_name": dev_stream.name,
        "host": dev_stream.host,
        "state": "connected",
    }
    fake_mgr._status[dev_busy.id] = {
        "device_id": dev_busy.id,
        "device_name": dev_busy.name,
        "host": dev_busy.host,
        "state": "slot_busy",
    }

    @asynccontextmanager
    async def fake_sf():
        yield db

    async def fake_check(_db, skip_busy_applying=True):
        return []

    async def fake_sql(_db, limit=1000):
        return {"synced": 0}

    async def fake_bkp(_db):
        return None

    monkeypatch.setattr(poller, "async_session_factory", fake_sf)
    monkeypatch.setattr(poller, "check_all_devices", fake_check)
    monkeypatch.setattr(alert_stream, "alert_stream_manager", fake_mgr)
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: FakeCoordAdapter(d))
    monkeypatch.setattr(sql_server_service, "sync_pending_events", fake_sql)
    monkeypatch.setattr(backup_service, "maybe_run_scheduled_backup", fake_bkp)

    try:
        # 1) Fast-Poll runs for slot_busy with bounded 15-min initial window (NOT 24h!)
        fp = await poller.run_fast_poll_once()
        assert fp["device_ids"] == [dev_busy.id]
        assert dev_busy.id in poller._last_polled_at_by_device
        assert 15.0 <= fetched_windows[-1][1] <= 25.0  # 15m lookback + 5m ahead = 20m

        # 2) Regular Poll #1: runs initial startup backfill for dev_stream, SKIPS dev_busy (owned by Fast-Poll)
        fetched_ids.clear()
        await poller.run_poll_once()
        assert fetched_ids == [dev_stream.id]

        # 3) Regular Poll #2 immediately after: SKIPS dev_stream too (AlertStream healthy & < 300s)
        fetched_ids.clear()
        await poller.run_poll_once()
        assert fetched_ids == []

        # 4) AlertStream reconnect triggers immediate reconciliation for dev_stream!
        fake_mgr.mark_needs_reconcile(dev_stream.id)
        fetched_ids.clear()
        await poller.run_poll_once()
        assert fetched_ids == [dev_stream.id]

        # 5) Once RECONCILE_POLL_INTERVAL_SECONDS (300s) has elapsed, regular reconciliation runs
        poller._last_poll_mono_by_device[dev_stream.id] = (
            time.monotonic() - poller.RECONCILE_POLL_INTERVAL_SECONDS - 5.0
        )
        fetched_ids.clear()
        await poller.run_poll_once()
        assert fetched_ids == [dev_stream.id]
    finally:
        poller.reset_poll_watermarks(dev_stream.id)
        poller.reset_poll_watermarks(dev_busy.id)
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id.in_([dev_stream.id, dev_busy.id])))
        await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id.in_([dev_stream.id, dev_busy.id])))
        await db.execute(delete(Device).where(Device.id.in_([dev_stream.id, dev_busy.id])))
        await db.commit()


async def test_poller_backfill_death_spiral_narrows_window_after_repeated_failures():
    dev_id = 999881
    poller.reset_poll_watermarks(dev_id)
    now = datetime(2026, 12, 23, 6, 0, 0, tzinfo=timezone.utc)
    try:
        # Failure 0 & 1 -> full 24h backfill
        s0, e0, _, bf0 = poller._compute_poll_window(dev_id, now=now)
        assert bf0 is True and (e0 - s0).total_seconds() >= 24 * 3600

        poller._backfill_failures_by_device[dev_id] = 1
        s1, e1, _, _ = poller._compute_poll_window(dev_id, now=now)
        assert (e1 - s1).total_seconds() >= 24 * 3600

        # Failure 2 -> narrows to 2h
        poller._backfill_failures_by_device[dev_id] = 2
        s2, e2, _, _ = poller._compute_poll_window(dev_id, now=now)
        assert 1.9 * 3600 <= (e2 - s2).total_seconds() <= 2.2 * 3600

        # Failure 3+ -> narrows to 15m so watermark advances cleanly
        poller._backfill_failures_by_device[dev_id] = 3
        s3, e3, _, _ = poller._compute_poll_window(dev_id, now=now)
        assert 15 * 60 <= (e3 - s3).total_seconds() <= 25 * 60
    finally:
        poller.reset_poll_watermarks(dev_id)


# ============================================================================
# 5. Single-Flight Coalescing & Short-TTL Cache for Door Status
# ============================================================================

async def test_door_status_single_flight_coalescing_ttl_cache_and_force(db, monkeypatch):
    tag = _uid()
    area = f"CacheArea_{tag}"
    dev = Device(
        name=f"DoorCache-{tag}",
        host=f"192.0.2.{uuid.uuid4().int % 150 + 30}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        area_name=area,
        door_count=2,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()
    device_service.invalidate_door_status_cache()

    isapi_calls = {"count": 0}

    class SlowDoorAdapter:
        auth_failed = False

        async def get_door_statuses(self, door_count=None, timeout=5.0):
            isapi_calls["count"] += 1
            await asyncio.sleep(0.05)
            return {
                "ok": True,
                "supported": True,
                "auth_error": False,
                "doors": [
                    {"door_no": 1, "lock_state": "locked", "magnetic_state": "closed", "mode_state": "normal", "reader_online": True, "is_alarm": False},
                    {"door_no": 2, "lock_state": "unlocked", "magnetic_state": "open", "mode_state": "normal", "reader_online": True, "is_alarm": False},
                ],
                "message": "OK",
                "meta": {},
            }

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: SlowDoorAdapter())

    try:
        # 4 concurrent tabs hitting get_all_doors_status at once -> ONLY 1 ISAPI call (single-flight)!
        r1, r2, r3, r4 = await asyncio.gather(
            device_service.get_all_doors_status(db, area_name=area),
            device_service.get_all_doors_status(db, area_name=area),
            device_service.get_all_doors_status(db, area_name=area),
            device_service.get_all_doors_status(db, area_name=area),
        )
        assert isapi_calls["count"] == 1
        assert all(r["summary"]["total_devices"] == 1 for r in (r1, r2, r3, r4))
        assert any(r.get("coalesced") is True for r in (r1, r2, r3, r4))

        # Subsequent call within TTL -> 0 ISAPI calls (TTL cache hit)
        r_cached = await device_service.get_all_doors_status(db, area_name=area)
        assert isapi_calls["count"] == 1
        assert r_cached.get("cached") is True

        # Single-device call also hits TTL cache -> still 1 total ISAPI call
        r_one = await device_service.get_device_door_statuses(dev)
        assert isapi_calls["count"] == 1
        assert r_one.get("cached") is True

        # Manual refresh (force=True) bypasses cache -> 2nd ISAPI call
        r_forced = await device_service.get_all_doors_status(db, area_name=area, force=True)
        assert isapi_calls["count"] == 2
        assert r_forced.get("cached") is not True
    finally:
        device_service.invalidate_door_status_cache()
        await db.delete(dev)
        await db.flush()


# ============================================================================
# 6. Anti-Flapping Online/Offline Hysteresis & Fresh-Activity Probe Skip
# ============================================================================

async def test_health_check_hysteresis_fresh_skip_and_immediate_401(db, monkeypatch):
    tag = _uid()
    host = f"192.0.2.{uuid.uuid4().int % 150 + 50}"
    dev = Device(
        name=f"HystAC-{tag}",
        host=host,
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()
    device_connection_manager.invalidate_device(host, 80)

    mode = {"behavior": "fail"}
    probe_calls = {"count": 0}

    class HysteresisAdapter:
        def __init__(self, d: Device):
            self.d = d
            self.auth_failed = False

        async def get_health(self):
            if self.d.id != dev.id:
                return {"online": True, "message": "OK"}
            probe_calls["count"] += 1
            if mode["behavior"] == "ok":
                return {"online": True, "message": "OK"}
            if mode["behavior"] == "401":
                self.auth_failed = True
                return {"online": False, "auth_error": True, "status_code": 401, "message": "HTTP 401"}
            return {"online": False, "auth_error": False, "message": "TimeoutError"}

    fake_mgr = AlertStreamManager()
    monkeypatch.setattr(alert_stream, "alert_stream_manager", fake_mgr)
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: HysteresisAdapter(d))

    try:
        # 1) When AlertStream is connected, background check SKIPS redundant deviceInfo probe
        fake_mgr._status[dev.id] = {"device_id": dev.id, "state": "connected"}
        res_skip = await device_service.check_all_devices(db, skip_busy_applying=True)
        row_skip = next(r for r in res_skip if r["id"] == dev.id)
        assert row_skip["online"] is True
        assert row_skip.get("skipped_fresh") is True
        assert probe_calls["count"] == 0

        # 2) Clear stream + recent activity; 1st and 2nd transient timeouts hold Online (hysteresis 3)
        fake_mgr._status.clear()
        device_connection_manager.invalidate_device(host, 80)
        mode["behavior"] = "fail"

        res_f1 = await device_service.check_all_devices(db, skip_busy_applying=True)
        row_f1 = next(r for r in res_f1 if r["id"] == dev.id)
        assert row_f1["online"] is True
        assert row_f1.get("transient_failure") is True
        assert row_f1["consecutive_failures"] == 1
        assert dev.is_online is True

        res_f2 = await device_service.check_all_devices(db, skip_busy_applying=True)
        row_f2 = next(r for r in res_f2 if r["id"] == dev.id)
        assert row_f2["online"] is True
        assert row_f2["consecutive_failures"] == 2
        assert dev.is_online is True

        # 3) 3rd consecutive failure flips device Offline
        res_f3 = await device_service.check_all_devices(db, skip_busy_applying=True)
        row_f3 = next(r for r in res_f3 if r["id"] == dev.id)
        assert row_f3["online"] is False
        assert row_f3["status"] == "offline"
        assert dev.is_online is False

        # 4) Single successful probe immediately recovers Online and resets failure counter
        mode["behavior"] = "ok"
        res_rec = await device_service.check_all_devices(db, skip_busy_applying=True)
        row_rec = next(r for r in res_rec if r["id"] == dev.id)
        assert row_rec["online"] is True
        assert dev.is_online is True
        assert device_connection_manager.get_consecutive_failures(host, 80) == 0

        # 5) HTTP 401 trips circuit breaker IMMEDIATELY on attempt 1 (hysteresis NEVER delays 401)
        device_connection_manager.invalidate_device(host, 80)
        mode["behavior"] = "401"
        res_401 = await device_service.check_all_devices(db, skip_busy_applying=True)
        row_401 = next(r for r in res_401 if r["id"] == dev.id)
        assert row_401["auth_error"] is True
        assert row_401["status"] == "auth_error"
        assert dev.status == "auth_error"
        assert dev.is_online is False
    finally:
        device_connection_manager.invalidate_device(host, 80)
        await db.delete(dev)
        await db.flush()

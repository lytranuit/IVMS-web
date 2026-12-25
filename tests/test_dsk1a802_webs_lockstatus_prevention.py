"""Regression tests for DS-K1A802AMF-B (GoAhead `Server: webs` V1.4.0) lockStatus=lock prevention:

1. DS-K1A802* models NEVER send preemptive cached Authorization: Digest headers across requests,
   avoiding the hardware-verified 1-strike 1800s lockout on evicted/expired Digest nonces.
2. Dynamic `Server: webs` header detection disables preemptive Digest even if model is blank.
3. Non-uIP/0.9 cached DigestAuth resets after 50s idle (avoiding 300s-reconcile stale nonces) while
   uIP/0.9 (DS-K2604T) keeps full Digest reuse.
4. AlertStream skips DS-K1A802* (Poller 60s), purges shared DigestAuth after handshake, and
   treats GoAhead webs finite 40-byte HTTP 200 XML responses as slot_busy (Fast-Poll + backoff).
5. Poller -> event_service preserves full >200-byte <userCheck> 401 XML (<lockStatus>, <unlockTime>)
   without truncation so exact unlockTime+15s cooldown is armed immediately.
6. Explicit hardware unlockTime uses safe >=60s floor (avoiding 600s overshoot on clock drift) and
   persisted lockStatus=lock on previously-online devices self-heals cleanly even after restart.
"""

from __future__ import annotations

import asyncio
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
import pytest

from app.adapters.device_connection_manager import (
    DIGEST_AUTH_IDLE_MAX_SECONDS,
    MIN_HARDWARE_UNLOCK_COOLDOWN_SECONDS,
    device_connection_manager,
)
from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.security import encrypt_secret
from app.models.device import Device
from app.services import alert_stream, device_service, event_service, poller
from app.services.alert_stream import AlertStreamManager

pytestmark = pytest.mark.asyncio


EXACT_DS_K1A802_LOCK_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\r\n'
    '<userCheck version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">\r\n'
    '<statusValue>401</statusValue>\r\n'
    '<statusString>Unauthorized</statusString>\r\n'
    '<isActivated>true</isActivated>\r\n'
    '<lockStatus>lock</lockStatus>\r\n'
    '<unlockTime>1800</unlockTime>\r\n'
    '<retryLoginTime>0</retryLoginTime>\r\n'
    '</userCheck>\r\n'
)


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def test_dsk1a802_model_never_sends_preemptive_digest_auth_and_avoids_1_strike_lock():
    """Simulate real DS-K1A802AMF-B V1.4.0 (`Server: webs`) where ANY preemptive request with an
    evicted nonce IMMEDIATELY locks `admin` for 1800s in 1 strike.
    """
    host = f"192.0.2.{uuid.uuid4().int % 140 + 40}"
    device_connection_manager.invalidate_device(host, 80)

    state = {"active_nonce": "initial_nonce", "seq": 0, "locked": False, "first_call_had_auth": []}
    in_flight_req = {"idx": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if state["locked"]:
            return httpx.Response(401, headers={"Server": "webs"}, text=EXACT_DS_K1A802_LOCK_XML)
        auth_hdr = request.headers.get("Authorization", "")
        if not auth_hdr:
            state["seq"] += 1
            state["active_nonce"] = f"webs_nonce_{state['seq']}"
            return httpx.Response(
                401,
                headers={
                    "Server": "webs",
                    "Keep-Alive": "timeout=30, max=99",
                    "WWW-Authenticate": (
                        f'Digest qop="auth", realm="DS-C40B973F", '
                        f'nonce="{state["active_nonce"]}", stale="false", opaque="", domain="::"'
                    ),
                },
                text="Unauthorized",
            )
        m_n = re.search(r'nonce="([^"]+)"', auth_hdr)
        sent_nonce = m_n.group(1) if m_n else ""
        if sent_nonce != state["active_nonce"]:
            # Hardware-verified 1-strike instant lockout on evicted nonce!
            state["locked"] = True
            return httpx.Response(401, headers={"Server": "webs"}, text=EXACT_DS_K1A802_LOCK_XML)
        return httpx.Response(
            200,
            headers={"Server": "webs", "Keep-Alive": "timeout=30, max=98"},
            text="<DeviceInfo><model>DS-K1A802AMF-B</model></DeviceInfo>",
        )

    dev_dict = {
        "host": host,
        "port": 80,
        "username": "admin",
        "password": "pw_acc",
        "model": "DS-K1A802AMF-B",
    }
    try:
        for i in range(4):
            # Simulate another client / idle expiry evicting the previous nonce between calls!
            state["active_nonce"] = f"evicted_by_other_{i}"
            ad = HikvisionAdapter(
                dev_dict,
                transport=httpx.MockTransport(handler),
                use_shared_pool=True,
            )
            status, body = await ad._request("GET", "/ISAPI/System/deviceInfo")
            assert status == 200
            assert "DS-K1A802AMF-B" in body
            assert ad.auth_failed is False
            in_flight_req["idx"] += 1

        assert state["locked"] is False
        st = device_connection_manager.get_state(host, 80, False)
        assert st.no_preemptive_digest is True
        assert st.digest_auth is None
    finally:
        device_connection_manager.invalidate_device(host, 80)


async def test_goahead_webs_server_header_dynamically_disables_preemptive_digest_even_without_model():
    """Even when Device.model is blank in DB, receiving `Server: webs` permanently disables
    preemptive Digest reuse for that endpoint so subsequent calls always start unauthenticated.
    """
    host = f"192.0.2.{uuid.uuid4().int % 140 + 40}"
    device_connection_manager.invalidate_device(host, 80)

    seen_auth_flags: list[bool] = []

    def handler(request: httpx.Request) -> httpx.Response:
        has_auth = "authorization" in {k.lower() for k in request.headers.keys()}
        seen_auth_flags.append(has_auth)
        if not has_auth:
            return httpx.Response(
                401,
                headers={
                    "Server": "webs",
                    "WWW-Authenticate": 'Digest qop="auth", realm="DS-73ABB4A0", nonce="n_dyn", stale="false"',
                },
            )
        return httpx.Response(200, headers={"Server": "webs"}, text="<DeviceInfo/>")

    dev_dict = {"host": host, "port": 80, "username": "admin", "password": "pw", "model": ""}
    try:
        ad1 = HikvisionAdapter(dev_dict, transport=httpx.MockTransport(handler), use_shared_pool=True)
        st1, _ = await ad1._request("GET", "/ISAPI/System/deviceInfo")
        assert st1 == 200
        assert device_connection_manager.get_state(host, 80, False).no_preemptive_digest is True

        seen_auth_flags.clear()
        ad2 = HikvisionAdapter(dev_dict, transport=httpx.MockTransport(handler), use_shared_pool=True)
        st2, _ = await ad2._request("GET", "/ISAPI/System/deviceInfo")
        assert st2 == 200
        # Call #2 started with unauthenticated challenge (False) followed by fresh Digest (True)
        assert seen_auth_flags == [False, True]
    finally:
        device_connection_manager.invalidate_device(host, 80)


async def test_idle_digest_auth_resets_after_50s_on_non_uip_devices_but_persists_on_uip09():
    host_linux = f"192.0.2.{uuid.uuid4().int % 100 + 20}"
    host_uip = f"192.0.2.{uuid.uuid4().int % 100 + 130}"
    device_connection_manager.invalidate_device(host_linux, 80)
    device_connection_manager.invalidate_device(host_uip, 80)

    try:
        st_linux = device_connection_manager.get_state(host_linux, 80, False)
        a1 = st_linux.get_or_create_digest_auth("admin", "pw")
        # Immediate reuse works
        assert st_linux.get_or_create_digest_auth("admin", "pw") is a1
        # Idle > DIGEST_AUTH_IDLE_MAX_SECONDS -> resets cleanly
        st_linux.digest_auth_last_used_mono = time.monotonic() - (DIGEST_AUTH_IDLE_MAX_SECONDS + 5.0)
        a2 = st_linux.get_or_create_digest_auth("admin", "pw")
        assert a2 is not a1

        # uIP/0.9 (DS-K2604T) keeps its cached DigestAuth across long idle windows
        st_uip = device_connection_manager.get_state(host_uip, 80, False)
        st_uip.mark_server_fingerprint(model="DS-K2604T", server_header="uIP/0.9")
        u1 = st_uip.get_or_create_digest_auth("admin", "pw")
        st_uip.digest_auth_last_used_mono = time.monotonic() - (DIGEST_AUTH_IDLE_MAX_SECONDS + 300.0)
        u2 = st_uip.get_or_create_digest_auth("admin", "pw")
        assert u2 is u1
    finally:
        device_connection_manager.invalidate_device(host_linux, 80)
        device_connection_manager.invalidate_device(host_uip, 80)


async def test_alert_stream_skips_dsk1a802_for_poller_60s_and_handles_finite_40b_200_slot_busy(db):
    """Part A: _sync_device_tasks skips DS-K1A802* models (marks Poller 60s, spawns 0 stream tasks).
    Part B: _stream_device handles GoAhead webs finite 40-byte HTTP 200 XML (`streamBusyEmpty200`)
            by switching to slot_busy / Fast-Poll with >=120s backoff and clearing shared Digest cache.
    """
    uid = _uid()
    host_acc = f"10.60.9.{uuid.uuid4().int % 180 + 20}"
    device_connection_manager.invalidate_device(host_acc, 80)

    dev = Device(
        name=f"A.CC.TEST-{uid}",
        host=host_acc,
        port=80,
        username="admin",
        password=encrypt_secret("pw"),
        use_https=False,
        model="DS-K1A802AMF-B",
        door_count=0,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.commit()
    await db.refresh(dev)

    mgr = AlertStreamManager()
    stop_event = asyncio.Event()
    try:
        # Part A: _sync_device_tasks skips DS-K1A802AMF-B
        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def _fake_session_factory():
            yield db

        with patch.object(alert_stream, "async_session_factory", _fake_session_factory):
            await mgr._sync_device_tasks(stop_event)

        assert dev.id not in mgr._tasks
        st_row = mgr._status.get(dev.id)
        assert st_row is not None
        assert st_row["state"] == "unsupported"
        assert st_row["mode"] == "poller"
        assert st_row["sub_status_code"] == "websPollerOnly"

        # Part B: Direct _stream_device receiving GoAhead webs finite 40B HTTP 200 XML
        host_busy = f"192.0.2.{uuid.uuid4().int % 100 + 80}"
        device_connection_manager.invalidate_device(host_busy, 80)
        # Seed a cached DigestAuth to prove AlertStream handshake purges it!
        st_busy = device_connection_manager.get_state(host_busy, 80, False)
        st_busy.get_or_create_digest_auth("admin", "pw")
        assert st_busy.digest_auth is not None

        recorded_waits: list[float] = []

        def handler_40b(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Server": "webs",
                    "Content-Type": "application/xml",
                    "Content-Length": "40",
                    "Keep-Alive": "timeout=8, max=98",
                },
                content=b'<?xml version="1.0" encoding="UTF-8"?>\r\n',
            )

        orig_client = httpx.AsyncClient

        def patched_client(*args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler_40b)
            return orig_client(*args, **kwargs)

        stop_b = asyncio.Event()
        seen_states: list[str] = []

        async def capture_wait_for(aw, timeout=None):
            if timeout is not None:
                seen_states.append(str(mgr_b._status[9901]["state"]))
                recorded_waits.append(float(timeout))
                stop_b.set()
            return await aw

        mgr_b = AlertStreamManager()
        dev_info = {
            "id": 9901,
            "name": "A.CC.Xuong",
            "host": host_busy,
            "port": 80,
            "username": "admin",
            "password": "pw",
            "use_https": False,
        }
        try:
            with patch("app.services.alert_stream.httpx.AsyncClient", side_effect=patched_client):
                with patch("app.services.alert_stream.asyncio.wait_for", side_effect=capture_wait_for):
                    await mgr_b._stream_device(dev_info, stop_b)

            assert seen_states == ["slot_busy"]
            assert mgr_b._status[9901]["mode"] == "fast_poll"
            assert mgr_b._status[9901]["sub_status_code"] == "streamBusyEmpty200"
            assert recorded_waits and recorded_waits[0] >= 120.0
            # Handshake cleared shared DigestAuth cache and detected Server: webs!
            assert st_busy.digest_auth is None
            assert st_busy.no_preemptive_digest is True
        finally:
            device_connection_manager.invalidate_device(host_busy, 80)
    finally:
        await mgr.stop()
        device_connection_manager.invalidate_device(host_acc, 80)


async def test_poller_preserves_full_401_xml_lockstatus_and_unlocktime_without_truncation(db):
    """Verify the exact 310-byte DS-K1A802AMF-B <userCheck> 401 XML (where <lockStatus> and
    <unlockTime> appear after byte 220!) is NOT truncated through HikvisionAdapter ->
    event_service.sync_device_events -> mark_device_auth_error, arming exact ~1815s cooldown.
    """
    assert len(EXACT_DS_K1A802_LOCK_XML) > 250
    host = f"10.60.8.{uuid.uuid4().int % 180 + 20}"
    device_connection_manager.invalidate_device(host, 80)

    dev = Device(
        name=f"A.CC.LOCK-{_uid()}",
        host=host,
        port=80,
        username="admin",
        password=encrypt_secret("pw_ok"),
        use_https=False,
        model="DS-K1A802AMF-B",
        door_count=0,
        is_active=True,
        is_online=True,
        status="online",
        last_seen=datetime.now(timezone.utc),
    )
    db.add(dev)
    await db.flush()

    try:
        device_connection_manager.mark_authenticated(host, 80, False, username="admin", password="pw_ok")

        def locked_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(401, headers={"Server": "webs"}, text=EXACT_DS_K1A802_LOCK_XML)

        ad = HikvisionAdapter(dev, transport=httpx.MockTransport(locked_handler), use_shared_pool=True)
        raw_events = await ad.fetch_events_raw(
            start_time=datetime.now(timezone.utc) - timedelta(minutes=5),
            end_time=datetime.now(timezone.utc),
        )
        assert raw_events == []
        assert ad.auth_failed is True
        assert "<unlockTime>1800</unlockTime>" in ad.last_401_body
        assert "<unlockTime>1800</unlockTime>" in (ad.last_error or "")

        # Simulate poller.py prefetched handoff into event_service.sync_device_events
        res = await event_service.sync_device_events(
            db,
            dev,
            start_time=datetime.now(timezone.utc) - timedelta(minutes=5),
            end_time=datetime.now(timezone.utc),
            prefetched_raw_events=raw_events,
            prefetched_error=ad.last_error,
            prefetched_auth_failed=ad.auth_failed,
            prefetched_raw_401_body=ad.last_401_body,
        )
        assert res["status"] == "FAILED"
        assert dev.status == "auth_error"
        assert "lockStatus=lock" in (dev.last_error or "")
        assert "1800s" in (dev.last_error or "")

        st = device_connection_manager.get_state(host, 80, False)
        assert st.auth_cooldown_until_mono is not None
        remaining = st.auth_cooldown_until_mono - time.monotonic()
        assert 1800.0 <= remaining <= 1825.0
    finally:
        device_connection_manager.invalidate_device(host, 80)


async def test_short_unlock_time_clock_drift_and_post_restart_persisted_lockout_recovery(db, monkeypatch):
    """1) Explicit hardware unlockTime=12s arms a 60s safe floor (not 600s).
    2) After server restart (RAM state cleared), a previously-online device saved with
       `lockStatus=lock ... / 1388s` self-heals automatically once 1388+15s have passed,
       while an unverified wrong-password device stays permanently skipped.
    """
    uid = _uid()
    host_lock = f"10.60.7.{uuid.uuid4().int % 180 + 20}"
    host_bad = f"10.60.6.{uuid.uuid4().int % 180 + 20}"
    device_connection_manager.invalidate_device(host_lock, 80)
    device_connection_manager.invalidate_device(host_bad, 80)

    # Part 1: Hardware unlockTime=12s -> 60s floor instead of 600s escalation
    device_connection_manager.mark_authenticated(host_lock, 80, False, username="admin", password="pw")
    st_l = device_connection_manager.get_state(host_lock, 80, False)
    st_l.auth_cooldown_attempts = 2  # would otherwise pick 900s!
    ok, cd = device_connection_manager.record_auth_failure(
        host_lock, 80, "admin", "pw", False, unlock_seconds=12
    )
    assert ok is True
    assert cd == MIN_HARDWARE_UNLOCK_COOLDOWN_SECONDS

    # Part 2: Simulate full server restart (RAM state wiped!)
    device_connection_manager.invalidate_device(host_lock, 80)
    device_connection_manager.invalidate_device(host_bad, 80)

    now_utc = datetime.now(timezone.utc)
    dev_locked = Device(
        name=f"A.CC.RST-{uid}",
        host=host_lock,
        port=80,
        username="admin",
        password=encrypt_secret("pw"),
        use_https=False,
        model="DS-K1A802AMF-B",
        door_count=0,
        is_active=True,
        is_online=False,
        status="auth_error",
        last_seen=now_utc - timedelta(minutes=30),
        last_error=(
            "HTTP 401 — Tài khoản thiết bị đang bị KHÓA tạm thời "
            "(lockStatus=lock, mở khóa sau ~23 phút / 1388s; tự thử lại an toàn 1 lần sau 23 phút)"
        ),
        updated_at=now_utc - timedelta(seconds=1420),  # > 1388 + 15s elapsed!
    )
    dev_wrong = Device(
        name=f"A.CC.WRG-{uid}",
        host=host_bad,
        port=80,
        username="admin",
        password=encrypt_secret("wrong"),
        use_https=False,
        model="DS-K1A802AMF-B",
        door_count=0,
        is_active=True,
        is_online=False,
        status="auth_error",
        last_seen=None,
        last_error="HTTP 401 — Sai mật khẩu",
        updated_at=now_utc - timedelta(hours=2),
    )
    db.add_all([dev_locked, dev_wrong])
    await db.flush()

    probed: list[str] = []

    class _RecoveryAdapter:
        auth_failed = False
        last_401_body = ""

        def __init__(self, d):
            self.d = d

        async def get_health(self, *, allow_auth_retry: bool = True):
            probed.append(self.d.host)
            return {"online": True, "status_code": 200, "auth_error": False, "message": "OK", "model": "DS-K1A802AMF-B"}

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _RecoveryAdapter(d))

    try:
        res = await device_service.check_all_devices(db, update=True, skip_busy_applying=True)
        assert host_lock in probed
        assert host_bad not in probed
        assert dev_locked.status == "online"
        assert dev_locked.is_online is True
        assert dev_locked.last_error is None
        assert dev_wrong.status == "auth_error"
        assert any(r["id"] == dev_locked.id and r["online"] is True for r in res)
    finally:
        device_connection_manager.invalidate_device(host_lock, 80)
        device_connection_manager.invalidate_device(host_bad, 80)

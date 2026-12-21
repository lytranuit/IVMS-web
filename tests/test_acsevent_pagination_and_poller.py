import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import delete, select

from app.adapters.hikvision_adapter import HikvisionAdapter, _should_stop_pagination
from app.core.config import settings
from app.models.access_event import AccessEvent
from app.models.device import Device
from app.models.device_sync_log import DeviceSyncLog
from app.services import access_group_service, device_service, event_service, poller

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


def _make_dsk2604t_event(idx: int, base_utc: datetime) -> dict:
    ts = (base_utc + timedelta(minutes=idx)).astimezone(timezone(timedelta(hours=7)))
    return {
        "serialNo": 5000 + idx,
        "time": ts.isoformat(timespec="seconds"),
        "major": 5,
        "minor": 38,
        "employeeNoString": f"{idx + 1:08d}",
        "name": f"Test Employee {idx + 1}",
        "doorNo": 1,
        "cardReaderNo": 1,
        "currentVerifyMode": "fingerPrint",
    }


async def test_fetch_events_raw_dsk2604t_5_per_page_when_caps_30(monkeypatch):
    """Simulate DS-K2604T (uIP/0.9): caps maxResults=30, firmware caps each page at 5 with MORE."""
    monkeypatch.setattr(settings, "timezone", "Asia/Ho_Chi_Minh")
    base_utc = datetime(2026, 12, 21, 5, 45, 0, tzinfo=timezone.utc)
    all_events = [_make_dsk2604t_event(i, base_utc) for i in range(18)]
    requests_seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 30}}})
        if path == "/ISAPI/AccessControl/AcsEvent":
            payload = json.loads(request.content.decode("utf-8"))
            cond = payload["AcsEventCond"]
            requests_seen.append(cond)
            pos = int(cond["searchResultPosition"])
            # DS-K2604T ignores maxResults=30 and always returns at most 5 matches per page.
            page = all_events[pos : pos + 5]
            next_pos = pos + len(page)
            status_str = "MORE" if next_pos < len(all_events) else "OK"
            return httpx.Response(
                200,
                json={
                    "AcsEvent": {
                        "responseStatusStrg": status_str,
                        "numOfMatches": len(page),
                        "totalMatches": len(all_events),
                        "InfoList": page,
                    }
                },
            )
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.31", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )
    start_dt = datetime(2026, 12, 21, 5, 45, 0, tzinfo=timezone.utc)
    end_dt = datetime(2026, 12, 21, 6, 35, 0, tzinfo=timezone.utc)
    got = await adapter.fetch_events_raw(start_time=start_dt, end_time=end_dt)

    assert adapter.last_error is None
    assert len(got) == 18
    assert [e["serialNo"] for e in got] == [5000 + i for i in range(18)]
    assert [r["searchResultPosition"] for r in requests_seen] == [0, 5, 10, 15]
    assert all(r["maxResults"] == 30 for r in requests_seen)
    # Time window formatted in configured Asia/Ho_Chi_Minh (+07:00)
    assert requests_seen[0]["startTime"] == "2026-12-21T12:45:00+07:00"
    assert requests_seen[0]["endTime"] == "2026-12-21T13:35:00+07:00"


async def test_fetch_events_raw_retries_transient_page_error_and_stops_on_empty_more():
    """Retry a transient socket drop on page 2 and never infinite-loop on empty MORE."""
    base_utc = datetime(2026, 12, 21, 5, 0, 0, tzinfo=timezone.utc)
    all_events = [_make_dsk2604t_event(i, base_utc) for i in range(12)]
    attempts_by_pos: dict[int, int] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 30}}})
        if path == "/ISAPI/AccessControl/AcsEvent":
            cond = json.loads(request.content.decode("utf-8"))["AcsEventCond"]
            pos = int(cond["searchResultPosition"])
            attempts_by_pos[pos] = attempts_by_pos.get(pos, 0) + 1
            if pos == 5 and attempts_by_pos[pos] == 1:
                raise httpx.RemoteProtocolError("uIP/0.9 transient reset")
            page = all_events[pos : pos + 5]
            next_pos = pos + len(page)
            return httpx.Response(
                200,
                json={
                    "AcsEvent": {
                        "responseStatusStrg": "MORE" if next_pos < len(all_events) else "OK",
                        "numOfMatches": len(page),
                        "totalMatches": len(all_events),
                        "InfoList": page,
                    }
                },
            )
        return httpx.Response(404)

    adapter = HikvisionAdapter(
        {"host": "192.0.2.32", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )
    got = await adapter.fetch_events_raw(
        start_time=base_utc,
        end_time=base_utc + timedelta(hours=1),
    )
    assert len(got) == 12
    assert adapter.last_error is None
    assert attempts_by_pos[5] == 2

    # Guard against buggy firmware returning MORE with an empty InfoList
    empty_calls = 0

    def buggy_more_handler(request: httpx.Request) -> httpx.Response:
        nonlocal empty_calls
        if request.url.path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 30}}})
        empty_calls += 1
        return httpx.Response(
            200,
            json={
                "AcsEvent": {
                    "responseStatusStrg": "MORE",
                    "numOfMatches": 0,
                    "totalMatches": 100,
                    "InfoList": [],
                }
            },
        )

    adapter2 = HikvisionAdapter(
        {"host": "192.0.2.33", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(buggy_more_handler),
    )
    got2 = await adapter2.fetch_events_raw(start_time=base_utc, end_time=base_utc + timedelta(hours=1))
    assert got2 == []
    assert empty_calls == 1


async def test_fetch_events_raw_401_does_not_retry_and_format_time_fallback(monkeypatch):
    monkeypatch.setattr(settings, "timezone", "Invalid/Timezone_Name")
    formatted = HikvisionAdapter._format_event_time(datetime(2026, 12, 21, 6, 32, 56))
    assert formatted == "2026-12-21T06:32:56+00:00"

    post_calls = 0

    def handler_401(request: httpx.Request) -> httpx.Response:
        nonlocal post_calls
        if request.url.path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 30}}})
        post_calls += 1
        return httpx.Response(401, text="Unauthorized")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.34", "port": 80, "username": "admin", "password": "wrong"},
        transport=httpx.MockTransport(handler_401),
    )
    orig_request = adapter._request
    outer_post_attempts = 0

    async def counting_request(method, path, *args, **kwargs):
        nonlocal outer_post_attempts
        if method == "POST" and "AcsEvent" in path:
            outer_post_attempts += 1
        return await orig_request(method, path, *args, **kwargs)

    monkeypatch.setattr(adapter, "_request", counting_request)
    got = await adapter.fetch_events_raw()
    assert got == []
    assert adapter.auth_failed is True
    assert outer_post_attempts == 1


async def test_fetch_persons_and_cards_continue_when_firmware_returns_fewer_than_page_size():
    """fetch_persons and fetch_cards must also keep paging when MORE + len(page) < page_size."""
    all_users = [{"employeeNo": f"E{i:04d}", "name": f"User {i}"} for i in range(12)]
    all_cards = [{"employeeNo": f"E{i:04d}", "cardNo": f"C{i:06d}"} for i in range(12)]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/ISAPI/AccessControl/UserInfo/capabilities":
            return httpx.Response(200, json={"UserInfoCap": {"maxResults": {"@max": 30}}})
        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={"CardInfoCap": {"maxResults": {"@max": 30}}})
        if path == "/ISAPI/AccessControl/UserInfo/Search":
            pos = int(json.loads(request.content.decode("utf-8"))["UserInfoSearchCond"]["searchResultPosition"])
            page = all_users[pos : pos + 5]
            return httpx.Response(
                200,
                json={
                    "UserInfoSearch": {
                        "responseStatusStrg": "MORE" if pos + len(page) < len(all_users) else "OK",
                        "totalMatches": len(all_users),
                        "UserInfo": page,
                    }
                },
            )
        if path == "/ISAPI/AccessControl/CardInfo/Search":
            pos = int(json.loads(request.content.decode("utf-8"))["CardInfoSearchCond"]["searchResultPosition"])
            page = all_cards[pos : pos + 5]
            return httpx.Response(
                200,
                json={
                    "CardInfoSearch": {
                        "responseStatusStrg": "MORE" if pos + len(page) < len(all_cards) else "OK",
                        "totalMatches": len(all_cards),
                        "CardInfo": page,
                    }
                },
            )
        return httpx.Response(404)

    adapter = HikvisionAdapter(
        {"host": "192.0.2.35", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )
    users = await adapter.fetch_persons()
    cards = await adapter.fetch_cards()
    assert len(users) == 12
    assert len(cards) == 12
    assert _should_stop_pagination([{"a": 1}], "MORE", 12, 5, 30) is False
    assert _should_stop_pagination([{"a": 1}], "NO MATCH", 0, 1, 30) is True
    assert _should_stop_pagination([{"a": 1}], "", 0, 1, 30) is True
    assert _should_stop_pagination([], "MORE", 12, 5, 30) is True


async def test_poller_startup_24h_backfill_not_masked_by_recent_alertstream_event(db, monkeypatch):
    """AlertStream inserting a minor 27 event at time T must NOT prevent Poller's startup 24h backfill
    from pulling minor 38 fingerprint events from T - 2 hours."""
    assert poller.POLL_INTERVAL_SECONDS == 20

    dev = Device(
        name=f"Backfill-AC-{_uid()}",
        host="192.0.2.240",
        port=10000 + (uuid.uuid4().int % 40000),
        username="admin",
        password="pw",
        is_active=True,
        is_online=True,
        status="online",
        model="DS-K2604T",
    )
    db.add(dev)
    await db.commit()
    await db.refresh(dev)
    dev_id = dev.id
    poller.reset_poll_watermarks(dev_id)

    now_utc = datetime.now(timezone.utc)
    # 1. AlertStream non-person minor 27 event is dropped; a fresh person event at T = now is inserted
    non_person_item = {
        "serialNo": 99000,
        "time": now_utc.isoformat(timespec="seconds"),
        "major": 5,
        "minor": 27,
        "doorNo": 1,
    }
    assert await event_service.ingest_raw_event(db, dev, non_person_item) is False

    alert_item = {
        "serialNo": 99001,
        "time": now_utc.isoformat(timespec="seconds"),
        "major": 5,
        "minor": 1,
        "employeeNoString": "00000999",
        "name": "Test Recent Alert User",
        "doorNo": 1,
    }
    inserted = await event_service.ingest_raw_event(db, dev, alert_item)
    assert inserted is True
    await db.commit()

    # 2. Device AcsEvent log holds minor 38 fingerprint events from T - 2 hours
    fp_event_time = now_utc - timedelta(hours=2)
    older_fp_events = [
        {
            "serialNo": 98001,
            "time": fp_event_time.isoformat(timespec="seconds"),
            "major": 5,
            "minor": 38,
            "employeeNoString": "00000368",
            "name": "Test Finger User 1",
            "doorNo": 1,
            "cardReaderNo": 1,
            "currentVerifyMode": "fingerPrint",
        },
        {
            "serialNo": 98002,
            "time": (fp_event_time + timedelta(minutes=5)).isoformat(timespec="seconds"),
            "major": 5,
            "minor": 38,
            "employeeNoString": "00000017",
            "name": "Test Finger User 2",
            "doorNo": 1,
            "cardReaderNo": 1,
            "currentVerifyMode": "fingerPrint",
        },
    ]

    recorded_windows: list[tuple[datetime, datetime]] = []
    fail_first = {"flag": True}

    class FakeBackfillAdapter:
        def __init__(self, d: Device):
            self.d = d
            self.auth_failed = False
            self.last_error: str | None = None

        async def fetch_events_raw(self, start_time=None, end_time=None):
            if self.d.id != dev_id:
                return []
            recorded_windows.append((start_time, end_time))
            if fail_first["flag"]:
                fail_first["flag"] = False
                self.last_error = "TimeoutError: simulated transient failure"
                return []
            # Only return events inside the requested [start_time, end_time] window
            out = []
            for ev in older_fp_events:
                ev_dt = datetime.fromisoformat(ev["time"])
                if start_time <= ev_dt <= end_time:
                    out.append(ev)
            return out

    @asynccontextmanager
    async def fake_session_factory():
        yield db

    async def fake_check_all_devices(_db, skip_busy_applying=True):
        return [{"id": dev_id, "online": True}]

    async def fake_sync_pending(_db, limit=1000):
        return {"synced": 0}

    async def fake_scheduled_backup(_db):
        return None

    from app.services import backup_service, sql_server_service

    monkeypatch.setattr(poller, "async_session_factory", fake_session_factory)
    monkeypatch.setattr(poller, "check_all_devices", fake_check_all_devices)
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: FakeBackfillAdapter(d))
    monkeypatch.setattr(sql_server_service, "sync_pending_events", fake_sync_pending)
    monkeypatch.setattr(backup_service, "maybe_run_scheduled_backup", fake_scheduled_backup)

    try:
        # Attempt 1 fails transiently -> watermark must NOT advance, next run must still backfill 24h
        await poller.run_poll_once()
        assert dev_id not in poller._last_polled_at_by_device
        assert len(recorded_windows) == 1
        win1_span_hours = (recorded_windows[0][1] - recorded_windows[0][0]).total_seconds() / 3600.0
        assert win1_span_hours >= 24.0

        # Attempt 2 succeeds -> 24h backfill pulls both minor 38 events from T - 2h!
        await poller.run_poll_once()
        assert dev_id in poller._last_polled_at_by_device
        assert len(recorded_windows) == 2
        win2_span_hours = (recorded_windows[1][1] - recorded_windows[1][0]).total_seconds() / 3600.0
        assert win2_span_hours >= 24.0

        rows = list(
            (
                await db.execute(
                    select(AccessEvent)
                    .where(AccessEvent.device_id == dev_id)
                    .order_by(AccessEvent.event_id)
                )
            )
            .scalars()
            .all()
        )
        minors = sorted(r.minor for r in rows)
        emp_nos = sorted(r.employee_no for r in rows if r.minor == 38)
        assert minors == [1, 38, 38]
        assert emp_nos == ["00000017", "00000368"]

        # Attempt 3 uses incremental RAM watermark (~3 min lookback + 5 min ahead = ~8 min), NOT 24h!
        await poller.run_poll_once()
        assert len(recorded_windows) == 3
        win3_span_minutes = (recorded_windows[2][1] - recorded_windows[2][0]).total_seconds() / 60.0
        assert 5.0 <= win3_span_minutes <= 15.0

        # Attempt 4 while device is busy applying -> poller yields completely (no extra fetch)
        monkeypatch.setattr(access_group_service, "is_device_busy_applying", lambda d: d.id == dev_id)
        await poller.run_poll_once()
        assert len(recorded_windows) == 3
    finally:
        poller.reset_poll_watermarks(dev_id)
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev_id))
        await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id == dev_id))
        await db.execute(delete(Device).where(Device.id == dev_id))
        await db.commit()

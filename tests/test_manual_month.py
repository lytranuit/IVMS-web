import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.api.v1.events import EventSyncIn
from app.api.v1.devices import SyncEventsIn
from app.models import AccessEvent, Base, Device, Person, ThirdPartyDbConfig
from app.services import alert_stream, backup_service, device_service, event_service as es, poller
from app.services import sql_server_service as sql


@pytest.mark.parametrize("schema", [EventSyncIn, SyncEventsIn])
def test_duration_validation(schema):
    assert schema().hours == 24
    for duration in (0.1, 168, 720, 744):
        assert schema(hours=duration).hours == duration
    for invalid in (0, -1, 744.01, float("nan"), float("inf")):
        with pytest.raises(ValidationError):
            schema(hours=invalid)


@pytest.mark.asyncio
@pytest.mark.parametrize("hours", [168, 720, 744])
async def test_windows(hours):
    end = datetime(2026, 1, 1, tzinfo=timezone.utc)
    start = end - timedelta(hours=hours)
    calls = []

    async def fetch(start_time, end_time):
        calls.append((start_time, end_time))
        return [{"time": start_time.isoformat()}]

    result = await es.fetch_manual_window(SimpleNamespace(fetch_events_raw=fetch), start, end)
    assert len(result) == len(calls) == hours // 24
    assert calls[0][0] == start and calls[-1][1] == end
    assert all(a[1] + timedelta(seconds=1) == b[0] for a, b in zip(calls, calls[1:]))


@pytest.mark.asyncio
async def test_dense_search_is_split_before_accepting_results():
    start = datetime.now(timezone.utc).replace(microsecond=0)
    calls = []

    async def fetch(start_time, end_time):
        calls.append((start_time, end_time))
        if len(calls) == 1:
            return [{}] * 5000
        return [{"serialNo": len(calls)}]

    result = await es.fetch_manual_window(SimpleNamespace(fetch_events_raw=fetch), start, start + timedelta(hours=2))
    assert [r["serialNo"] for r in result] == [2, 3]
    assert calls[1][1] + timedelta(seconds=1) == calls[2][0]


def test_dialog_js():
    if not shutil.which("node"):
        pytest.skip("Node required for dialog test")
    html = (Path(__file__).parents[1] / "app/templates/events/index.html").read_text(encoding="utf8")
    js = html[html.index("const syncEl="):html.index("async function syncEvents()")]
    subprocess.run(["node", "-e", """
const assert=require('node:assert/strict'), fields={};
const document={getElementById:id=>fields[id]??=( {value:''} )};
""" + js + """
syncNow = new Date(2027,0,1);
syncEl('fDevice').value='4';
for (const hours of [24,168,720,744,745,0]){
  syncEl('syncMode').value='custom';
  syncEl('syncHours').value=String(hours);
  let p=updateSync();
  if(hours===745 || hours===0) assert.equal(p,null);
  else {assert.equal(p.device_id,4); assert.equal(Date.parse(p.end)-Date.parse(p.start),hours*3600000);}
}
syncEl('syncMode').value='month';
syncEl('syncMonth').value='2026-12';
let p=updateSync();
assert.equal(p.hours,744);
assert.equal(Date.parse(p.start),new Date(2026,11,1).getTime());
assert.equal(Date.parse(p.end),new Date(2027,0,1).getTime()-1000);
syncEl('syncMonth').value='2024-02';
assert.equal(updateSync().hours,696);
"""], check=True)


@pytest.mark.asyncio
async def test_silent_connected_stream_bad_page_reconcile_and_sql(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as db:
        d = Device(name="Controller", host="example.invalid", is_active=True, is_online=True, status="online")
        db.add_all([d, Person(employee_no="00000042", full_name="Fixture"),
                    ThirdPartyDbConfig(enabled=True, host="example.invalid", username="mock",
                                       database="test", only_valid_auth=True,
                                       column_mapping=json.dumps({"employee_no":"ID", "event_datetime":"eventTime"}))])
        await db.commit()
    adapter = HikvisionAdapter(use_shared_pool=False)
    monkeypatch.setattr(adapter, "get_event_capabilities", AsyncMock(return_value={"supported":True,"max_results":30}))
    now = datetime.now(timezone.utc).replace(microsecond=0)
    item = dict(time=now.isoformat(), major=5, minor=38, serialNo=100, doorNo=3, employeeNoString="42")
    calls, sent = [], []

    async def request(method, path, content, **kwargs):
        pos = content["AcsEventCond"]["searchResultPosition"]
        calls.append(pos)
        if len(calls) == 1:
            return 200, '{"AcsEvent":'
        entry = item if pos else dict(item, serialNo=99, minor=21, employeeNoString="")
        body = dict(AcsEvent=dict(responseStatusStrg="OK" if pos else "MORE", totalMatches=2, InfoList=[entry]))
        return 200, json.dumps(body).replace("}]", ",\r\n}]")

    def push(*args):
        sent.extend(v for _, v in args[-1])
        return dict(ok=True, succeeded_ids=[i for i, _ in args[-1]], failed={}, conn_error=None)

    monkeypatch.setattr(adapter, "_request", request)
    monkeypatch.setattr(poller, "async_session_factory", factory)
    monkeypatch.setattr(poller, "check_all_devices", AsyncMock(return_value=[]))
    monkeypatch.setattr(backup_service, "maybe_run_scheduled_backup", AsyncMock())
    monkeypatch.setattr(device_service, "adapter_for_device", lambda _: adapter)
    monkeypatch.setattr(sql, "_push_batch_sync", push)
    monkeypatch.setattr(alert_stream.alert_stream_manager, "get_connected_device_ids", lambda: {d.id})
    monkeypatch.setattr(alert_stream.alert_stream_manager, "get_slot_busy_device_ids", set)
    poller.reset_poll_watermarks(d.id)
    try:
        await poller.run_poll_once()
        assert d.id not in poller._last_polled_at_by_device and not sent
        await poller.run_poll_once()
        assert calls == [0, 0, 1]
        assert len(sent) == 1 and sent[0]["employee_no"] == "00000042" and sent[0]["door_no"] == 3
        poller._last_poll_mono_by_device[d.id] -= 301
        await poller.run_poll_once()
        assert calls[-2:] == [0, 1] and len(sent) == 1
        stream = alert_stream.parse_hikvision_alert_payload(
            (json.dumps(item)[:-1] + ",}").encode(), "application/json")
        async with factory() as db:
            assert await es.ingest_raw_event_record(db, d, stream[0]) is None
            ev = (await db.scalars(select(AccessEvent))).one()
            assert ev.sql_synced and ev.door_no == 3
    finally:
        poller.reset_poll_watermarks(d.id)
        await engine.dispose()


def test_poll_page_budget_retries_without_watermark_gap():
    dev = 11001
    start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=24)
    end = start + timedelta(hours=24)
    try:
        assert poller._poll_error(SimpleNamespace(events_truncated=True), dev, start, end)
        left, mid, marker, _ = poller._compute_poll_window(dev)
        assert left == start and start < mid < end
        assert dev not in poller._last_polled_at_by_device
        poller._committed_window(dev, {"next_watermark": marker, "end": mid})
        right, stop, _, _ = poller._compute_poll_window(dev)
        assert right == mid + timedelta(seconds=1) and stop >= end
    finally:
        poller.reset_poll_watermarks(dev)


@pytest.mark.asyncio
async def test_manual_routes_accept_full_month_and_reject_overflow(monkeypatch):
    import httpx
    from app.main import app
    from app.core.database import get_db
    from app.core.security import create_access_token, hash_password
    from app.models import User

    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as db:
        dev = Device(name="test", host="example.invalid", is_active=True, status="online")
        db.add_all([dev, User(username="operator", password_hash=hash_password("Fixture123!"), role="ADMIN", is_active=True)])
        await db.commit()
    windows = []

    async def fetch(start_time, end_time):
        windows.append((start_time, end_time))
        return []

    async def session():
        async with factory() as db:
            yield db

    monkeypatch.setattr(device_service, "adapter_for_device", lambda _: SimpleNamespace(fetch_events_raw=fetch))
    monkeypatch.setitem(app.dependency_overrides, get_db, session)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        client.cookies.set("access_token", create_access_token({"sub": "operator"}))
        client.cookies.set("csrf_token", "fixture")
        client.headers["X-CSRF-Token"] = "fixture"
        for url in ("/api/v1/events/sync", f"/api/v1/devices/{dev.id}/sync-events"):
            for hours in (168, 720, 744, 745, -1):
                windows.clear()
                result = await client.post(url, json={"device_id": dev.id, "hours": hours})
                if 0 < hours <= 744:
                    assert result.status_code == 200
                    assert windows[-1][1] - windows[0][0] == timedelta(hours=hours)
                else:
                    assert result.status_code == 422 and not windows
        result = await client.post("/api/v1/events/sync", json={"start":"2026-01-01","end":"2026-02-02"})
        assert result.status_code == 422
    await engine.dispose()

"""Regression tests for:
1. POST /api/v1/events/sync with 2,500+ events (chunked idempotent insert, zero SQLite bind-limit 500)
2. Concurrent poller + POST /api/v1/events/sync with overlapping events (zero IntegrityError / DB lock 500)
3. Person-only event filtering across Manual Sync, Poller, AlertStream, and Webhook
4. Partial device failure resilience & major=5 hardware filter with safe major=0 fallback
"""

import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import delete, func, select

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.access_event import AccessEvent
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.device_sync_log import DeviceSyncLog
from app.models.user import User
from app.services import (
    alert_stream,
    backup_service,
    device_service,
    event_service,
    person_service,
    poller,
    sql_server_service,
)

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_admin(db) -> tuple[User, str, str]:
    u = User(
        username=f"sync_adm_{_uid()}",
        password_hash=hash_password("SyncPass!234"),
        role="ADMIN",
        is_active=True,
    )
    db.add(u)
    await db.flush()
    token = create_access_token({"sub": u.username})
    csrf = f"csrf-{_uid()}"
    return u, token, csrf


async def test_sync_api_2500_plus_events_chunked_idempotent_and_zero_body(db, monkeypatch):
    """POST /api/v1/events/sync handles 2,600+ events cleanly without SQLite bind-variable errors."""
    admin, token, csrf = await _make_admin(db)
    dev = Device(
        name=f"BulkSyncDev-{_uid()}",
        host=f"192.0.2.{uuid.uuid4().int % 200 + 10}",
        port=80,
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

    base_utc = datetime.now(timezone.utc) - timedelta(hours=4)
    raw_batch: list[dict] = []
    # 2,520 valid person events
    for i in range(2520):
        raw_batch.append({
            "serialNo": 100000 + i,
            "time": (base_utc + timedelta(seconds=i * 2)).isoformat(timespec="seconds"),
            "major": 5,
            "minor": 38,
            "employeeNoString": f"{(i % 200) + 1:08d}",
            "name": f"Worker {i % 200}",
            "doorNo": 1,
            "currentVerifyMode": "fingerPrint",
        })
    # 80 non-person events (minor 27, 21, 39, admin, zeros)
    for j in range(80):
        raw_batch.append({
            "serialNo": 200000 + j,
            "time": (base_utc + timedelta(seconds=j * 3)).isoformat(timespec="seconds"),
            "major": 5,
            "minor": 27 if j % 2 == 0 else 39,
            "employeeNoString": "" if j % 3 == 0 else ("00000000" if j % 3 == 1 else "--"),
            "doorNo": 1,
        })

    class BulkFakeAdapter:
        def __init__(self, d: Device):
            self.d = d
            self.auth_failed = False
            self.last_error = None

        async def fetch_events_raw(self, start_time=None, end_time=None):
            if self.d.id == dev.id:
                return list(raw_batch)
            return []

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: BulkFakeAdapter(d))
    monkeypatch.setattr(sql_server_service, "notify_new_events", lambda: None)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            client.cookies.set("access_token", token)
            client.cookies.set("csrf_token", csrf)

            # First sync: 2,520 person events inserted, 80 non-person skipped
            r1 = await client.post(
                "/api/v1/events/sync",
                headers={"X-CSRF-Token": csrf},
                json={"hours": 24, "device_id": dev.id},
            )
            assert r1.status_code == 200, r1.text
            t1 = r1.json()["totals"]
            assert t1["fetched"] == 2600
            assert t1["synced"] == 2520
            assert t1["skipped_no_person"] == 80
            assert t1["skipped_duplicates"] == 0
            assert t1["failed_devices"] == 0

            count_db = (await db.execute(
                select(func.count(AccessEvent.id)).where(AccessEvent.device_id == dev.id)
            )).scalar()
            assert count_db == 2520

            # Second sync: all 2,520 deduplicated, 80 non-person skipped, 0 errors
            r2 = await client.post(
                "/api/v1/events/sync",
                headers={"X-CSRF-Token": csrf},
                json={"hours": 24, "device_id": dev.id},
            )
            assert r2.status_code == 200, r2.text
            t2 = r2.json()["totals"]
            assert t2["synced"] == 0
            assert t2["skipped_no_person"] == 80
            assert t2["skipped_duplicates"] == 2520
            assert t2["failed_devices"] == 0

            # Zero-body POST /api/v1/events/sync works cleanly with default 24h window
            r3 = await client.post(
                "/api/v1/events/sync",
                headers={"X-CSRF-Token": csrf},
            )
            assert r3.status_code == 200, r3.text
            assert r3.json()["status"] == "ok"
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
        await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id == dev.id))
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.delete(dev)
        await db.delete(admin)
        await db.commit()


async def test_concurrent_poller_and_sync_api_overlapping_events(db, monkeypatch):
    """Concurrent poller.run_poll_once() + POST /api/v1/events/sync with overlapping events
    must complete with HTTP 200 and zero IntegrityError or database-locked crashes.
    """
    admin, token, csrf = await _make_admin(db)
    dev = Device(
        name=f"ConcDev-{_uid()}",
        host=f"192.0.2.{uuid.uuid4().int % 200 + 10}",
        port=80,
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
    poller.reset_poll_watermarks(dev.id)

    base_utc = datetime.now(timezone.utc) - timedelta(hours=1)
    shared_events = [
        {
            "serialNo": 300000 + i,
            "time": (base_utc + timedelta(seconds=i * 5)).isoformat(timespec="seconds"),
            "major": 5,
            "minor": 38,
            "employeeNoString": f"{(i % 25) + 1:08d}",
            "name": f"Concurrent User {i % 25}",
            "doorNo": 1,
            "currentVerifyMode": "fingerPrint",
        }
        for i in range(400)
    ]

    class OverlappingAdapter:
        def __init__(self, d: Device):
            self.d = d
            self.auth_failed = False
            self.last_error = None

        async def fetch_events_raw(self, start_time=None, end_time=None):
            if self.d.id != dev.id:
                return []
            # Small async yield to interleave concurrent sync and poller tasks
            await asyncio.sleep(0.02)
            return list(shared_events)

    @asynccontextmanager
    async def fake_session_factory():
        yield db

    async def fake_check_all_devices(_db, skip_busy_applying=True):
        return [{"id": dev.id, "online": True}]

    async def fake_sync_pending(_db, limit=1000):
        return {"synced": 0}

    async def fake_scheduled_backup(_db):
        return None

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: OverlappingAdapter(d))
    monkeypatch.setattr(poller, "async_session_factory", fake_session_factory)
    monkeypatch.setattr(poller, "check_all_devices", fake_check_all_devices)
    monkeypatch.setattr(sql_server_service, "sync_pending_events", fake_sync_pending)
    monkeypatch.setattr(sql_server_service, "notify_new_events", lambda: None)
    monkeypatch.setattr(backup_service, "maybe_run_scheduled_backup", fake_scheduled_backup)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            client.cookies.set("access_token", token)
            client.cookies.set("csrf_token", csrf)

            async def call_sync():
                return await client.post(
                    "/api/v1/events/sync",
                    headers={"X-CSRF-Token": csrf},
                    json={"hours": 24, "device_id": dev.id},
                )

            r_sync1, r_sync2, _ = await asyncio.gather(
                call_sync(),
                call_sync(),
                poller.run_poll_once(),
            )
            assert r_sync1.status_code == 200, r_sync1.text
            assert r_sync2.status_code == 200, r_sync2.text
            assert r_sync1.json()["totals"]["failed_devices"] == 0
            assert r_sync2.json()["totals"]["failed_devices"] == 0

            # Exactly 400 unique events persisted (zero duplicates, zero crashes)
            count_db = (await db.execute(
                select(func.count(AccessEvent.id)).where(AccessEvent.device_id == dev.id)
            )).scalar()
            assert count_db == 400
    finally:
        poller.reset_poll_watermarks(dev.id)
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
        await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id == dev.id))
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.delete(dev)
        await db.delete(admin)
        await db.commit()


async def test_person_only_filtering_across_sync_poller_alertstream_and_webhook(db, monkeypatch):
    """All 4 ingestion paths (Sync, Poller, AlertStream, Webhook) keep ONLY events with a valid Person
    and drop door-sensor / abnormal-open / failed-finger / unregistered-card / system events.
    """
    uid = _uid()
    short_num = str(81000 + (uuid.uuid4().int % 8000))
    padded_emp = short_num.zfill(8)
    known_card = f"CARD-OK-{uid}"

    person = await person_service.create_person(
        db,
        {"employee_no": padded_emp, "full_name": f"Test Person {uid}"},
        card_numbers=[known_card],
    )
    host = f"198.51.100.{uuid.uuid4().int % 200 + 10}"
    dev = Device(
        name=f"FilterDev-{uid}",
        host=host,
        port=80,
        username="admin",
        password="pw",
        is_active=True,
        is_online=True,
        status="online",
        serial=f"SN-FLT-{uid}",
    )
    db.add(dev)
    await db.commit()
    await db.refresh(dev)
    poller.reset_poll_watermarks(dev.id)

    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    # Non-person payloads that MUST be dropped everywhere
    non_person_samples = [
        {"serialNo": 4001, "time": now_iso, "major": 5, "minor": 27, "doorNo": 1},
        {"serialNo": 4002, "time": now_iso, "major": 5, "minor": 27, "employeeNoString": "--", "doorNo": 1},
        {"serialNo": 4003, "time": now_iso, "major": 5, "minor": 27, "employeeNoString": "0", "doorNo": 1},
        {"serialNo": 4004, "time": now_iso, "major": 5, "minor": 27, "employeeNoString": "00000000", "doorNo": 1},
        {"serialNo": 4005, "time": now_iso, "major": 5, "minor": 39, "employeeNoString": "", "doorNo": 1},
        {"serialNo": 4006, "time": now_iso, "major": 5, "minor": 9, "cardNo": f"UNREG-{uid}", "doorNo": 1},
        {"serialNo": 4007, "time": now_iso, "major": 3, "minor": 1049, "employeeNoString": "admin", "doorNo": 1},
        {"serialNo": 4008, "time": now_iso, "major": 3, "minor": 1028, "employeeNoString": "SYSTEM", "doorNo": 1},
        {"serialNo": 4009, "time": now_iso, "major": 5, "minor": 21, "employeeNoString": "null", "doorNo": 1},
        {"serialNo": 4010, "time": now_iso, "major": 5, "minor": 22, "employeeNoString": "undefined", "doorNo": 1},
        {"serialNo": 4011, "time": now_iso, "major": 5, "minor": 23, "employeeNoString": "none", "doorNo": 1},
    ]

    # Valid person payloads that MUST be kept
    valid_sync_events = [
        # 1. Short numeric employee_no -> canonicalized to zfill(8) + Person.full_name
        {"serialNo": 5001, "time": now_iso, "major": 5, "minor": 38, "employeeNoString": short_num, "doorNo": 1},
        # 2. Empty employee_no, registered card -> resolved via PersonCard -> Person
        {"serialNo": 5002, "time": now_iso, "major": 5, "minor": 1, "cardNo": known_card, "doorNo": 1},
        # 3. Denied event with valid employee_no (minor 6) -> kept
        {"serialNo": 5003, "time": now_iso, "major": 5, "minor": 6, "employeeNoString": f"EMP_{uid}", "doorNo": 2},
    ]

    @asynccontextmanager
    async def fake_session_factory():
        yield db

    monkeypatch.setattr(alert_stream, "async_session_factory", fake_session_factory)
    monkeypatch.setattr(sql_server_service, "notify_new_events", lambda: None)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        # Path 1: Sync (sync_device_events / ingest_raw_events_batch)
        res_sync = await event_service.sync_device_events(
            db,
            dev,
            prefetched_raw_events=non_person_samples + valid_sync_events,
        )
        assert res_sync["fetched"] == len(non_person_samples) + len(valid_sync_events)
        assert res_sync["synced"] == 3
        assert res_sync["skipped_no_person"] == len(non_person_samples)
        await db.commit()

        # Path 2: Poller (via sync_device_events prefetched path with another batch)
        poller_batch = [
            {"serialNo": 6001, "time": now_iso, "major": 5, "minor": 27, "employeeNoString": "00000000", "doorNo": 1},
            {"serialNo": 6002, "time": now_iso, "major": 5, "minor": 38, "employeeNoString": padded_emp, "doorNo": 1},
        ]
        res_poll = await event_service.sync_device_events(
            db, dev, prefetched_raw_events=poller_batch, log_when_empty=False,
        )
        assert res_poll["synced"] == 1
        assert res_poll["skipped_no_person"] == 1
        await db.commit()

        # Path 3: AlertStream (_ingest_stream_event)
        mgr = alert_stream.AlertStreamManager()
        assert await mgr._ingest_stream_event(dev.id, {
            "serialNo": 7001, "time": now_iso, "major": 5, "minor": 27, "doorNo": 1,
        }) is False
        assert await mgr._ingest_stream_event(dev.id, {
            "serialNo": 7002, "time": now_iso, "major": 5, "minor": 39, "employeeNoString": "0", "doorNo": 1,
        }) is False
        assert await mgr._ingest_stream_event(dev.id, {
            "serialNo": 7003, "time": now_iso, "major": 5, "minor": 1, "cardNo": known_card, "doorNo": 1,
        }) is True

        # Path 4: Webhook (POST /api/v1/events/hikvision-push)
        transport = httpx.ASGITransport(app=app, client=(host, 45678))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            r_drop = await client.post("/api/v1/events/hikvision-push", json={
                "ipAddress": host,
                "dateTime": now_iso,
                "eventType": "AccessControllerEvent",
                "AccessControllerEvent": {
                    "majorEventType": 5, "subEventType": 27, "serialNo": 8001,
                    "employeeNoString": "00000000", "doorNo": 1,
                },
            })
            assert r_drop.status_code == 200
            assert r_drop.json()["accepted"] == 0
            assert r_drop.json()["skipped"] == 1

            r_keep = await client.post("/api/v1/events/hikvision-push", json={
                "ipAddress": host,
                "dateTime": now_iso,
                "eventType": "AccessControllerEvent",
                "AccessControllerEvent": {
                    "majorEventType": 5, "subEventType": 38, "serialNo": 8002,
                    "employeeNoString": short_num, "doorNo": 1,
                },
            })
            assert r_keep.status_code == 200
            assert r_keep.json()["accepted"] == 1

        rows = list((await db.execute(
            select(AccessEvent).where(AccessEvent.device_id == dev.id).order_by(AccessEvent.event_id)
        )).scalars().all())
        assert len(rows) == 6
        assert all(bool(r.employee_no) for r in rows)
        by_eid = {r.event_id: r for r in rows}
        assert by_eid[f"dev{dev.id}:5001"].employee_no == padded_emp
        assert by_eid[f"dev{dev.id}:5001"].person_name == person.full_name
        assert by_eid[f"dev{dev.id}:5002"].employee_no == padded_emp
        assert by_eid[f"dev{dev.id}:5002"].person_name == person.full_name
        assert by_eid[f"dev{dev.id}:5003"].employee_no == f"EMP_{uid}"
        assert by_eid[f"dev{dev.id}:5003"].event_type == "ACCESS_DENIED"
        assert by_eid[f"dev{dev.id}:7003"].employee_no == padded_emp
        assert by_eid[f"dev{dev.id}:8002"].employee_no == padded_emp
    finally:
        poller.reset_poll_watermarks(dev.id)
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
        await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id == dev.id))
        await person_service.delete_person(db, person.id)
        await db.delete(dev)
        await db.commit()


async def test_sync_api_partial_device_failure_resilience_and_major5_fallback(db, monkeypatch):
    """When 1 of 3 devices fails/times out AND sql_server notify raises, POST /api/v1/events/sync
    still returns HTTP 200 with per-device error summary, and major=5 falls back to major=0 on HTTP 400.
    """
    admin, token, csrf = await _make_admin(db)
    uid = _uid()
    dev_ok = Device(
        name=f"ResOK-{uid}", host="192.0.2.61", port=80, username="admin", password="pw",
        is_active=True, is_online=True, status="online",
    )
    dev_fb = Device(
        name=f"ResFB-{uid}", host="192.0.2.62", port=80, username="admin", password="pw",
        is_active=True, is_online=True, status="online",
    )
    dev_err = Device(
        name=f"ResERR-{uid}", host="192.0.2.63", port=80, username="admin", password="pw",
        is_active=True, is_online=True, status="online",
    )
    db.add_all([dev_ok, dev_fb, dev_err])
    await db.commit()
    for d in (dev_ok, dev_fb, dev_err):
        await db.refresh(d)

    majors_seen: dict[str, list[int]] = {"ok": [], "fb": []}
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def handler_ok(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 5}}})
        if request.url.path == "/ISAPI/AccessControl/AcsEvent":
            cond = json.loads(request.content.decode("utf-8"))["AcsEventCond"]
            majors_seen["ok"].append(int(cond["major"]))
            return httpx.Response(200, json={"AcsEvent": {
                "responseStatusStrg": "OK",
                "totalMatches": 2,
                "InfoList": [
                    {"serialNo": 901, "time": now_iso, "major": 5, "minor": 38, "employeeNoString": "EMP_OK_1", "doorNo": 1},
                    {"serialNo": 902, "time": now_iso, "major": 5, "minor": 27, "doorNo": 1},
                ],
            }})
        return httpx.Response(404)

    def handler_fb(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 10}}})
        if request.url.path == "/ISAPI/AccessControl/AcsEvent":
            cond = json.loads(request.content.decode("utf-8"))["AcsEventCond"]
            mj = int(cond["major"])
            majors_seen["fb"].append(mj)
            if mj == 5:
                return httpx.Response(400, json={"subStatusCode": "badJsonContent"})
            return httpx.Response(200, json={"AcsEvent": {
                "responseStatusStrg": "OK",
                "totalMatches": 1,
                "InfoList": [
                    {"serialNo": 903, "time": now_iso, "major": 5, "minor": 38, "employeeNoString": "EMP_FB_1", "doorNo": 1},
                ],
            }})
        return httpx.Response(404)

    class BrokenAdapter:
        auth_failed = False
        last_error = None

        async def fetch_events_raw(self, start_time=None, end_time=None):
            raise httpx.ConnectTimeout("simulated unreachable controller")

    def fake_adapter_for_device(d: Device):
        if d.id == dev_ok.id:
            return HikvisionAdapter(d, transport=httpx.MockTransport(handler_ok))
        if d.id == dev_fb.id:
            return HikvisionAdapter(d, transport=httpx.MockTransport(handler_fb))
        return BrokenAdapter()

    def broken_sql_notify():
        raise RuntimeError("SQL Server worker temporarily unavailable")

    monkeypatch.setattr(device_service, "adapter_for_device", fake_adapter_for_device)
    monkeypatch.setattr(sql_server_service, "notify_new_events", broken_sql_notify)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            client.cookies.set("access_token", token)
            client.cookies.set("csrf_token", csrf)

            r = await client.post(
                "/api/v1/events/sync",
                headers={"X-CSRF-Token": csrf},
                json={"hours": 24, "device_ids": [dev_ok.id, dev_fb.id, dev_err.id]},
            )
            assert r.status_code == 200, r.text
            body = r.json()
            assert body["status"] == "ok"
            totals = body["totals"]
            assert totals["synced"] == 2
            assert totals["skipped_no_person"] == 1
            assert totals["failed_devices"] == 1

            by_id = {d["device_id"]: d for d in body["devices"]}
            assert by_id[dev_ok.id]["status"] == "COMPLETED"
            assert by_id[dev_ok.id]["synced"] == 1
            assert by_id[dev_fb.id]["status"] == "COMPLETED"
            assert by_id[dev_fb.id]["synced"] == 1
            assert by_id[dev_err.id]["status"] == "FAILED"
            assert "ConnectTimeout" in (by_id[dev_err.id]["error"] or "")

            # Confirm major=5 used by default and fallback to major=0 happened on HTTP 400
            assert majors_seen["ok"] == [5]
            assert majors_seen["fb"] == [5, 0]
    finally:
        app.dependency_overrides.pop(get_db, None)
        ids = [dev_ok.id, dev_fb.id, dev_err.id]
        await db.execute(delete(AccessEvent).where(AccessEvent.device_id.in_(ids)))
        await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id.in_(ids)))
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.execute(delete(Device).where(Device.id.in_(ids)))
        await db.delete(admin)
        await db.commit()

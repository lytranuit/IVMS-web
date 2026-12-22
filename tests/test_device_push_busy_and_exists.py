"""Regression tests for:
1. UserInfo/Record HTTP 400 employeeNoAlreadyExist (errorCode 1610637344) -> automatic update
   fallback (UserInfo/Modify -> UserInfo/SetUp) preserving full multi-door rights (e.g. doors 1,2,4).
2. Transient HTTP 400 deviceBusy (statusCode=2 / statusString="Device Busy" / subStatusCode="deviceBusy")
   progressive/exponential backoff retries across FingerPrintDownload, FingerPrint/SetUp, UserInfo,
   CardInfo, and FDLib, plus inter-fingerprint pacing on DS-K2604T.
3. Per-device sequential write locking and background Poller / Fast-Poll / /doors yielding
   for single-person sync (sync_person_to_devices, push_person_to_device, revoke) and
   Esign-GMP delta integration (/api/v1/integrations/apply-access-changes).
"""

import asyncio
import json
import uuid
from contextlib import asynccontextmanager

import httpx
import pytest
from sqlalchemy import delete

from app.adapters.hikvision_adapter import (
    HikvisionAdapter,
    _is_device_busy_response,
    _is_employee_already_exist_response,
)
from app.core.database import get_db
from app.core.security import hash_password
from app.main import app
from app.models.device import Device
from app.models.person_sync_log import PersonSyncLog
from app.services import (
    access_group_service,
    api_key_service,
    device_service,
    person_service,
    poller,
)


def _uid() -> str:
    return uuid.uuid4().hex[:8]


DEVICE_BUSY_FP_BODY = {
    "requestURL": "/ISAPI/AccessControl/FingerPrintDownload?format=json",
    "statusCode": 2,
    "statusString": "Device Busy",
    "subStatusCode": "deviceBusy",
    "errorCode": 536870914,
    "errorMsg": "deviceBusy",
}

EMPLOYEE_EXISTS_BODY = {
    "requestURL": "/ISAPI/AccessControl/UserInfo/Record?format=json",
    "statusCode": 6,
    "statusString": "Invalid Content",
    "subStatusCode": "employeeNoAlreadyExist",
    "errorCode": 1610637344,
    "errorMsg": "employeeNoAlreadyExist",
}


# ============================================================================
# 1. Response Classifier Unit Tests
# ============================================================================


def test_response_classifiers_busy_and_already_exist():
    assert _is_device_busy_response(400, json.dumps(DEVICE_BUSY_FP_BODY)) is True
    assert _is_device_busy_response(400, '{"statusString": "Device Busy"}') is True
    assert _is_device_busy_response(503, "Service Unavailable") is True
    assert _is_device_busy_response(400, "<ResponseStatus><statusCode>2</statusCode></ResponseStatus>") is True
    assert _is_device_busy_response(400, json.dumps(EMPLOYEE_EXISTS_BODY)) is False
    assert _is_device_busy_response(200, '{"statusCode": 1, "statusString": "OK"}') is False

    assert _is_employee_already_exist_response(400, json.dumps(EMPLOYEE_EXISTS_BODY)) is True
    assert _is_employee_already_exist_response(400, '{"errorCode": 1610637344}') is True
    assert _is_employee_already_exist_response(400, "<ResponseStatus><errorCode>1610637344</errorCode></ResponseStatus>") is True
    assert _is_employee_already_exist_response(400, json.dumps(DEVICE_BUSY_FP_BODY)) is False
    assert _is_employee_already_exist_response(500, '{"errorCode": 1610637344}') is False


# ============================================================================
# 2. employeeNoAlreadyExist -> Modify / SetUp Fallback Preserving Doors 1,2,4
# ============================================================================


async def test_create_person_employee_already_exist_falls_back_to_modify_preserving_doors_1_2_4():
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        calls.append({"method": request.method, "path": path, "body": body})
        if request.method == "POST" and path == "/ISAPI/AccessControl/UserInfo/Record":
            return httpx.Response(400, json=EMPLOYEE_EXISTS_BODY)
        if request.method == "PUT" and path == "/ISAPI/AccessControl/UserInfo/Modify":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.201", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.create_person(
        "00000398",
        "NGUYEN HA GIANG",
        validity_start="2026-06-05T00:00:00",
        validity_end="2036-06-04T23:59:59",
        door_rights=[1, 2, 4],
        right_plan={1: "1", 2: "2", 4: "1"},
        plan_template_no="1",
        gender="female",
    )

    assert ok is True
    assert adapter.last_error is None
    assert [(c["method"], c["path"]) for c in calls] == [
        ("POST", "/ISAPI/AccessControl/UserInfo/Record"),
        ("PUT", "/ISAPI/AccessControl/UserInfo/Modify"),
    ]
    mod_info = calls[1]["body"]["UserInfo"]
    assert mod_info["employeeNo"] == "00000398"
    assert mod_info["name"] == "NGUYEN HA GIANG"
    assert mod_info["doorRight"] == "1,2,4"
    assert mod_info["RightPlan"] == [
        {"doorNo": 1, "planTemplateNo": "1"},
        {"doorNo": 2, "planTemplateNo": "2"},
        {"doorNo": 4, "planTemplateNo": "1"},
    ]
    assert mod_info["gender"] == "female"
    assert mod_info["Valid"]["beginTime"] == "2026-06-05T00:00:00"
    assert mod_info["Valid"]["endTime"] == "2036-06-04T23:59:59"


async def test_create_person_already_exist_falls_back_to_setup_when_modify_fails_preserving_doors():
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        calls.append({"method": request.method, "path": path, "body": body})
        if request.method == "POST" and path == "/ISAPI/AccessControl/UserInfo/Record":
            # Only errorCode 1610637344 present (no subStatusCode string)
            return httpx.Response(400, json={"statusCode": 6, "errorCode": 1610637344})
        if request.method == "PUT" and path == "/ISAPI/AccessControl/UserInfo/Modify":
            return httpx.Response(404, json={"subStatusCode": "notSupport"})
        if request.method == "PUT" and path == "/ISAPI/AccessControl/UserInfo/SetUp":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.202", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.create_person(
        "00000398",
        "NGUYEN HA GIANG",
        door_rights=[1, 2, 4],
        right_plan={1: "1", 2: "1", 4: "1"},
    )

    assert ok is True
    assert adapter.last_error is None
    assert [(c["method"], c["path"]) for c in calls] == [
        ("POST", "/ISAPI/AccessControl/UserInfo/Record"),
        ("PUT", "/ISAPI/AccessControl/UserInfo/Modify"),
        ("PUT", "/ISAPI/AccessControl/UserInfo/SetUp"),
    ]
    setup_info = calls[2]["body"]["UserInfo"]
    assert setup_info["doorRight"] == "1,2,4"
    assert [rp["doorNo"] for rp in setup_info["RightPlan"]] == [1, 2, 4]


async def test_create_person_already_exist_fallback_retries_device_busy(monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(sec: float):
        sleeps.append(sec)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    modify_attempts = 0
    sent_door_rights: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal modify_attempts
        path = request.url.path
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        if request.method == "POST" and path == "/ISAPI/AccessControl/UserInfo/Record":
            return httpx.Response(400, json=EMPLOYEE_EXISTS_BODY)
        if request.method == "PUT" and path == "/ISAPI/AccessControl/UserInfo/Modify":
            modify_attempts += 1
            sent_door_rights.append(body["UserInfo"]["doorRight"])
            if modify_attempts == 1:
                return httpx.Response(400, json={
                    "requestURL": "/ISAPI/AccessControl/UserInfo/Modify?format=json",
                    "statusCode": 2,
                    "statusString": "Device Busy",
                    "subStatusCode": "deviceBusy",
                })
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.203", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.create_person("00000398", "NGUYEN HA GIANG", door_rights=[1, 2, 4])
    assert ok is True
    assert modify_attempts == 2
    assert sent_door_rights == ["1,2,4", "1,2,4"]
    assert sleeps == [adapter._busy_retry_delays[0]]


# ============================================================================
# 3. deviceBusy Retry / Backoff & Pacing on FingerPrintDownload and Push APIs
# ============================================================================


async def test_push_fingerprint_retries_device_busy_on_fingerprint_download_and_paces(monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(sec: float):
        sleeps.append(sec)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    calls: list[str] = []
    fp_download_attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fp_download_attempts
        path = request.url.path
        calls.append(path)
        if path == "/ISAPI/AccessControl/FingerPrintCfg/capabilities":
            return httpx.Response(200, json={
                "FingerPrintCfg": {
                    "enableCardReader": {"@min": 1, "@max": 8},
                    "fingerPrintID": {"@min": 1, "@max": 10},
                    "fingerType": {"@opt": "normalFP,hijackFP"},
                    "isSupportSetUp": True,
                }
            })
        if path == "/ISAPI/AccessControl/AcsWorkStatus":
            return httpx.Response(200, json={
                "AcsWorkStatus": {"cardReaderOnlineStatus": [1, 3, 5, 7]}
            })
        if path == "/ISAPI/AccessControl/FingerPrint/SetUp":
            return httpx.Response(404, json={"subStatusCode": "notSupport"})
        if path == "/ISAPI/AccessControl/FingerPrintDownload":
            fp_download_attempts += 1
            # FP #1 hits deviceBusy twice then succeeds on attempt 3
            if fp_download_attempts in (1, 2):
                return httpx.Response(400, json=DEVICE_BUSY_FP_BODY)
            # FP #2 hits deviceBusy once (attempt 4) then succeeds on attempt 5
            if fp_download_attempts == 4:
                return httpx.Response(400, json=DEVICE_BUSY_FP_BODY)
            body = json.loads(request.content.decode("utf-8"))
            readers = body["FingerPrintCfg"]["enableCardReader"]
            return httpx.Response(200, json={
                "FingerPrintStatus": {
                    "StatusList": [
                        {"id": r, "cardReaderRecvStatus": 1, "errorMsg": "ok"}
                        for r in readers
                    ],
                    "totalStatus": 1,
                }
            })
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.204", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    r1 = await adapter.push_user_fingerprint(
        "00000398", 1, "TPL_FP_1", card_reader_nos=[1, 2, 3, 4, 5, 6, 7, 8]
    )
    assert r1["ok"] is True and r1["skipped"] is False
    # Backoff delays for 2 busy retries on FP #1: 0.4s then 0.8s
    assert sleeps == [0.4, 0.8]
    assert adapter._fp_setup_unsupported is True

    sleeps.clear()
    calls.clear()

    # Second fingerprint push: skips cached-unsupported FingerPrint/SetUp, applies inter-FP pacing, retries 1 busy
    r2 = await adapter.push_user_fingerprint(
        "00000398", 2, "TPL_FP_2", card_reader_nos=[1, 2, 3, 4, 5, 6, 7, 8]
    )
    assert r2["ok"] is True and r2["skipped"] is False
    assert "/ISAPI/AccessControl/FingerPrint/SetUp" not in calls
    assert calls.count("/ISAPI/AccessControl/FingerPrintDownload") == 2
    # First sleep is inter-FP pacing (<= _fp_pacing_delay), second sleep is first busy backoff (0.4s)
    assert len(sleeps) == 2
    assert 0 < sleeps[0] <= adapter._fp_pacing_delay
    assert sleeps[1] == 0.4


async def test_push_fingerprint_exhausts_device_busy_and_stops_cleanly(monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(sec: float):
        sleeps.append(sec)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        path = request.url.path
        if path == "/ISAPI/AccessControl/FingerPrintCfg/capabilities":
            return httpx.Response(200, json={
                "FingerPrintCfg": {
                    "enableCardReader": {"@min": 1, "@max": 8},
                    "fingerPrintID": {"@min": 1, "@max": 10},
                    "fingerType": {"@opt": "normalFP"},
                }
            })
        if path == "/ISAPI/AccessControl/FingerPrint/SetUp":
            return httpx.Response(404, json={"subStatusCode": "notSupport"})
        if path == "/ISAPI/AccessControl/FingerPrintDownload":
            attempts += 1
            return httpx.Response(400, json=DEVICE_BUSY_FP_BODY)
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.205", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    res = await adapter.push_user_fingerprint("00000398", 1, "TPL_BUSY", card_reader_nos=[1])
    assert res["ok"] is False and res["skipped"] is False
    assert "deviceBusy" in res["message"]
    assert attempts == 1 + len(adapter._busy_retry_delays)
    assert sleeps == list(adapter._busy_retry_delays)


async def test_device_busy_retry_on_user_card_and_face_apis_and_no_retry_on_401(monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(sec: float):
        sleeps.append(sec)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    counts: dict[str, int] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        key = f"{request.method} {request.url.path}"
        counts[key] = counts.get(key, 0) + 1
        path = request.url.path

        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={"CardInfo": {"maxResults": 5}})
        if path == "/ISAPI/Intelligent/FDLib/capabilities":
            return httpx.Response(200, json={"FDMaxNum": 1})

        # First call to each write endpoint returns deviceBusy, second succeeds
        if path in (
            "/ISAPI/AccessControl/UserInfo/Modify",
            "/ISAPI/AccessControl/UserInfo/Record",
            "/ISAPI/AccessControl/CardInfo/SetUp",
            "/ISAPI/Intelligent/FDLib/FDSetUp",
        ):
            if counts[key] == 1:
                return httpx.Response(400, json={
                    "statusCode": 2,
                    "statusString": "Device Busy",
                    "subStatusCode": "deviceBusy",
                })
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})

        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.206", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    assert await adapter.update_person("00000398", "NGUYEN HA GIANG", door_rights=[1, 2, 4]) is True
    assert await adapter.create_person("00000399", "NEW USER", door_rights=[1, 2]) is True
    assert await adapter.set_card("00000398", "99887766", door_rights=[1, 2, 4]) is True
    face_res = await adapter.upload_face_detailed("00000398", image_bytes=b"\xff\xd8\xff\xd9")
    assert face_res["ok"] is True

    assert counts["PUT /ISAPI/AccessControl/UserInfo/Modify"] == 2
    assert counts["POST /ISAPI/AccessControl/UserInfo/Record"] == 2
    assert counts["PUT /ISAPI/AccessControl/CardInfo/SetUp"] == 2
    assert counts["POST /ISAPI/Intelligent/FDLib/FDSetUp"] == 2
    assert len(sleeps) == 4

    # Circuit breaker: 401 must NEVER trigger busy retry
    auth_calls = 0

    def auth_handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_calls
        auth_calls += 1
        return httpx.Response(401, text="Unauthorized")

    ad_401 = HikvisionAdapter(
        {"host": "192.0.2.207", "port": 80, "username": "admin", "password": "bad"},
        transport=httpx.MockTransport(auth_handler),
    )
    sleeps.clear()
    assert await ad_401.update_person("00000398", "NGUYEN HA GIANG", door_rights=[1, 2, 4]) is False
    assert ad_401.auth_failed is True
    assert sleeps == []


# ============================================================================
# 4. Single-Person Sync Lock + Poller / Fast-Poll / /doors Yielding
# ============================================================================


async def test_single_person_sync_holds_device_lock_yields_pollers_and_serializes(db, monkeypatch):
    uid = _uid()
    dev = Device(
        name=f"LockAC-{uid}",
        host=f"10.24.1.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        supports_face=False,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()

    p1 = await person_service.create_person(db, {"employee_no": f"SP1_{uid}", "full_name": "Single Sync One"})
    p2 = await person_service.create_person(db, {"employee_no": f"SP2_{uid}", "full_name": "Single Sync Two"})
    grp = await access_group_service.create_group(db, {
        "name": f"SingleLockGrp-{uid}",
        "doors": [{"device_id": dev.id, "door_no": 1}, {"device_id": dev.id, "door_no": 2}],
        "member_ids": [p1.id, p2.id],
    })
    await db.flush()

    in_flight_started = asyncio.Event()
    release_first = asyncio.Event()
    active_count = 0
    max_concurrent = 0
    busy_observations: dict[str, bool] = {}

    class _LockProbeAdapter:
        auth_failed = False
        last_error = None

        async def update_person(self, emp, name, **kwargs):
            nonlocal active_count, max_concurrent
            active_count += 1
            max_concurrent = max(max_concurrent, active_count)
            try:
                if emp == p1.employee_no:
                    busy_observations["by_obj"] = access_group_service.is_device_busy_applying(dev)
                    busy_observations["by_id"] = access_group_service.is_device_busy_applying(dev.id)
                    busy_observations["by_host"] = access_group_service.is_device_busy_applying(dev.host)
                    in_flight_started.set()
                    await release_first.wait()
                return True
            finally:
                active_count -= 1

        async def create_person(self, emp, name, **kwargs):
            return True

        async def set_card(self, *args, **kwargs):
            return True

        async def push_user_fingerprint(self, *args, **kwargs):
            return {"ok": True, "skipped": False, "message": "ok"}

        async def get_door_statuses(self, door_count=None, timeout=4.0):
            raise AssertionError("get_door_statuses must yield while single-person sync holds lock")

        async def get_health(self):
            raise AssertionError("get_health must yield while single-person sync holds lock")

        async def fetch_events_raw(self, **kwargs):
            raise AssertionError("fetch_events_raw must yield while single-person sync holds lock")

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _LockProbeAdapter())

    @asynccontextmanager
    async def _sf():
        yield db

    monkeypatch.setattr(poller, "async_session_factory", _sf)

    try:
        # Start single-person sync #1 and wait until it is inside update_person()
        snap1 = person_service._build_person_snapshot(p1)
        snap2 = person_service._build_person_snapshot(p2)
        t1 = asyncio.create_task(
            person_service._push_person_snapshot_to_device(snap1, dev, [1, 2], {1: "1", 2: "1"}, "1")
        )
        await asyncio.wait_for(in_flight_started.wait(), timeout=5.0)

        # Verify all is_device_busy_applying() forms are True
        assert busy_observations == {"by_obj": True, "by_id": True, "by_host": True}
        assert access_group_service.is_device_busy_applying(dev) is True
        assert access_group_service.is_device_busy_applying(dev.id) is True

        # Start concurrent single-person sync #2 on the SAME controller -> must queue behind t1!
        t2 = asyncio.create_task(
            person_service._push_person_snapshot_to_device(snap2, dev, [1, 2], {1: "1", 2: "1"}, "1")
        )
        await asyncio.sleep(0.05)
        assert not t2.done()
        assert max_concurrent == 1

        # Background Fast-Poll, /doors live status, and check_all_devices must ALL yield!
        fp_res = await poller.run_fast_poll_once(device_ids=[dev.id])
        assert fp_res["polled"] == 0 and dev.id not in fp_res["device_ids"]

        door_res = await device_service.get_device_door_statuses(dev)
        assert door_res["ok"] is True and door_res["skipped"] is True and door_res["busy_applying"] is True

        probes = await device_service.check_all_devices(db, update=False, skip_busy_applying=True)
        mine = next(p for p in probes if p["id"] == dev.id)
        assert mine["skipped"] is True and mine["busy_applying"] is True

        # Release sync #1 -> sync #2 completes sequentially, lock & busy flags cleared
        release_first.set()
        res1, res2 = await asyncio.gather(t1, t2)
        assert res1["ok"] is True, res1["logs"]
        assert res2["ok"] is True, res2["logs"]
        assert max_concurrent == 1
        assert access_group_service.is_device_busy_applying(dev) is False
        assert access_group_service.is_device_busy_applying(dev.id) is False
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id.in_([p1.id, p2.id])))
        await access_group_service.delete_group(db, grp.id)
        await person_service.delete_person(db, p1.id)
        await person_service.delete_person(db, p2.id)
        await db.delete(dev)
        await db.commit()


# ============================================================================
# 5. End-to-End Integration Scenario Matching 00000398 (A.HOR.3, A.MF1.F1.2, A.MF1.F1.4)
# ============================================================================


async def test_integration_apply_recovers_from_busy_and_already_exist_on_3_controllers(db, monkeypatch):
    async def fast_sleep(_sec: float):
        return None

    monkeypatch.setattr(asyncio, "sleep", fast_sleep)

    uid = _uid()
    key_obj, raw_api_key = await api_key_service.create_api_key(db, f"BusyKey_{uid}", "ADMIN")

    dev_hor3 = Device(
        name=f"A.HOR.3-{uid}", host=f"10.24.2.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    dev_f12 = Device(
        name=f"A.MF1.F1.2-{uid}", host=f"10.24.3.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    dev_f14 = Device(
        name=f"A.MF1.F1.4-{uid}", host=f"10.24.4.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    db.add_all([dev_hor3, dev_f12, dev_f14])
    await db.flush()

    emp_no = f"0000{str(uuid.uuid4().int % 9000 + 1000)}"
    person = await person_service.create_person(db, {
        "employee_no": emp_no,
        "full_name": "NGUYEN HA GIANG",
        "gender": "female",
    })
    await person_service.add_fingerprint(db, person.id, {"finger_no": 1, "template_data": "TPL_1"})
    await person_service.add_fingerprint(db, person.id, {"finger_no": 2, "template_data": "TPL_2"})

    stt = 850 + (uuid.uuid4().int % 40)
    grp = await access_group_service.create_group(db, {
        "name": f"Grp398-{uid}",
        "description": f"[STT {stt}] Test 3 controllers",
        "doors": [
            {"device_id": dev_hor3.id, "door_no": 2},
            {"device_id": dev_hor3.id, "door_no": 3},
            {"device_id": dev_f12.id, "door_no": 1},
            {"device_id": dev_f12.id, "door_no": 2},
            {"device_id": dev_f12.id, "door_no": 4},
            {"device_id": dev_f14.id, "door_no": 1},
            {"device_id": dev_f14.id, "door_no": 2},
            {"device_id": dev_f14.id, "door_no": 3},
            {"device_id": dev_f14.id, "door_no": 4},
        ],
        "member_ids": [],
    })
    await db.flush()

    observed_busy_by_id: dict[int, bool] = {}
    final_f12_door_rights: list[str] = []

    def _make_adapter(d: Device) -> HikvisionAdapter:
        state = {"modify_calls": 0, "fp_calls": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            observed_busy_by_id[d.id] = (
                observed_busy_by_id.get(d.id, False)
                or access_group_service.is_device_busy_applying(d.id)
            )
            path = request.url.path
            if path == "/ISAPI/AccessControl/FingerPrintCfg/capabilities":
                return httpx.Response(200, json={
                    "FingerPrintCfg": {
                        "enableCardReader": {"@min": 1, "@max": 8},
                        "fingerPrintID": {"@min": 1, "@max": 10},
                        "fingerType": {"@opt": "normalFP"},
                    }
                })
            if path == "/ISAPI/AccessControl/AcsWorkStatus":
                readers = [1, 3, 7] if d.id == dev_f12.id else [1, 3, 5, 7]
                return httpx.Response(200, json={"AcsWorkStatus": {"cardReaderOnlineStatus": readers}})
            if path == "/ISAPI/AccessControl/FingerPrint/SetUp":
                return httpx.Response(404, json={"subStatusCode": "notSupport"})

            if path == "/ISAPI/AccessControl/UserInfo/Modify":
                state["modify_calls"] += 1
                body = json.loads(request.content.decode("utf-8"))
                if d.id == dev_f12.id:
                    final_f12_door_rights.append(body["UserInfo"]["doorRight"])
                    # First Modify fails with non-busy 500 -> triggers Record -> employeeNoAlreadyExist -> Modify recovery!
                    if state["modify_calls"] == 1:
                        return httpx.Response(500, json={"statusCode": 3, "subStatusCode": "deviceError"})
                return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})

            if path == "/ISAPI/AccessControl/UserInfo/Record":
                return httpx.Response(400, json=EMPLOYEE_EXISTS_BODY)

            if path == "/ISAPI/AccessControl/FingerPrintDownload":
                state["fp_calls"] += 1
                body = json.loads(request.content.decode("utf-8"))
                readers = body["FingerPrintCfg"]["enableCardReader"]
                # A.HOR.3: 1 busy on 2nd FP; A.MF1.F1.4: 2 busies on FP #1 and 1 busy on FP #2
                if d.id == dev_hor3.id and state["fp_calls"] == 2:
                    return httpx.Response(400, json=DEVICE_BUSY_FP_BODY)
                if d.id == dev_f14.id and state["fp_calls"] in (1, 2, 4):
                    return httpx.Response(400, json=DEVICE_BUSY_FP_BODY)
                return httpx.Response(200, json={
                    "FingerPrintStatus": {
                        "StatusList": [{"id": r, "cardReaderRecvStatus": 1, "errorMsg": "ok"} for r in readers],
                        "totalStatus": 1,
                    }
                })

            return httpx.Response(404, json={"subStatusCode": "notSupport"})

        return HikvisionAdapter(d, transport=httpx.MockTransport(handler))

    monkeypatch.setattr(device_service, "adapter_for_device", _make_adapter)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers={"X-API-Key": raw_api_key},
                json={
                    "request_ref": f"CR-398-{uid}",
                    "sync_to_devices": True,
                    "changes": [{"employee_no": emp_no, "stt": stt, "grant": True}],
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["ok"] is True, data
            assert data["summary"]["device_ops_succeeded"] == 3
            assert data["summary"]["device_ops_failed"] == 0
            assert all(r["ok"] is True for r in data["device_results"])

        # A.MF1.F1.2 preserved full doors "1,2,4" on both initial Modify and Record->Modify fallback
        assert final_f12_door_rights == ["1,2,4", "1,2,4"]
        # All 3 devices were registered in _ACTIVE_APPLY_DEVICE_IDS during execution and cleared after
        assert observed_busy_by_id == {dev_hor3.id: True, dev_f12.id: True, dev_f14.id: True}
        assert not any(access_group_service.is_device_busy_applying(d.id) for d in (dev_hor3, dev_f12, dev_f14))
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id == person.id))
        await access_group_service.delete_group(db, grp.id)
        await person_service.delete_person(db, person.id)
        await db.delete(key_obj)
        await db.delete(dev_hor3)
        await db.delete(dev_f12)
        await db.delete(dev_f14)
        await db.commit()


async def test_push_person_to_device_and_revoke_hold_device_lock(db, monkeypatch):
    uid = _uid()
    dev = Device(
        name=f"PushRevAC-{uid}",
        host=f"10.24.5.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        supports_face=False,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()

    person = await person_service.create_person(db, {
        "employee_no": f"PR_{uid}",
        "full_name": "Push Revoke Lock",
    })
    grp = await access_group_service.create_group(db, {
        "name": f"PushRevGrp-{uid}",
        "doors": [{"device_id": dev.id, "door_no": 1}, {"device_id": dev.id, "door_no": 4}],
        "member_ids": [person.id],
    })
    await db.flush()

    observed: list[tuple[str, bool, bool]] = []

    class _ObserveAdapter:
        auth_failed = False
        last_error = None

        async def update_person(self, emp, name, **kwargs):
            observed.append((
                "push_user",
                access_group_service.is_device_busy_applying(dev),
                access_group_service.is_device_busy_applying(dev.id),
            ))
            return True

        async def set_card(self, *args, **kwargs):
            return True

        async def push_user_fingerprint(self, *args, **kwargs):
            return {"ok": True, "skipped": False, "message": "ok"}

        async def delete_card(self, emp, card_no=None):
            return True

        async def delete_face(self, emp):
            return True

        async def delete_person(self, emp):
            observed.append((
                "revoke_user",
                access_group_service.is_device_busy_applying(dev),
                access_group_service.is_device_busy_applying(dev.id),
            ))
            return True

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _ObserveAdapter())

    try:
        push_res = await person_service.push_person_to_device(db, person, dev)
        assert push_res["ok"] is True
        assert access_group_service.is_device_busy_applying(dev) is False

        rev_res = await person_service.revoke_person_access(db, person, device_ids=[dev.id])
        assert rev_res["ok"] is True
        assert access_group_service.is_device_busy_applying(dev) is False

        assert observed == [
            ("push_user", True, True),
            ("revoke_user", True, True),
        ]
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id == person.id))
        await access_group_service.delete_group(db, grp.id)
        await person_service.delete_person(db, person.id)
        await db.delete(dev)
        await db.commit()


async def test_apply_all_recovers_from_employee_already_exist_and_fingerprint_busy(db, monkeypatch):
    async def fast_sleep(_sec: float):
        return None

    monkeypatch.setattr(asyncio, "sleep", fast_sleep)

    uid = _uid()
    dev = Device(
        name=f"ApplyAllAC-{uid}",
        host=f"10.24.6.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        model="DS-K2604T",
        door_count=4,
        supports_face=False,
        is_active=True,
        is_online=True,
        status="online",
    )
    db.add(dev)
    await db.flush()

    person = await person_service.create_person(db, {
        "employee_no": f"AA_{uid}",
        "full_name": "Apply All Recovery",
    })
    await person_service.add_fingerprint(db, person.id, {"finger_no": 1, "template_data": "TPL_AA_1"})
    await person_service.add_fingerprint(db, person.id, {"finger_no": 2, "template_data": "TPL_AA_2"})
    await db.refresh(person, ["fingerprints"])

    grp = await access_group_service.create_group(db, {
        "name": f"ApplyAllGrp-{uid}",
        "doors": [
            {"device_id": dev.id, "door_no": 1},
            {"device_id": dev.id, "door_no": 2},
            {"device_id": dev.id, "door_no": 4},
        ],
        "member_ids": [person.id],
    })
    await db.flush()

    modify_doors: list[str] = []
    fp_download_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fp_download_calls
        path = request.url.path
        if path == "/ISAPI/AccessControl/UserInfo/capabilities":
            return httpx.Response(200, json={"UserInfo": {"UserInfoSearchCond": {"maxResults": {"@max": 10}}}})
        if path == "/ISAPI/AccessControl/UserInfo/Search":
            # Pre-scan misses the user -> Apply All sets is_new_user=True and calls UserInfo/Record first
            return httpx.Response(200, json={"UserInfoSearch": {"responseStatusStrg": "NO MATCH", "totalMatches": 0, "UserInfo": []}})
        if path == "/ISAPI/AccessControl/UserInfo/Record":
            return httpx.Response(400, json=EMPLOYEE_EXISTS_BODY)
        if path == "/ISAPI/AccessControl/UserInfo/Modify":
            body = json.loads(request.content.decode("utf-8"))
            modify_doors.append(body["UserInfo"]["doorRight"])
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path == "/ISAPI/AccessControl/FingerPrintCfg/capabilities":
            return httpx.Response(200, json={
                "FingerPrintCfg": {
                    "enableCardReader": {"@min": 1, "@max": 8},
                    "fingerPrintID": {"@min": 1, "@max": 10},
                    "fingerType": {"@opt": "normalFP"},
                }
            })
        if path == "/ISAPI/AccessControl/AcsWorkStatus":
            return httpx.Response(200, json={"AcsWorkStatus": {"cardReaderOnlineStatus": [1, 3, 7]}})
        if path == "/ISAPI/AccessControl/FingerPrint/SetUp":
            return httpx.Response(404, json={"subStatusCode": "notSupport"})
        if path == "/ISAPI/AccessControl/FingerPrintDownload":
            fp_download_calls += 1
            if fp_download_calls in (1, 3):
                return httpx.Response(400, json=DEVICE_BUSY_FP_BODY)
            body = json.loads(request.content.decode("utf-8"))
            readers = body["FingerPrintCfg"]["enableCardReader"]
            return httpx.Response(200, json={
                "FingerPrintStatus": {
                    "StatusList": [{"id": r, "cardReaderRecvStatus": 1, "errorMsg": "ok"} for r in readers],
                    "totalStatus": 1,
                }
            })
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    monkeypatch.setattr(
        device_service,
        "adapter_for_device",
        lambda d: HikvisionAdapter(d, transport=httpx.MockTransport(handler)),
    )

    try:
        res = await access_group_service.apply_group(db, grp.id, only_changes=False, actor="admin")
        assert res["ok"] is True, res
        assert res["failed"] == 0
        assert modify_doors == ["1,2,4"]
        assert fp_download_calls == 4  # 2 busies + 2 successes across 2 fingerprints
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id == person.id))
        await access_group_service.delete_group(db, grp.id)
        await person_service.delete_person(db, person.id)
        await db.delete(dev)
        await db.commit()

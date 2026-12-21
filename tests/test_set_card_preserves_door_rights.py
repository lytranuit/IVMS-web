"""Regression tests for HikvisionAdapter.set_card() door-right preservation
and per-door fingerprint status validation on multi-door controllers (DS-K2604T).
"""

import json
import uuid

import httpx
import pytest
from sqlalchemy import delete

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.models.device import Device
from app.models.person_sync_log import PersonSyncLog
from app.services import access_group_service, device_service, person_service

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


# -------------------- set_card() regression tests --------------------


async def test_set_card_prefers_cardinfo_setup_and_never_touches_userinfo():
    """Scenario 1: 4-door controller supporting CardInfo/SetUp returns 200 OK;
    set_card succeeds immediately and NEVER calls UserInfo/Modify.
    """
    calls: list[dict] = []
    device_user_state = {
        "EMP0001": {
            "employeeNo": "EMP0001",
            "name": "Test User One",
            "doorRight": "1,2,3,4",
            "RightPlan": [{"doorNo": d, "planTemplateNo": "1"} for d in (1, 2, 3, 4)],
        }
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": method, "path": path, "body": body})
        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={"CardInfoCap": {"maxResults": {"@max": 10}}})
        if method == "PUT" and path == "/ISAPI/AccessControl/CardInfo/SetUp":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path == "/ISAPI/AccessControl/UserInfo/Modify":
            payload = json.loads(body)["UserInfo"]
            device_user_state[payload["employeeNo"]] = payload
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.101", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.set_card(
        "EMP0001",
        "CARD9001",
        "normalCard",
        full_name="Test User One",
        door_rights=[1, 2, 3, 4],
        right_plan={1: "1", 2: "1", 3: "1", 4: "1"},
    )
    assert ok is True
    assert adapter.last_error is None
    assert any(c["method"] == "PUT" and c["path"] == "/ISAPI/AccessControl/CardInfo/SetUp" for c in calls)
    assert not any(c["path"] == "/ISAPI/AccessControl/CardInfo/Record" for c in calls)
    assert not any(c["path"] == "/ISAPI/AccessControl/UserInfo/Modify" for c in calls)
    assert device_user_state["EMP0001"]["doorRight"] == "1,2,3,4"


async def test_set_card_existing_card_fallback_record_to_modify_preserves_door_rights():
    """Scenario 2: SetUp -> 404, POST CardInfo/Record -> 400 cardNoAlreadyExist,
    PUT CardInfo/Modify -> 200 OK. UserInfo doorRight="1,2,3,4" is NEVER overwritten to "1"!
    """
    calls: list[dict] = []
    device_user_state = {
        "EMP0002": {
            "employeeNo": "EMP0002",
            "name": "Test User Two",
            "doorRight": "1,2,3,4",
            "RightPlan": [{"doorNo": d, "planTemplateNo": "1"} for d in (1, 2, 3, 4)],
        }
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": method, "path": path, "body": body})
        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={"CardInfoCap": {"maxResults": {"@max": 10}}})
        if path == "/ISAPI/AccessControl/CardInfo/SetUp":
            return httpx.Response(404, json={"statusCode": 4, "subStatusCode": "notSupport"})
        if method == "POST" and path == "/ISAPI/AccessControl/CardInfo/Record":
            return httpx.Response(
                400,
                json={"statusCode": 6, "statusString": "Invalid Content", "subStatusCode": "cardNoAlreadyExist"},
            )
        if method == "PUT" and path == "/ISAPI/AccessControl/CardInfo/Modify":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path == "/ISAPI/AccessControl/UserInfo/Modify":
            payload = json.loads(body)["UserInfo"]
            device_user_state[payload["employeeNo"]] = payload
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.102", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.set_card(
        "EMP0002",
        "CARD9002",
        "normalCard",
        full_name="Test User Two",
        door_rights=[1, 2, 3, 4],
    )
    assert ok is True
    assert adapter.last_error is None
    assert [
        (c["method"], c["path"])
        for c in calls
        if "CardInfo/" in c["path"] and not c["path"].endswith("/capabilities")
    ] == [
        ("PUT", "/ISAPI/AccessControl/CardInfo/SetUp"),
        ("POST", "/ISAPI/AccessControl/CardInfo/Record"),
        ("PUT", "/ISAPI/AccessControl/CardInfo/Modify"),
    ]
    assert not any(c["path"] == "/ISAPI/AccessControl/UserInfo/Modify" for c in calls)
    assert device_user_state["EMP0002"]["doorRight"] == "1,2,3,4"


async def test_set_card_already_exists_without_modify_verifies_via_search_and_never_calls_userinfo():
    """When SetUp and Modify both return 404 after Record returns cardNoAlreadyExist,
    verify ownership via CardInfo/Search without ever touching UserInfo/Modify.
    """
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": method, "path": path, "body": body})
        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={"CardInfoCap": {"maxResults": {"@max": 10}}})
        if path in ("/ISAPI/AccessControl/CardInfo/SetUp", "/ISAPI/AccessControl/CardInfo/Modify"):
            return httpx.Response(404, json={"subStatusCode": "notSupport"})
        if path == "/ISAPI/AccessControl/CardInfo/Record":
            return httpx.Response(400, json={"statusCode": 6, "subStatusCode": "cardNoAlreadyExist"})
        if path == "/ISAPI/AccessControl/CardInfo/Search":
            return httpx.Response(200, json={
                "CardInfoSearch": {
                    "responseStatusStrg": "OK",
                    "totalMatches": 1,
                    "CardInfo": [{"employeeNo": "EMP0003", "cardNo": "CARD9003", "cardType": "normalCard"}],
                }
            })
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.103", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.set_card("EMP0003", "CARD9003", door_rights=[1, 2, 3, 4])
    assert ok is True
    assert not any(c["path"] == "/ISAPI/AccessControl/UserInfo/Modify" for c in calls)


async def test_set_card_belong_to_other_returns_false_and_never_calls_userinfo():
    """When CardInfo is supported and the card belongs to another employee,
    set_card returns False clearly and NEVER falls through to UserInfo/Modify.
    """
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls.append({"method": request.method, "path": path})
        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={"CardInfoCap": {"maxResults": {"@max": 10}}})
        if path == "/ISAPI/AccessControl/CardInfo/SetUp":
            return httpx.Response(400, json={"statusCode": 6, "subStatusCode": "cardNoBelongToOther"})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.104", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.set_card("EMP0004", "CARD9004", door_rights=[1, 2, 3, 4])
    assert ok is False
    assert adapter.last_error and "cardNoBelongToOther" in adapter.last_error
    assert not any(c["path"] == "/ISAPI/AccessControl/UserInfo/Modify" for c in calls)


async def test_set_card_legacy_device_fallback_preserves_full_door_rights_and_right_plan():
    """Scenario 3: Legacy device with CardInfo/capabilities supported=False falls back
    to UserInfo/Modify and sends complete doorRight="1,2,3,4", RightPlan for all 4 doors,
    pin, and gender.
    """
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": method, "path": path, "body": body})
        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(404, json={"subStatusCode": "notSupport"})
        if method == "PUT" and path == "/ISAPI/AccessControl/UserInfo/Modify":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.105", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    ok = await adapter.set_card(
        "EMP0005",
        "CARD9005",
        "normalCard",
        full_name="Legacy User",
        validity_start="2025-01-01T00:00:00",
        validity_end="2035-12-31T23:59:59",
        door_rights=[1, 2, 3, 4],
        right_plan={1: "1", 2: "2", 3: "1", 4: "3"},
        plan_template_no="1",
        pin="4321",
        gender="female",
    )
    assert ok is True
    mod_call = next(c for c in calls if c["path"] == "/ISAPI/AccessControl/UserInfo/Modify")
    info = json.loads(mod_call["body"])["UserInfo"]
    assert info["cardNo"] == "CARD9005"
    assert info["doorRight"] == "1,2,3,4"
    assert info["RightPlan"] == [
        {"doorNo": 1, "planTemplateNo": "1"},
        {"doorNo": 2, "planTemplateNo": "2"},
        {"doorNo": 3, "planTemplateNo": "1"},
        {"doorNo": 4, "planTemplateNo": "3"},
    ]
    assert info["password"] == "4321"
    assert info["gender"] == "female"


# -------------------- Service callers forward door_rights into set_card --------------------


async def test_all_three_service_callers_pass_door_rights_to_set_card(db, monkeypatch):
    """Verify _push_full_snapshot_with_adapter, push_person_to_device, and
    _push_person_snapshot_to_device all forward door_rights, right_plan,
    plan_template_no, pin, and gender to adapter.set_card().
    """
    recorded: list[dict] = []

    class _RecordingAdapter:
        last_error = None

        async def create_person(self, *args, **kwargs):
            return True

        async def update_person(self, *args, **kwargs):
            return True

        async def set_card(self, emp, card_no, card_type="normalCard", **kwargs):
            recorded.append({"emp": emp, "card_no": card_no, **kwargs})
            return True

    rec_adapter = _RecordingAdapter()
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: rec_adapter)

    dev = Device(
        name=f"SetCardDev-{_uid()}",
        host=f"192.0.2.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        use_https=False,
        door_count=4,
        serial=f"SNSC{_uid()}",
    )
    db.add(dev)
    await db.flush()
    emp_no = f"SC{_uid()}"
    card_no = f"CARD{_uid()}"
    person = await person_service.create_person(
        db,
        {
            "employee_no": emp_no,
            "full_name": "Caller Check User",
            "pin": "5678",
            "gender": "male",
        },
        card_numbers=[card_no],
    )
    await db.flush()

    try:
        plan_map = {1: "1", 2: "1", 3: "2", 4: "2"}

        # 1) access_group_service._push_full_snapshot_with_adapter
        snap = {
            "employee_no": emp_no,
            "full_name": "Caller Check User",
            "v_start": "2025-01-01T00:00:00",
            "v_end": "2035-12-31T23:59:59",
            "pin": "5678",
            "gender": "male",
            "cards": [(card_no, "normalCard")],
            "fingerprints": [],
            "face_bytes": b"",
            "face_filename": "",
            "has_face_path": False,
        }
        r1 = await access_group_service._push_full_snapshot_with_adapter(
            rec_adapter, dev, snap, [1, 2, 3, 4], plan_map, "1", is_new_user=True
        )
        assert r1["ok"] is True

        # 2) person_service.push_person_to_device
        r2 = await person_service.push_person_to_device(
            db, person, dev, door_rights=[1, 2, 3, 4], plan_template_no="2"
        )
        assert r2["ok"] is True

        # 3) person_service._push_person_snapshot_to_device
        r3 = await person_service._push_person_snapshot_to_device(
            snap, dev, [1, 2, 3, 4], plan_map, "1"
        )
        assert r3["ok"] is True

        assert len(recorded) == 3
        for call in recorded:
            assert call["emp"] == emp_no
            assert call["card_no"] == card_no
            assert call["door_rights"] == [1, 2, 3, 4]
            assert call["pin"] == "5678"
            assert call["gender"] == "male"
        assert recorded[0]["right_plan"] == plan_map and recorded[0]["plan_template_no"] == "1"
        assert recorded[1]["right_plan"] == {1: "2", 2: "2", 3: "2", 4: "2"} and recorded[1]["plan_template_no"] == "2"
        assert recorded[2]["right_plan"] == plan_map and recorded[2]["plan_template_no"] == "1"
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.device_id == dev.id))
        await person_service.delete_person(db, person.id)
        await db.delete(dev)
        await db.commit()


# -------------------- push_user_fingerprint() per-door status validation --------------------


async def test_push_user_fingerprint_per_door_validation_json():
    """On a 4-door controller (readers 1..8), pushing readers=[1,2,5,6] requires
    at least 1 reader per target door (Door 1 in {1,2} AND Door 3 in {5,6})
    to report cardReaderRecvStatus == 1.
    """
    fp_response_holder: dict = {"json": {}, "xml": None}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/ISAPI/AccessControl/FingerPrintCfg/capabilities":
            return httpx.Response(200, json={
                "FingerPrintCfg": {
                    "enableCardReader": {"@min": 1, "@max": 8},
                    "fingerPrintID": {"@min": 1, "@max": 10},
                    "fingerType": {"@opt": "normalFP,hijackFP"},
                    "isSupportSetUp": True,
                }
            })
        if path == "/ISAPI/AccessControl/FingerPrint/SetUp":
            if fp_response_holder["xml"] is not None:
                return httpx.Response(200, text=fp_response_holder["xml"])
            return httpx.Response(200, json=fp_response_holder["json"])
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter = HikvisionAdapter(
        {"host": "192.0.2.106", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    # Case A: Door 1 (R1=1, R2=4) OK and Door 3 (R5=1, R6=4) OK -> ok: True
    fp_response_holder["xml"] = None
    fp_response_holder["json"] = {
        "FingerPrintStatus": {
            "StatusList": [
                {"id": 1, "cardReaderRecvStatus": 1, "errorMsg": "ok"},
                {"id": 2, "cardReaderRecvStatus": 4, "errorMsg": "offline"},
                {"id": 5, "cardReaderRecvStatus": 1, "errorMsg": "ok"},
                {"id": 6, "cardReaderRecvStatus": 4, "errorMsg": "offline"},
            ],
            "totalStatus": 0,
        }
    }
    ok_res = await adapter.push_user_fingerprint(
        "EMP0010", 1, "TPL_DATA_ABC", card_reader_nos=[1, 2, 5, 6]
    )
    assert ok_res["ok"] is True and ok_res["skipped"] is False

    # Case B: Door 1 (R1=1, R2=4) OK, Door 3 (R5=0, R6=4) BOTH FAILED -> ok: False!
    # R1=1 must NOT mask Door 3 failure, and fallback 404 must NOT overwrite the Door 3 message.
    fp_response_holder["json"] = {
        "FingerPrintStatus": {
            "StatusList": [
                {"id": 1, "cardReaderRecvStatus": 1, "errorMsg": "ok"},
                {"id": 2, "cardReaderRecvStatus": 4, "errorMsg": "offline"},
                {"id": 5, "cardReaderRecvStatus": 0, "errorMsg": "recvTimeout"},
                {"id": 6, "cardReaderRecvStatus": 4, "errorMsg": "offline"},
            ],
            "totalStatus": 0,
        }
    }
    fail_res = await adapter.push_user_fingerprint(
        "EMP0010", 1, "TPL_DATA_ABC", card_reader_nos=[1, 2, 5, 6]
    )
    assert fail_res["ok"] is False and fail_res["skipped"] is False
    assert "Cửa 3" in fail_res["message"]
    assert "R5,R6" in fail_res["message"]
    assert "R5:recvTimeout(0)" in fail_res["message"]

    # Case C: XML <FingerPrintStatus> with Door 1 OK and Door 3 failed -> ok: False!
    fp_response_holder["xml"] = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<FingerPrintStatus version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
        "<StatusList>"
        "<Status><id>1</id><cardReaderRecvStatus>1</cardReaderRecvStatus><errorMsg>ok</errorMsg></Status>"
        "<Status><id>2</id><cardReaderRecvStatus>4</cardReaderRecvStatus><errorMsg>offline</errorMsg></Status>"
        "<Status><id>5</id><cardReaderRecvStatus>0</cardReaderRecvStatus><errorMsg>fail</errorMsg></Status>"
        "<Status><id>6</id><cardReaderRecvStatus>4</cardReaderRecvStatus><errorMsg>offline</errorMsg></Status>"
        "</StatusList>"
        "<totalStatus>0</totalStatus>"
        "</FingerPrintStatus>"
    )
    xml_fail = await adapter.push_user_fingerprint(
        "EMP0010", 1, "TPL_DATA_ABC", card_reader_nos=[1, 2, 5, 6]
    )
    assert xml_fail["ok"] is False and xml_fail["skipped"] is False
    assert "Cửa 3" in xml_fail["message"]
    assert "R5,R6" in xml_fail["message"]

    # Case D: XML <FingerPrintStatus> with Door 1 OK and Door 3 OK -> ok: True!
    fp_response_holder["xml"] = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<FingerPrintStatus version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
        "<StatusList>"
        "<Status><id>1</id><cardReaderRecvStatus>1</cardReaderRecvStatus><errorMsg>ok</errorMsg></Status>"
        "<Status><id>2</id><cardReaderRecvStatus>4</cardReaderRecvStatus></Status>"
        "<Status><id>5</id><cardReaderRecvStatus>1</cardReaderRecvStatus><errorMsg>ok</errorMsg></Status>"
        "<Status><id>6</id><cardReaderRecvStatus>4</cardReaderRecvStatus></Status>"
        "</StatusList>"
        "<totalStatus>0</totalStatus>"
        "</FingerPrintStatus>"
    )
    xml_ok = await adapter.push_user_fingerprint(
        "EMP0010", 1, "TPL_DATA_ABC", card_reader_nos=[1, 2, 5, 6]
    )
    assert xml_ok["ok"] is True and xml_ok["skipped"] is False

    # Case E: Single specific reader [5] failing -> ok: False, mentions Door 3 (R5)
    fp_response_holder["xml"] = None
    fp_response_holder["json"] = {
        "FingerPrintStatus": {
            "StatusList": [
                {"id": 5, "cardReaderRecvStatus": 0, "errorMsg": "failed"},
            ],
            "totalStatus": 0,
        }
    }
    single_fail = await adapter.push_user_fingerprint(
        "EMP0010", 1, "TPL_DATA_ABC", card_reader_nos=[5]
    )
    assert single_fail["ok"] is False
    assert "Cửa 3 (R5)" in single_fail["message"]

    # Case F: Door 3 omitted from StatusList when totalStatus=0 -> ok: False, mentions Door 3 (R5,R6)
    fp_response_holder["json"] = {
        "FingerPrintStatus": {
            "StatusList": [
                {"id": 1, "cardReaderRecvStatus": 1, "errorMsg": "ok"},
                {"id": 2, "cardReaderRecvStatus": 4, "errorMsg": "offline"},
            ],
            "totalStatus": 0,
        }
    }
    missing_door_fail = await adapter.push_user_fingerprint(
        "EMP0010", 1, "TPL_DATA_ABC", card_reader_nos=[1, 2, 5, 6]
    )
    assert missing_door_fail["ok"] is False
    assert "Cửa 3 (R5,R6)" in missing_door_fail["message"]

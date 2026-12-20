"""Regression tests for multi-fingerprint (2..10 slots) ISAPI sync & numOfFP optimization."""

import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.device import Device
from app.models.person import Person, PersonFingerprint
from app.models.user import User
from app.services import device_service, person_service

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_admin(db) -> User:
    u = User(
        username=f"fp_admin_{_uid()}",
        password_hash=hash_password("Passw0rd!99"),
        role="ADMIN",
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token({'sub': user.username})}"}


async def test_adapter_fetches_multiple_fingerprints_when_firmware_returns_one_per_call_and_omits_id():
    """Firmware returns only 1 FP per FingerPrintUpload call and omits fingerPrintID from list items."""
    templates = {
        1: "VEVNUExBVEVfRklOR0VSXzFfQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMQ==",
        2: "VEVNUExBVEVfRklOR0VSXzJfWFlabm9wcXJzdHV2d3h5ejAxMjM0NTY3ODkwMg==",
        3: "VEVNUExBVEVfRklOR0VSXzNfOTg3NjU0MzIxMGFiY2RlZmdoaWprbG1ub3AwMw==",
    }
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/AccessControl/FingerPrintUpload":
            body = json.loads(request.content.decode("utf-8"))
            cond = body["FingerPrintCond"]
            calls.append(cond)
            fid = cond.get("fingerPrintID")
            if fid is None:
                # Without fingerPrintID: firmware returns only slot 1 AND omits fingerPrintID field
                return httpx.Response(200, json={
                    "FingerPrintInfo": {
                        "searchID": cond["searchID"],
                        "status": "OK",
                        "FingerPrintList": [
                            {"cardReaderNo": 1, "fingerType": "normalFP", "fingerData": templates[1]},
                        ],
                    }
                })
            if fid in templates:
                return httpx.Response(200, json={
                    "FingerPrintInfo": {
                        "searchID": cond["searchID"],
                        "status": "OK",
                        "FingerPrintList": [
                            {"cardReaderNo": 1, "fingerType": "normalFP", "fingerData": templates[fid]},
                        ],
                    }
                })
            return httpx.Response(200, json={
                "FingerPrintInfo": {"searchID": cond["searchID"], "status": "NoFP"}
            })
        return httpx.Response(404)

    adapter = HikvisionAdapter(
        {"host": "192.0.2.61", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    # Without expected_count: discovers all 3 distinct slots and stops early after consecutive NoFP
    fps = await adapter.get_user_fingerprints("EMP001")
    assert adapter.last_fp_error is False
    assert [f["finger_no"] for f in fps] == [1, 2, 3]
    assert [f["template_data"] for f in fps] == [templates[1], templates[2], templates[3]]

    # With expected_count=3: stops immediately after fetching slot 3 (exactly 3 requests total!)
    calls.clear()
    fps_exact = await adapter.get_user_fingerprints("EMP001", expected_count=3)
    assert [f["finger_no"] for f in fps_exact] == [1, 2, 3]
    assert len(calls) == 3


async def test_adapter_handles_k1a_card_reader_quirk_and_http_400_empty_slot():
    """DS-K1A802AMF-B ignores fingerPrintID unless cardReaderNo is sent, and returns HTTP 400 on empty slot."""
    templates = {
        1: "SzFBX1RFTVBMQVRFX0ZJTkdFUl8xX1VOSVFVRV9EQVRBXzAwMDAwMDAwMDAx",
        2: "SzFBX1RFTVBMQVRFX0ZJTkdFUl8yX1VOSVFVRV9EQVRBXzAwMDAwMDAwMDAy",
    }
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/AccessControl/FingerPrintUpload":
            body = json.loads(request.content.decode("utf-8"))
            cond = body["FingerPrintCond"]
            calls.append(cond)
            fid = cond.get("fingerPrintID")
            rno = cond.get("cardReaderNo")
            # Quirk: without cardReaderNo, firmware ignores fingerPrintID and echoes slot 1
            if rno is None:
                return httpx.Response(200, json={
                    "FingerPrintInfo": {
                        "searchID": cond["searchID"],
                        "status": "OK",
                        "FingerPrintList": [
                            {"cardReaderNo": 1, "fingerPrintID": 1, "fingerType": "normalFP", "fingerData": templates[1]},
                        ],
                    }
                })
            if fid in templates:
                return httpx.Response(200, json={
                    "FingerPrintInfo": {
                        "searchID": cond["searchID"],
                        "status": "OK",
                        "FingerPrintList": [
                            {"cardReaderNo": 1, "fingerPrintID": fid, "fingerType": "normalFP", "fingerData": templates[fid]},
                        ],
                    }
                })
            return httpx.Response(400, json={
                "statusCode": 6,
                "statusString": "Invalid Content",
                "subStatusCode": "fingerprintNotLinkEmployeeIdOrCard",
                "errorCode": 1610637339,
                "errorMsg": "0x6000601b",
            })
        return httpx.Response(404)

    adapter = HikvisionAdapter(
        {"host": "192.0.2.62", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    fps = await adapter.get_user_fingerprints("EMP002")
    assert adapter.last_fp_error is False
    assert adapter._fp_needs_card_reader is True
    assert [f["finger_no"] for f in fps] == [1, 2]
    assert fps[0]["template_data"] == templates[1]
    assert fps[1]["template_data"] == templates[2]

    # Second employee on same adapter sends cardReaderNo right away on slot 2 (no wasted retry)
    calls.clear()
    fps2 = await adapter.get_user_fingerprints("EMP003")
    assert [f["finger_no"] for f in fps2] == [1, 2]
    slot2_calls = [c for c in calls if c.get("fingerPrintID") == 2]
    assert len(slot2_calls) == 1
    assert slot2_calls[0].get("cardReaderNo") == 1


async def test_adapter_handles_non_contiguous_fingerprint_ids():
    """Employees whose templates start at slot 3 (e.g. slots 3, 4, 5) are fetched completely."""
    templates = {
        3: "U0xPVF8zX1RFTVBMQVRFX0RBVEFfWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFg=",
        4: "U0xPVF80X1RFTVBMQVRFX0RBVEFfWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVk=",
        5: "U0xPVF81X1RFTVBMQVRFX0RBVEFfWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/AccessControl/FingerPrintUpload":
            cond = json.loads(request.content.decode("utf-8"))["FingerPrintCond"]
            fid = cond.get("fingerPrintID")
            target = 3 if fid is None else fid
            if target in templates:
                return httpx.Response(200, json={
                    "FingerPrintInfo": {
                        "searchID": cond["searchID"],
                        "status": "OK",
                        "FingerPrintList": [
                            {"cardReaderNo": 1, "fingerPrintID": target, "fingerType": "normalFP", "fingerData": templates[target]},
                        ],
                    }
                })
            return httpx.Response(200, json={
                "FingerPrintInfo": {"searchID": cond["searchID"], "status": "NoFP"}
            })
        return httpx.Response(404)

    adapter = HikvisionAdapter(
        {"host": "192.0.2.63", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    fps = await adapter.get_user_fingerprints("EMP376", expected_count=3)
    assert [f["finger_no"] for f in fps] == [3, 4, 5]


class _FakeFpDeviceAdapter:
    def __init__(self, users, fps_by_emp, fp_count=None):
        self.users = users
        self.fps_by_emp = fps_by_emp
        self.fp_count = fp_count
        self.auth_failed = False
        self.last_fp_error = False
        self.fp_calls: list[tuple[str, int | None]] = []

    async def fetch_persons(self):
        return list(self.users)

    async def fetch_cards(self):
        return []

    async def get_fingerprint_count(self):
        return self.fp_count

    async def get_user_fingerprints(self, employee_no, card_reader_no=None, expected_count=None):
        self.fp_calls.append((employee_no, expected_count))
        return list(self.fps_by_emp.get(employee_no, []))


async def test_multi_device_import_num_of_fp_upgrade_and_skip_optimization(db, monkeypatch):
    """Device 1 has 1 FP, Device 2 has numOfFP=2 (2 FPs) -> DB ends up with both FPs.
    Device 3 (no numOfFP) skips already-satisfied employee while still pulling device-3-only employee."""
    admin = await _make_admin(db)
    emp_shared = f"MFP_{_uid()}"
    emp_dev3_only = f"MFP3_{_uid()}"

    tpl1 = "TPL_ONE_SHORT"
    tpl2 = "TPL_TWO_SHORT"
    tpl3a = "TPL_THREE_A_DATA_VALUE_LONG_ENOUGH_0001"
    tpl3b = "TPL_THREE_B_DATA_VALUE_LONG_ENOUGH_0002"

    dev1 = Device(
        name=f"DEV1_CTRL_{_uid()}", host=f"10.91.1.{uuid.uuid4().int % 200 + 1}",
        port=80, username="admin", password="x", model="DS-K2604T", door_count=4, is_active=True, is_online=True,
    )
    dev2 = Device(
        name=f"DEV2_TERM_{_uid()}", host=f"10.91.2.{uuid.uuid4().int % 200 + 1}",
        port=80, username="admin", password="x", model="DS-K1T320MFWX", door_count=1, is_active=True, is_online=True,
    )
    dev3 = Device(
        name=f"DEV3_K1A_{_uid()}", host=f"10.91.3.{uuid.uuid4().int % 200 + 1}",
        port=80, username="admin", password="x", model="DS-K1A802AMF-B", door_count=0, is_active=True, is_online=True,
    )
    db.add_all([dev1, dev2, dev3])
    await db.flush()

    ad1 = _FakeFpDeviceAdapter(
        users=[{"employeeNo": emp_shared, "name": "Shared Worker", "numOfFP": 1}],
        fps_by_emp={emp_shared: [{"finger_no": 1, "finger_type": "normalFP", "template_data": tpl1}]},
        fp_count=1,
    )
    ad2 = _FakeFpDeviceAdapter(
        users=[{"employeeNo": emp_shared, "name": "Shared Worker", "numOfFP": 2}],
        fps_by_emp={
            emp_shared: [
                {"finger_no": 1, "finger_type": "normalFP", "template_data": tpl1},
                {"finger_no": 2, "finger_type": "normalFP", "template_data": tpl2},
            ]
        },
        fp_count=2,
    )
    ad3 = _FakeFpDeviceAdapter(
        users=[
            {"employeeNo": emp_shared, "name": "Shared Worker"},
            {"employeeNo": emp_dev3_only, "name": "Dev3 Only Worker"},
        ],
        fps_by_emp={
            emp_shared: [
                {"finger_no": 1, "finger_type": "normalFP", "template_data": tpl1},
                {"finger_no": 2, "finger_type": "normalFP", "template_data": tpl2},
            ],
            emp_dev3_only: [
                {"finger_no": 1, "finger_type": "normalFP", "template_data": tpl3a},
                {"finger_no": 2, "finger_type": "normalFP", "template_data": tpl3b},
            ],
        },
        fp_count=None,
    )
    adapter_map = {dev1.id: ad1, dev2.id: ad2, dev3.id: ad3}
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: adapter_map[d.id])

    # Scenario A: Import dev1 FIRST (1 FP), then dev2 (numOfFP=2) -> must upgrade to 2 FPs!
    r1 = await person_service.import_persons_from_device(db, dev1, include_fingerprints=True)
    assert r1["fingerprints_added"] == 1
    assert ad1.fp_calls == [(emp_shared, 1)]

    r2 = await person_service.import_persons_from_device(db, dev2, include_fingerprints=True)
    assert r2["fingerprints_added"] == 1  # finger_no=2 added (short template NOT wrongly skipped!)
    assert ad2.fp_calls == [(emp_shared, 2)]

    p_shared = await person_service.get_by_employee_no(db, emp_shared)
    fps_shared = await person_service.list_fingerprints(db, p_shared.id)
    assert [(f.finger_no, f.template_data) for f in fps_shared] == [(1, tpl1), (2, tpl2)]

    # Scenario B: Multi-device API import across dev1 + dev2 + dev3:
    # - dev2 (DS-K1T*) runs first, sees existing_count=2 >= numOfFP=2 -> 0 calls!
    # - dev3 (DS-K1A*) skips emp_shared (already satisfied by dev2) and ONLY pulls emp_dev3_only (2 FPs)!
    # - dev1 (DS-K2604T) sees existing_count=2 >= numOfFP=1 -> 0 calls!
    ad1.fp_calls.clear()
    ad2.fp_calls.clear()
    ad3.fp_calls.clear()

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post("/api/v1/persons/import", headers=_bearer(admin), json={
                "device_ids": [dev1.id, dev2.id, dev3.id],
                "include_persons": True,
                "include_cards": False,
                "include_fingerprints": True,
            })
            assert resp.status_code == 200, resp.text
            data = resp.json()
            # Priority order: K1T (dev2) -> K1A (dev3) -> K2604T (dev1)
            assert [d["device_id"] for d in data["devices"]] == [dev2.id, dev3.id, dev1.id]
            assert ad2.fp_calls == []
            assert ad1.fp_calls == []
            assert [c[0] for c in ad3.fp_calls] == [emp_dev3_only]

        p_dev3 = await person_service.get_by_employee_no(db, emp_dev3_only)
        fps_dev3 = await person_service.list_fingerprints(db, p_dev3.id)
        assert [(f.finger_no, f.template_data) for f in fps_dev3] == [(1, tpl3a), (2, tpl3b)]
    finally:
        app.dependency_overrides.clear()


async def test_pull_fingerprints_from_devices_merges_when_first_device_has_only_one(db, monkeypatch):
    """Single-person pull continues past a 1-FP device to pick up finger 2 from a 2-FP device."""
    emp = f"PULL_{_uid()}"
    person = await person_service.create_person(db, {"employee_no": emp, "full_name": "Pull Multi FP"})

    dev_a = Device(
        name=f"A_TERM1_{_uid()}", host=f"10.92.1.{uuid.uuid4().int % 200 + 1}",
        port=80, username="admin", password="x", model="DS-K1T320MFWX", door_count=1, is_active=True, is_online=True,
    )
    dev_b = Device(
        name=f"B_TERM2_{_uid()}", host=f"10.92.2.{uuid.uuid4().int % 200 + 1}",
        port=80, username="admin", password="x", model="DS-K1A802AMF-B", door_count=0, is_active=True, is_online=True,
    )
    db.add_all([dev_a, dev_b])
    await db.flush()

    ad_a = _FakeFpDeviceAdapter([], {
        emp: [{"finger_no": 1, "finger_type": "normalFP", "template_data": "PULL_FP_1_TEMPLATE_DATA_0001"}],
    })
    ad_b = _FakeFpDeviceAdapter([], {
        emp: [
            {"finger_no": 1, "finger_type": "normalFP", "template_data": "PULL_FP_1_TEMPLATE_DATA_0001"},
            {"finger_no": 2, "finger_type": "normalFP", "template_data": "PULL_FP_2_TEMPLATE_DATA_0002"},
        ],
    })
    amap = {dev_a.id: ad_a, dev_b.id: ad_b}
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: amap.get(d.id, _FakeFpDeviceAdapter([], {})))

    res = await person_service.pull_fingerprints_from_devices(db, person.id)
    assert res["ok"] is True
    assert res["fetched"] == 2
    assert res["added"] == 2
    fps = await person_service.list_fingerprints(db, person.id)
    assert [f.finger_no for f in fps] == [1, 2]


async def test_startup_seed_does_not_recreate_deleted_area_folders(db, monkeypatch):
    """Startup _seed_initial_data must never recreate deleted area folders in person_folders."""
    from app import main as main_mod
    from app.models.person_folder import PersonFolder
    from app.services import factory_catalog

    fake_areas = [f"Test Area 1 {_uid()}", f"Test Area 2 {_uid()}"]
    monkeypatch.setattr(factory_catalog, "AREA_NAMES", fake_areas)

    class _SessionCtx:
        async def __aenter__(self):
            return db

        async def __aexit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr(main_mod, "async_session_factory", lambda: _SessionCtx())
    await main_mod._seed_initial_data()

    existing = (await db.execute(
        select(PersonFolder.name).where(PersonFolder.name.in_(fake_areas))
    )).scalars().all()
    assert existing == []


async def test_device_import_preserves_folder_and_leaves_unassigned_as_none(db, monkeypatch):
    """Get from Device leaves new persons with folder_id=None when no target folder is selected,
    and preserves existing persons' folder_id."""
    from app.models.person_folder import PersonFolder

    custom_folder = PersonFolder(name=f"CustomDept_{_uid()}", sort_order=10)
    db.add(custom_folder)
    await db.flush()

    emp_existing = f"EXF_{_uid()}"
    emp_new = f"NWF_{_uid()}"
    existing_p = await person_service.create_person(db, {
        "employee_no": emp_existing,
        "full_name": "Existing Person",
        "folder_id": custom_folder.id,
    })

    dev = Device(
        name=f"DEV_F_{_uid()}", host=f"10.93.1.{uuid.uuid4().int % 200 + 1}",
        port=80, username="admin", password="x", model="DS-K1T320MFWX", door_count=1, is_active=True, is_online=True,
    )
    db.add(dev)
    await db.flush()

    ad = _FakeFpDeviceAdapter(
        users=[
            {"employeeNo": emp_existing, "name": "Existing Person Updated", "numOfFP": 0},
            {"employeeNo": emp_new, "name": "Brand New Person", "numOfFP": 0},
        ],
        fps_by_emp={},
    )
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: ad)

    await person_service.import_persons_from_device(db, dev, target_folder_id=None, include_fingerprints=False)
    await db.refresh(existing_p)
    assert existing_p.folder_id == custom_folder.id

    new_p = await person_service.get_by_employee_no(db, emp_new)
    assert new_p is not None
    assert new_p.folder_id is None


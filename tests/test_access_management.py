import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import delete, func, select

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.models.access_event import AccessEvent
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.device import Device
from app.models.device_sync_log import DeviceSyncLog
from app.models.person import Person, PersonCard
from app.models.person_folder import PersonFolder
from app.models.person_sync_log import PersonSyncLog
from app.models.user import User
from app.services import (
    access_group_service,
    device_service,
    event_service,
    folder_service,
    person_service,
)

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


def _mock_hik_transport(calls: list[dict]):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        method = request.method
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": method, "path": path, "body": body})
        if path == "/ISAPI/System/deviceInfo":
            return httpx.Response(200, text=(
                '<?xml version="1.0"?><DeviceInfo xmlns="http://www.isapi.org/ver20/XMLSchema">'
                '<deviceName>MOCK-DEV</deviceName><model>DS-K2604T</model>'
                '<serialNumber>SN12345</serialNumber><firmwareVersion>V1.0</firmwareVersion>'
                '<deviceType>Access Controller</deviceType></DeviceInfo>'))
        if path == "/ISAPI/AccessControl/UserInfo/capabilities":
            return httpx.Response(200, json={"UserInfoCap": {"maxResults": {"@max": 2}}})
        if path == "/ISAPI/AccessControl/CardInfo/capabilities":
            return httpx.Response(200, json={"CardInfoCap": {"maxResults": {"@max": 2}}})
        if path == "/ISAPI/AccessControl/AcsEvent/capabilities":
            return httpx.Response(200, json={"AcsEventCap": {"maxResults": {"@max": 2}}})
        if path == "/ISAPI/AccessControl/RemoteControl/door/capabilities":
            return httpx.Response(200, text=(
                '<?xml version="1.0"?><RemoteControlDoorCap><doorNo min="1" max="4"/>'
                '<cmd opt="open,close,alwaysOpen,alwaysClose"/></RemoteControlDoorCap>'))
        if path == "/ISAPI/Intelligent/FDLib/FDSetUp":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path == "/ISAPI/Intelligent/FDLib/capabilities":
            return httpx.Response(200, json={"FDMaxNum": 2, "FDRecordDataMaxNum": 2})
        if path == "/ISAPI/AccessControl/UserRightPlanTemplate/capabilities":
            return httpx.Response(200, json={"supported": True})
        if path == "/ISAPI/AccessControl/UserInfo/Search":
            payload = json.loads(body)
            pos = payload["UserInfoSearchCond"]["searchResultPosition"]
            if pos == 0:
                return httpx.Response(200, json={"UserInfoSearch": {
                    "responseStatusStrg": "MORE", "totalMatches": 3,
                    "UserInfo": [
                        {"employeeNo": "E001", "name": "Alice", "gender": "female"},
                        {"employeeNo": "E002", "name": "Bob"},
                    ]}})
            return httpx.Response(200, json={"UserInfoSearch": {
                "responseStatusStrg": "OK", "totalMatches": 3,
                "UserInfo": [{"employeeNo": "E003", "name": "Carol"}]}})
        if path == "/ISAPI/AccessControl/CardInfo/Search":
            payload = json.loads(body)
            pos = payload["CardInfoSearchCond"]["searchResultPosition"]
            if pos == 0:
                return httpx.Response(200, json={"CardInfoSearch": {
                    "responseStatusStrg": "MORE", "totalMatches": 3,
                    "CardInfo": [
                        {"employeeNo": "E001", "cardNo": "CARD001"},
                        {"employeeNo": "E001", "cardNo": "CARD002"},
                    ]}})
            return httpx.Response(200, json={"CardInfoSearch": {
                "responseStatusStrg": "OK", "totalMatches": 3,
                "CardInfo": [{"employeeNo": "E002", "cardNo": "CARD003"}]}})
        if path == "/ISAPI/AccessControl/CardInfo/Record":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path == "/ISAPI/AccessControl/UserInfo/Modify":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path == "/ISAPI/AccessControl/UserInfo/Record":
            return httpx.Response(200, json={"statusCode": 1, "statusString": "OK"})
        if path.startswith("/ISAPI/AccessControl/RemoteControl/door/"):
            return httpx.Response(200, text=(
                '<?xml version="1.0"?><ResponseStatus><statusCode>1</statusCode>'
                '<statusString>OK</statusString></ResponseStatus>'))
        if path == "/ISAPI/AccessControl/AcsEvent":
            return httpx.Response(200, json={"AcsEvent": {
                "responseStatusStrg": "OK", "totalMatches": 2,
                "InfoList": [
                    {"serialNo": 101, "time": "2026-12-20T08:00:00+07:00", "major": 5,
                     "minor": 38, "employeeNoString": "E001", "name": "Alice", "doorNo": 1,
                     "cardNo": "CARD001", "currentVerifyMode": "card"},
                    {"serialNo": 102, "time": "2026-12-20T08:05:00+07:00", "major": 5,
                     "minor": 41, "employeeNoString": "E002", "name": "Bob", "doorNo": 2,
                     "currentVerifyMode": "face"},
                ]}})
        return httpx.Response(404, text="not found")

    return httpx.MockTransport(handler)


# -------------------- Seed / devices --------------------

async def test_seed_default_devices_idempotent(db, monkeypatch):
    if not device_service.DEFAULT_DEVICES:
        sample_catalog = [
            {
                "name": "Seed-AC-01",
                "host": "192.0.2.201",
                "port": 80,
                "username": "admin",
                "password": "SeedPassword!1",
                "use_https": False,
                "model": "DS-K2604T",
                "device_type": "Access Controller",
                "area_name": "Demo Area",
                "door_count": 4,
            },
            {
                "name": "Seed-AC-02",
                "host": "192.0.2.202",
                "port": 80,
                "username": "admin",
                "password": "SeedPassword!2",
                "use_https": False,
                "model": "DS-K1T320MFWX",
                "device_type": "Access Controller",
                "area_name": "Demo Area",
                "door_count": 1,
            },
        ]
        monkeypatch.setattr(device_service, "DEFAULT_DEVICES", sample_catalog)
    hosts = {(d["host"], d["port"]) for d in device_service.DEFAULT_DEVICES}
    assert len(hosts) >= 2
    await device_service.seed_default_devices(db)
    await db.flush()
    devices = await device_service.get_devices(db)
    found = {(d.host, d.port) for d in devices}
    assert hosts.issubset(found)
    count_before = len(devices)
    created = await device_service.seed_default_devices(db)
    assert created == 0
    assert len(await device_service.get_devices(db)) == count_before
    # password is persisted but never serialized
    d0 = next(d for d in devices if (d.host, d.port) in hosts)
    assert d0.password
    payload = device_service.serialize_device(d0)
    assert "password" not in payload
    assert payload["has_password"] is True
    # cleanup seeded devices so other tests start clean
    await db.execute(delete(Device).where(Device.host.in_([h for h, _ in hosts])))
    await db.flush()


async def test_device_serialize_hides_password_and_crud(db):
    host = f"10.99.0.{uuid.uuid4().int % 200 + 1}"
    dev = await device_service.create_device(db, {
        "name": "Test Dev", "host": host, "port": 80, "username": "admin",
        "password": "secret-password", "door_count": 2, "serial": "SN1",
    })
    payload = device_service.serialize_device(dev)
    assert "secret-password" not in json.dumps(payload)
    assert payload["has_password"] is True
    # duplicate host+port rejected
    with pytest.raises(ValueError):
        await device_service.create_device(db, {"name": "Dup", "host": host, "port": 80})
    # empty password on update keeps existing (stored encrypted at rest)
    from app.core.security import decrypt_secret, is_encrypted_secret
    updated = await device_service.update_device(db, dev.id, {"name": "Test Dev 2", "password": ""})
    assert updated.name == "Test Dev 2"
    assert is_encrypted_secret(updated.password)
    assert decrypt_secret(updated.password) == "secret-password"
    assert await device_service.delete_device(db, dev.id) is True


# -------------------- Folders --------------------

async def test_folder_crud_and_delete_guard(db):
    await folder_service.ensure_default_folder(db)
    root = await folder_service.create_folder(db, f"Root-{_uid()}")
    child = await folder_service.create_folder(db, f"Child-{_uid()}", parent_id=root.id)
    tree = await folder_service.get_tree(db)
    flat = folder_service.flatten_tree(tree["tree"])
    node = next(n for n in flat if n["id"] == root.id)
    assert len(node["children"]) == 1
    # cycle prevention
    with pytest.raises(ValueError):
        await folder_service.update_folder(db, root.id, {"parent_id": child.id})
    # cannot delete non-empty without force
    with pytest.raises(ValueError):
        await folder_service.delete_folder(db, root.id)
    res = await folder_service.delete_folder(db, root.id, force=True)
    assert res["deleted_folders"] == 2
    assert await folder_service.get_folder(db, root.id) is None
    assert await folder_service.get_folder(db, child.id) is None


# -------------------- Persons / cards --------------------

async def test_person_cards_crud(db):
    await folder_service.ensure_default_folder(db)
    folder = await folder_service.create_folder(db, f"F-{_uid()}")
    emp = f"P{_uid()}"
    person = await person_service.create_person(db, {
        "employee_no": emp, "full_name": "Nguyen Van Test", "folder_id": folder.id,
        "status": "active", "pin": "1234",
    }, card_numbers=["CARD-" + emp])
    assert person.id > 0
    assert len(person.cards) == 1
    # duplicate employee_no
    with pytest.raises(ValueError):
        await person_service.create_person(db, {"employee_no": emp, "full_name": "Dup"})
    card = await person_service.add_card(db, person.id, "CARD2-" + emp)
    assert card.card_no == "CARD2-" + emp
    with pytest.raises(ValueError):
        await person_service.add_card(db, person.id, "CARD2-" + emp)
    person2 = await person_service.create_person(db, {"employee_no": f"Q{_uid()}", "full_name": "Other"})
    with pytest.raises(ValueError):
        await person_service.add_card(db, person2.id, "CARD2-" + emp)
    updated = await person_service.update_person(db, person.id, {"full_name": "Updated Name", "note": "hello"})
    assert updated.full_name == "Updated Name"
    found = await person_service.list_persons(db, folder_id=folder.id, q="Updated")
    assert any(p.id == person.id for p in found["items"])
    assert await person_service.remove_card(db, person.id, card.id) is True
    assert await person_service.delete_person(db, person.id) is True
    assert await person_service.delete_person(db, person2.id) is True
    await folder_service.delete_folder(db, folder.id, force=True)


# -------------------- Adapter against mock HTTP --------------------

async def test_adapter_mock_pagination_and_door_control():
    calls: list[dict] = []
    adapter = HikvisionAdapter(
        {"host": "192.0.2.10", "port": 80, "username": "admin", "password": "pw",
         "use_https": False, "serial": "SN12345"},
        transport=_mock_hik_transport(calls),
    )
    health = await adapter.get_health()
    assert health["online"] is True
    assert health["model"] == "DS-K2604T"
    assert health["serial"] == "SN12345"
    users = await adapter.fetch_persons()
    assert [u["employeeNo"] for u in users] == ["E001", "E002", "E003"]
    search_calls = [c for c in calls if c["path"] == "/ISAPI/AccessControl/UserInfo/Search"]
    assert len(search_calls) == 2
    assert json.loads(search_calls[1]["body"])["UserInfoSearchCond"]["searchResultPosition"] == 2
    cards = await adapter.fetch_cards()
    assert [c["cardNo"] for c in cards] == ["CARD001", "CARD002", "CARD003"]
    caps = await adapter.get_remote_door_capabilities()
    assert caps["supported"] is True and caps["door_max"] == 4
    res = await adapter.remote_door_control(2, "open")
    assert res["ok"] is True
    put_calls = [c for c in calls if c["method"] == "PUT" and c["path"].endswith("/door/2")]
    assert len(put_calls) == 1
    assert "<cmd>open</cmd>" in put_calls[0]["body"]
    bad = await adapter.remote_door_control(9, "open")
    assert bad["ok"] is False and "out of range" in bad["message"]
    raw = await adapter.fetch_events_raw(
        datetime(2026, 12, 20, tzinfo=timezone.utc) - timedelta(hours=1),
        datetime(2026, 12, 20, 12, tzinfo=timezone.utc),
    )
    assert len(raw) == 2
    assert raw[0]["serialNo"] == 101
    # set_card uses CardInfo/Record
    ok = await adapter.set_card("E001", "CARDNEW")
    assert ok is True
    assert any(c["path"] == "/ISAPI/AccessControl/CardInfo/Record" for c in calls)
    # face upload uses FDLib multipart when supported
    face = await adapter.upload_face_detailed("E001", image_bytes=b"\xff\xd8\xff", filename="a.jpg")
    assert face["ok"] is True
    assert any(c["path"] == "/ISAPI/Intelligent/FDLib/FDSetUp" for c in calls)


async def test_adapter_face_skipped_when_unsupported():
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append({"path": request.url.path})
        if request.url.path == "/ISAPI/Intelligent/FDLib/capabilities":
            return httpx.Response(404, json={"subStatusCode": "notSupport"})
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.11", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )
    res = await adapter.upload_face_detailed("E001", image_bytes=b"x")
    assert res["ok"] is False and res["skipped"] is True
    assert not any("FDSetUp" in c["path"] for c in calls)


# -------------------- Events ingest / dedup --------------------

async def test_event_sync_dedup_and_list(db, monkeypatch):
    calls: list[dict] = []
    dev = Device(name=f"SyncDev-{_uid()}", host="192.0.2.20", port=80, username="admin",
                 password="pw", use_https=False, door_count=4, serial="SN12345")
    db.add(dev)
    await db.flush()

    adapter = HikvisionAdapter(
        {"host": dev.host, "port": dev.port, "username": "admin", "password": "pw",
         "use_https": False},
        transport=_mock_hik_transport(calls),
    )
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: adapter)

    now = datetime.now(timezone.utc)
    res1 = await event_service.sync_device_events(db, dev, start_time=now - timedelta(hours=1),
                                                   end_time=now + timedelta(hours=1))
    assert res1["status"] == "COMPLETED"
    assert res1["synced"] == 2 and res1["skipped"] == 0
    res2 = await event_service.sync_device_events(db, dev, start_time=now - timedelta(hours=1),
                                                   end_time=now + timedelta(hours=1))
    assert res2["synced"] == 0 and res2["skipped"] == 2

    rows = list((await db.execute(
        select(AccessEvent).where(AccessEvent.device_id == dev.id)
    )).scalars().all())
    assert len(rows) == 2
    by_emp = {r.employee_no: r for r in rows}
    assert by_emp["E001"].event_type == "ACCESS_GRANTED"
    assert by_emp["E001"].event_label == "Xác thực thành công / Mở cửa"
    assert by_emp["E001"].event_id == f"dev{dev.id}:101"
    assert by_emp["E002"].event_type == "ACCESS_DENIED"
    assert by_emp["E001"].employee_id == 0  # legacy NOT NULL column kept

    data = await event_service.list_events(db, device_id=dev.id, result="granted", page=1, per_page=10)
    assert data["total"] == 1
    assert data["items"][0].employee_no == "E001"
    csv_text = await event_service.export_events_csv(db, device_id=dev.id)
    assert "E001" in csv_text and "E002" in csv_text
    data_q = await event_service.list_events(db, device_id=dev.id, q="Bob")
    assert data_q["total"] == 1

    # cleanup
    await db.execute(delete(AccessEvent).where(AccessEvent.device_id == dev.id))
    await db.execute(delete(DeviceSyncLog).where(DeviceSyncLog.device_id == dev.id))
    await db.delete(dev)
    await db.flush()


# -------------------- Access groups --------------------

class FakeAdapter:
    def __init__(self, fail_card: bool = False):
        self.calls = []
        self.fail_card = fail_card

    async def update_person(self, employee_number, full_name, **kwargs):
        self.calls.append(("update_person", employee_number, kwargs))
        return True

    async def create_person(self, employee_number, full_name, **kwargs):
        self.calls.append(("create_person", employee_number, kwargs))
        return True

    async def set_card(self, employee_number, card_number, card_type="normalCard", **kwargs):
        self.calls.append(("set_card", employee_number, card_number))
        return not self.fail_card

    async def upload_face_detailed(self, employee_number, **kwargs):
        self.calls.append(("upload_face", employee_number))
        return {"ok": True, "skipped": False, "message": "ok"}

    async def delete_person(self, employee_number):
        return True

    async def delete_card(self, employee_number, card_number=None):
        return True

    async def delete_face(self, employee_number):
        return True


async def test_access_group_crud_and_apply(db, monkeypatch):
    dev = Device(name=f"GroupDev-{_uid()}", host="192.0.2.30", port=80, username="admin",
                 password="pw", use_https=False, door_count=2, serial="SNG")
    db.add(dev)
    await db.flush()
    await folder_service.ensure_default_folder(db)
    folder = await folder_service.create_folder(db, f"GF-{_uid()}")
    p1 = await person_service.create_person(db, {
        "employee_no": f"G{uuid.uuid4().hex[:7]}", "full_name": "Group Member 1", "folder_id": folder.id,
    }, card_numbers=[f"GC-{_uid()}"])
    p2 = await person_service.create_person(db, {
        "employee_no": f"G{uuid.uuid4().hex[:7]}", "full_name": "Group Member 2", "folder_id": folder.id,
    })

    # invalid door rejected
    with pytest.raises(ValueError):
        await access_group_service.create_group(db, {
            "name": f"BadGroup-{_uid()}", "doors": [{"device_id": dev.id, "door_no": 5}],
        })

    group = await access_group_service.create_group(db, {
        "name": f"Group-{_uid()}", "description": "test",
        "doors": [{"device_id": dev.id, "door_no": 2}],
        "member_ids": [p1.id],
    })
    assert (await access_group_service.get_group_doors(db, group.id))[0].door_no == 2
    # add members by folder via service-level helper equivalent
    added = await access_group_service.add_members(db, group.id, [p1.id, p2.id])
    assert added == 1
    assert len(await access_group_service.get_group_members(db, group.id)) == 2

    fake = FakeAdapter()
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: fake)
    result = await access_group_service.apply_group(db, group.id, actor="tester")
    assert result["status"] == "success"
    assert result["ok"] is True
    assert result["ok_count"] == 2 and result["failed"] == 0
    update_calls = [c for c in fake.calls if c[0] == "update_person"]
    assert len(update_calls) == 2
    assert update_calls[0][2]["door_rights"] == [2]
    assert update_calls[0][2]["plan_template_no"] == "1"
    card_calls = [c for c in fake.calls if c[0] == "set_card"]
    assert len(card_calls) == 1  # only p1 has a card
    await db.refresh(group)
    assert group.last_apply_status == "success"
    assert group.last_apply_message
    await db.refresh(p1)
    assert p1.sync_status == "synced"

    # partial failure when card fails
    fake2 = FakeAdapter(fail_card=True)
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: fake2)
    result2 = await access_group_service.apply_group(db, group.id, actor="tester")
    assert result2["status"] == "partial"
    assert result2["failed"] == 1

    # remove member and delete group
    assert await access_group_service.remove_member(db, group.id, p2.id) is True
    assert await access_group_service.remove_member(db, group.id, p2.id) is False
    # invalid member rejected
    with pytest.raises(ValueError):
        await access_group_service.add_members(db, group.id, [999999])

    await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id.in_([p1.id, p2.id])))
    await db.execute(delete(AccessGroupMember).where(AccessGroupMember.access_group_id == group.id))
    await db.execute(delete(AccessGroupDoor).where(AccessGroupDoor.access_group_id == group.id))
    await db.delete(group)
    await db.flush()
    await person_service.delete_person(db, p1.id)
    await person_service.delete_person(db, p2.id)
    await folder_service.delete_folder(db, folder.id, force=True)
    await db.delete(dev)
    await db.flush()


# -------------------- API permissions / HTML routes --------------------

async def _make_user(db, role: str) -> User:
    username = f"u_{role.lower()}_{_uid()}"
    user = User(username=username, password_hash=hash_password("Passw0rd!"), role=role, is_active=True)
    db.add(user)
    await db.flush()
    return user


def _auth(user: User) -> dict:
    token = create_access_token({"sub": user.username})
    return {"Authorization": f"Bearer {token}"}


async def test_api_permissions_and_html_nav(db):
    from app.main import app

    admin = await _make_user(db, "ADMIN")
    hr = await _make_user(db, "HR")
    viewer = await _make_user(db, "VIEWER")
    dev = Device(name=f"ApiDev-{_uid()}", host="192.0.2.40", port=80, username="admin",
                 password="pw", use_https=False, door_count=1, serial="SNAPI")
    db.add(dev)
    await db.flush()

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    created_person_id = None
    created_device_id = None
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # read for all logged-in roles
            r = await client.get("/api/v1/devices", headers=_auth(viewer))
            assert r.status_code == 200
            r = await client.get("/api/v1/folders/tree", headers=_auth(viewer))
            assert r.status_code == 200
            r = await client.get("/api/v1/access-groups", headers=_auth(viewer))
            assert r.status_code == 200
            r = await client.get("/api/v1/events", headers=_auth(viewer))
            assert r.status_code == 200
            r = await client.get("/api/v1/devices")
            assert r.status_code == 401

            # folder writes ADMIN only
            r = await client.post("/api/v1/folders", headers=_auth(hr), json={"name": "Nope"})
            assert r.status_code == 403
            r = await client.post("/api/v1/folders", headers=_auth(admin),
                                  json={"name": f"ApiFolder-{_uid()}"})
            assert r.status_code == 201
            folder_id = r.json()["id"]

            # person writes ADMIN+HR
            emp_no = f"API{_uid()}"
            r = await client.post("/api/v1/persons", headers=_auth(viewer),
                                  json={"employee_no": emp_no + "v", "full_name": "Viewer No"})
            assert r.status_code == 403
            r = await client.post("/api/v1/persons", headers=_auth(hr),
                                  json={"employee_no": emp_no, "full_name": "HR Created",
                                        "folder_id": folder_id, "card_numbers": ["C-" + emp_no]})
            assert r.status_code == 201
            created_person_id = r.json()["id"]
            assert r.json()["cards"][0]["card_no"] == "C-" + emp_no

            # device writes ADMIN only
            host = f"10.99.1.{uuid.uuid4().int % 200 + 1}"
            r = await client.post("/api/v1/devices", headers=_auth(hr),
                                  json={"name": "HR Dev", "host": host, "port": 80})
            assert r.status_code == 403
            r = await client.post("/api/v1/devices", headers=_auth(admin),
                                  json={"name": "Admin Dev", "host": host, "port": 80,
                                        "password": "topsecret"})
            assert r.status_code == 201
            body = r.json()
            created_device_id = body["id"]
            assert "topsecret" not in json.dumps(body)
            assert body["has_password"] is True

            # door control ADMIN only
            r = await client.post(f"/api/v1/devices/{dev.id}/doors/1/control",
                                  headers=_auth(hr), json={"cmd": "open"})
            assert r.status_code == 403
            r = await client.post(f"/api/v1/devices/{dev.id}/doors/1/control",
                                  headers=_auth(viewer), json={"cmd": "open"})
            assert r.status_code == 403

            # access group writes ADMIN only
            r = await client.post("/api/v1/access-groups", headers=_auth(hr),
                                  json={"name": "HR Group"})
            assert r.status_code == 403
            r = await client.post("/api/v1/access-groups", headers=_auth(admin),
                                  json={"name": f"ApiGroup-{_uid()}",
                                        "doors": [{"device_id": dev.id, "door_no": 1}],
                                        "member_ids": [created_person_id]})
            assert r.status_code == 201
            group_id = r.json()["id"]
            r = await client.post(f"/api/v1/access-groups/{group_id}/apply",
                                  headers=_auth(hr), json={})
            assert r.status_code == 403
            r = await client.delete(f"/api/v1/access-groups/{group_id}", headers=_auth(admin))
            assert r.status_code == 200

            # HTML pages with cookie login
            cookie = {"access_token": create_access_token({"sub": viewer.username})}
            for path in ("/dashboard", "/persons", "/access-groups", "/devices",
                         "/devices/new", "/events", "/doors", "/settings", "/health"):
                rr = await client.get(path, cookies=cookie)
                if path == "/devices/new":
                    assert rr.status_code == 403
                    continue
                assert rr.status_code == 200, (path, rr.status_code, rr.text[:200])
            rr = await client.get("/dashboard", cookies=cookie)
            html = rr.text
            for label in ("Dashboard", "Persons", "Access Groups", "Devices", "Events",
                          "Doors / Control", "Settings", "Health"):
                assert label in html
            assert "Attendance" not in html
            assert "Holidays" not in html
            assert "AI Management" not in html
            assert "Camera" not in html
            assert "Audit Logs" not in html  # viewer
            # admin sees audit logs
            admin_cookie = {"access_token": create_access_token({"sub": admin.username})}
            rr = await client.get("/dashboard", cookies=admin_cookie)
            assert "Audit Logs" in rr.text
            rr = await client.get("/audit-logs", cookies=admin_cookie)
            assert rr.status_code == 200
            rr = await client.get("/audit-logs", cookies=cookie)
            assert rr.status_code == 403
            rr = await client.get("/persons/new", cookies=cookie)
            assert rr.status_code == 403
            hr_cookie = {"access_token": create_access_token({"sub": hr.username})}
            rr = await client.get("/persons/new", cookies=hr_cookie)
            assert rr.status_code == 200
            rr = await client.get("/persons/" + str(created_person_id) + "/edit", cookies=cookie)
            assert rr.status_code == 200
            rr = await client.get("/access-groups/new", cookies=cookie)
            assert rr.status_code == 403
            rr = await client.get("/access-groups/new", cookies=admin_cookie)
            assert rr.status_code == 200
            rr = await client.get("/access-groups/" + str(group_id) + "/edit",
                                  cookies=admin_cookie, follow_redirects=False)
            assert rr.status_code == 303
            rr = await client.get(f"/devices/{dev.id}/users", cookies=viewer_token_cookie(viewer))
            assert rr.status_code == 200
            rr = await client.get(f"/devices/{dev.id}/edit", cookies=admin_cookie)
            assert rr.status_code == 200
            # old pages removed
            for old_path in ("/employees", "/attendance", "/holidays", "/reports",
                             "/camera/live", "/device/config", "/ai/settings"):
                rr = await client.get(old_path, cookies=admin_cookie)
                assert rr.status_code == 404, old_path
    finally:
        app.dependency_overrides.pop(get_db, None)
        if created_person_id:
            await person_service.delete_person(db, created_person_id)
        if created_device_id:
            await device_service.delete_device(db, created_device_id)
        await db.execute(delete(PersonFolder).where(PersonFolder.name.like("ApiFolder-%")))
        await db.execute(delete(User).where(User.id.in_([admin.id, hr.id, viewer.id])))
        await db.delete(dev)
        await db.flush()


def viewer_token_cookie(user: User) -> dict:
    return {"access_token": create_access_token({"sub": user.username})}

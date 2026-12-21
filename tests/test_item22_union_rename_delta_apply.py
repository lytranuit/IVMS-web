"""Tests for Item 22:
1. AccessGroup `member_match_mode` ('any_door' union vs 'all_doors' intersection)
2. Door Rename API, ISAPI `set_door_name`, UI (/doors, /devices, /events), and custom-name persistence
3. T&A & single-door terminal sync defaults (`include_ta_devices=True`, empty doorRight fallback)
4. Device-centric Smart Delta Apply, union doorRight, revocation, face fast-skip, and Live Apply Jobs + cancel
"""

from __future__ import annotations

import asyncio
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import delete, select

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.access_event import AccessEvent
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.api_key import ApiKey
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.person import Person, PersonFingerprint
from app.models.person_sync_log import PersonSyncLog
from app.models.user import User
from app.services import (
    access_group_service,
    api_key_service,
    apply_job_service,
    device_import_service,
    device_service,
    person_service,
)

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_user(db, role: str) -> User:
    u = User(
        username=f"i22_{role.lower()}_{_uid()}",
        password_hash=hash_password("Passw0rd!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token({'sub': user.username})}"}


def _cookie_csrf(user: User) -> tuple[dict[str, str], dict[str, str]]:
    csrf = "csrf_" + _uid()
    return (
        {"access_token": create_access_token({"sub": user.username}), "csrf_token": csrf},
        {"X-CSRF-Token": csrf},
    )


# ============================================================================
# 1. Union ('any_door') vs Intersection ('all_doors') & T&A Door Rights Parsing
# ============================================================================

async def test_member_match_mode_any_door_union_and_ta_parsing(db):
    # Parse door rights on single-door / T&A terminals when doorRight is blank or "1"
    assert device_import_service.parse_user_door_rights({"employeeNo": "E1"}, max_doors=0) == ([1], "1")
    assert device_import_service.parse_user_door_rights({"employeeNo": "E1", "doorRight": ""}, max_doors=1) == ([1], "1")
    assert device_import_service.parse_user_door_rights(
        {"employeeNo": "E1", "Valid": {"enable": False}}, max_doors=0
    ) == ([], "1")
    assert device_import_service.parse_user_door_rights(
        {"employeeNo": "E1", "RightPlan": [{"doorNo": 1, "planTemplateNo": "0"}]}, max_doors=1
    ) == ([], "1")

    # Simulate 2-door group: 21 users have {3, 4}, 37 users have {3} only -> total union = 58
    emp_rights: dict[str, set[tuple[int, int]]] = {}
    for i in range(1, 22):
        emp_rights[f"U{i:03d}"] = {(10, 3), (10, 4)}
    for i in range(22, 59):
        emp_rights[f"U{i:03d}"] = {(10, 3)}

    groups_union = [{
        "group_id": 1,
        "group_name": "Lab Union Group",
        "doors": {(10, 3), (10, 4)},
        "member_match_mode": "any_door",
    }]
    res_union = device_import_service.match_persons_to_existing_groups(emp_rights, groups_union)
    assert len(res_union["assignments"]) == 1
    assert res_union["assignments"][0]["matched_count"] == 58
    assert res_union["assignments"][0]["member_match_mode"] == "any_door"
    assert res_union["stats"]["partial_pairs"] == 0

    groups_inter = [{
        "group_id": 2,
        "group_name": "Lab Inter Group",
        "doors": {(10, 3), (10, 4)},
        "member_match_mode": "all_doors",
    }]
    res_inter = device_import_service.match_persons_to_existing_groups(emp_rights, groups_inter)
    assert res_inter["assignments"][0]["matched_count"] == 21
    assert res_inter["stats"]["partial_pairs"] == 37


async def test_sync_members_defaults_include_ta_and_union_group(db, monkeypatch):
    dev_ac = Device(
        name=f"AC-{_uid()}", host=f"10.22.1.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", door_count=4, is_active=True, is_online=True, status="online",
    )
    dev_ct = Device(
        name=f"CT-{_uid()}", host=f"10.22.2.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", door_count=1, is_active=True, is_online=True, status="online",
    )
    dev_ta1 = Device(
        name=f"TA1-{_uid()}", host=f"10.22.3.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", door_count=0, is_active=True, is_online=True, status="online",
    )
    dev_ta2 = Device(
        name=f"TA2-{_uid()}", host=f"10.22.4.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", door_count=0, is_active=True, is_online=True, status="online",
    )
    db.add_all([dev_ac, dev_ct, dev_ta1, dev_ta2])
    await db.flush()

    g_union = await access_group_service.create_group(db, {
        "name": f"UnionGrp-{_uid()}",
        "member_match_mode": "any_door",
        "doors": [
            {"device_id": dev_ac.id, "door_no": 3},
            {"device_id": dev_ac.id, "door_no": 4},
        ],
    })
    g_canteen = await access_group_service.create_group(db, {
        "name": f"CanteenGrp-{_uid()}",
        "doors": [{"device_id": dev_ct.id, "door_no": 1}],
    })
    g_ta = await access_group_service.create_group(db, {
        "name": f"AttendanceGrp-{_uid()}",
        "doors": [
            {"device_id": dev_ta1.id, "door_no": 1},
            {"device_id": dev_ta2.id, "door_no": 1},
        ],
    })

    e1, e2, e3 = f"E1_{_uid()}", f"E2_{_uid()}", f"E3_{_uid()}"

    class _ReadOnlyAdapter:
        def __init__(self, users):
            self._users = users
            self.auth_failed = False
            self.last_error = None

        async def fetch_persons(self):
            return list(self._users)

        async def fetch_cards(self):
            return []

    users_by_host = {
        dev_ac.host: [
            {"employeeNo": e1, "name": "User One", "doorRight": "3,4"},
            {"employeeNo": e2, "name": "User Two", "doorRight": "3"},
        ],
        dev_ct.host: [
            {"employeeNo": e1, "name": "User One", "doorRight": ""},
            {"employeeNo": e3, "name": "User Three", "doorRight": "1"},
        ],
        dev_ta1.host: [
            {"employeeNo": e1, "name": "User One", "doorRight": "1"},
            {"employeeNo": e2, "name": "User Two", "doorRight": ""},
            {"employeeNo": e3, "name": "User Three", "doorRight": "1"},
        ],
        dev_ta2.host: [
            {"employeeNo": e1, "name": "User One", "doorRight": "1"},
            {"employeeNo": e2, "name": "User Two", "doorRight": "1"},
        ],
    }
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _ReadOnlyAdapter(users_by_host.get(d.host, [])))

    try:
        # Default include_ta_devices is True!
        res = await device_import_service.sync_members_from_devices(
            db, device_ids=[dev_ac.id, dev_ct.id, dev_ta1.id, dev_ta2.id]
        )
        assert res["ok"] is True

        m_union = {p.employee_no for p in await access_group_service.get_group_members(db, g_union.id)}
        m_canteen = {p.employee_no for p in await access_group_service.get_group_members(db, g_canteen.id)}
        m_ta = {p.employee_no for p in await access_group_service.get_group_members(db, g_ta.id)}

        assert m_union == {e1, e2}  # union of D3 and D4
        assert m_canteen == {e1, e3}
        assert m_ta == {e1, e2}  # e3 missing on TA2 under all_doors
    finally:
        for gid in (g_union.id, g_canteen.id, g_ta.id):
            await access_group_service.delete_group(db, gid)
        for eno in (e1, e2, e3):
            p = await person_service.get_by_employee_no(db, eno)
            if p:
                await person_service.delete_person(db, p.id)
        for d in (dev_ac, dev_ct, dev_ta1, dev_ta2):
            await db.delete(d)
        await db.commit()


# ============================================================================
# 2. Door Rename API, ISAPI `set_door_name`, Custom Persistence & UI
# ============================================================================

async def test_hikvision_adapter_set_door_name_xml_json_and_unsupported():
    calls: list[dict] = []

    def xml_handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": request.method, "path": request.url.path, "body": body})
        if request.method == "GET" and request.url.path == "/ISAPI/AccessControl/Door/param/2":
            return httpx.Response(200, text=(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<DoorParam version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
                '<doorName>Old Door</doorName>'
                '<magneticType>alwaysClose</magneticType>'
                '<openDuration>7</openDuration>'
                '</DoorParam>'
            ))
        if request.method == "PUT" and request.url.path == "/ISAPI/AccessControl/Door/param/2":
            return httpx.Response(200, text="<ResponseStatus><statusCode>1</statusCode><statusString>OK</statusString></ResponseStatus>")
        return httpx.Response(404, text="notSupport")

    ad = HikvisionAdapter(
        {"host": "192.0.2.71", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(xml_handler),
    )
    res = await ad.set_door_name(2, "Main Lab & QA")
    assert res["ok"] is True and res["supported"] is True
    put_call = next(c for c in calls if c["method"] == "PUT")
    assert "<doorName>Main Lab &amp; QA</doorName>" in put_call["body"]
    assert "<magneticType>alwaysClose</magneticType>" in put_call["body"]
    assert "<openDuration>7</openDuration>" in put_call["body"]

    # Unsupported endpoint -> graceful supported=False
    res_404 = await ad.set_door_name(3, "No Support Door")
    assert res_404["ok"] is False and res_404["supported"] is False


async def test_door_rename_api_csrf_rbac_audit_and_views(db, monkeypatch):
    admin = await _make_user(db, "ADMIN")
    hr = await _make_user(db, "HR")
    dev = Device(
        name=f"RenDev-{_uid()}",
        host=f"10.22.5.{uuid.uuid4().int % 200 + 10}",
        port=80,
        username="admin",
        password="pw",
        door_count=2,
        is_active=True,
        is_online=True,
        status="online",
        door_labels=json.dumps({
            "1": {"code": "D.01", "name": "Original Entrance", "room_no": "101", "area": "Area A"},
            "2": {"code": "D.02", "name": "Original Exit", "room_no": "102", "area": "Area A"},
        }),
    )
    db.add(dev)
    await db.flush()

    ev = AccessEvent(
        event_id=f"dev{dev.id}:ev_{_uid()}",
        device_id=dev.id,
        device_name=dev.name,
        employee_no="E999",
        person_name="Event Tester",
        door_no=1,
        timestamp=datetime.now(timezone.utc),
        event_type="ACCESS_GRANTED",
        event_label="Granted",
    )
    db.add(ev)
    await db.flush()

    pushed_calls: list[tuple[int, str]] = []

    class _PushAdapter:
        auth_failed = False

        async def set_door_name(self, door_no: int, door_name: str):
            pushed_calls.append((door_no, door_name))
            return {"ok": True, "supported": True, "auth_error": False, "message": "ISAPI OK"}

    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: _PushAdapter())

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) HR forbidden
            r_hr = await client.put(
                f"/api/v1/devices/{dev.id}/doors/1/name",
                headers=_bearer(hr),
                json={"door_name": "Blocked"},
            )
            assert r_hr.status_code == 403

            # 2) Cookie without CSRF -> 403
            cookies, csrf_hdr = _cookie_csrf(admin)
            r_nocsrf = await client.put(
                f"/api/v1/devices/{dev.id}/doors/1/name",
                cookies=cookies,
                json={"door_name": "NoCsrf"},
            )
            assert r_nocsrf.status_code == 403

            # 3) Out-of-range door_no & blank name -> 400
            r_bad_no = await client.put(
                f"/api/v1/devices/{dev.id}/doors/9/name",
                cookies=cookies,
                headers=csrf_hdr,
                json={"door_name": "Invalid"},
            )
            assert r_bad_no.status_code == 400
            r_blank = await client.put(
                f"/api/v1/devices/{dev.id}/doors/1/name",
                cookies=cookies,
                headers=csrf_hdr,
                json={"door_name": "   "},
            )
            assert r_blank.status_code == 400

            # 4) Valid rename with push_to_device=False (default): DB updated, ZERO device write!
            r_ok = await client.put(
                f"/api/v1/devices/{dev.id}/doors/1/name",
                cookies=cookies,
                headers=csrf_hdr,
                json={"door_name": "Renamed Clean Room", "push_to_device": False},
            )
            assert r_ok.status_code == 200
            body = r_ok.json()
            assert body["new_name"] == "Renamed Clean Room"
            assert "Renamed Clean Room" in body["new_display"]
            assert pushed_calls == []

            # Audit log recorded DOOR_RENAME with old -> new
            audit = (await db.execute(
                select(AuditLog)
                .where(AuditLog.action == "DOOR_RENAME", AuditLog.resource_id == str(dev.id))
                .order_by(AuditLog.id.desc())
            )).scalars().first()
            assert audit is not None
            assert "Original Entrance" in (audit.details or "")
            assert "Renamed Clean Room" in (audit.details or "")

            # 5) Alias endpoint with push_to_device=True calls ISAPI
            r_push = await client.put(
                f"/api/v1/devices/{dev.id}/doors/2",
                cookies=cookies,
                headers=csrf_hdr,
                json={"door_name": "Pushed Door Two", "push_to_device": True},
            )
            assert r_push.status_code == 200
            assert pushed_calls == [(2, "Pushed Door Two")]
            assert r_push.json()["device_push"]["ok"] is True

            # 6) Verify updated door names appear on /doors, /devices/{id}/edit, and /api/v1/events
            r_doors_page = await client.get("/doors", cookies=cookies)
            assert r_doors_page.status_code == 200
            assert "Renamed Clean Room" in r_doors_page.text
            assert "openRenameDoorModal" in r_doors_page.text

            r_dev_edit = await client.get(f"/devices/{dev.id}/edit", cookies=cookies)
            assert r_dev_edit.status_code == 200
            assert "Renamed Clean Room" in r_dev_edit.text
            assert "renderDoorInputsFromState" in r_dev_edit.text

            r_events = await client.get(f"/api/v1/events?device_id={dev.id}", headers=_bearer(admin))
            assert r_events.status_code == 200
            items = r_events.json()["items"]
            assert len(items) == 1
            assert "Renamed Clean Room" in items[0]["door_label"]
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AuditLog).where(AuditLog.actor.in_([admin.username, hr.username])))
        await db.execute(delete(AccessEvent).where(AccessEvent.id == ev.id))
        await db.delete(dev)
        await db.delete(admin)
        await db.delete(hr)
        await db.commit()


# ============================================================================
# 3. Device-centric Smart Delta Apply, Union, Revocation & Background Job
# ============================================================================

class _SmartDeltaMockAdapter:
    """Simulates a Hikvision controller with existing users and tracks every single ISAPI write."""

    def __init__(self, existing_users: list[dict], delay_sec: float = 0.0):
        self.existing_users = list(existing_users)
        self.delay_sec = delay_sec
        self.auth_failed = False
        self.last_error = None
        self.calls: list[tuple] = []

    async def fetch_persons(self):
        self.calls.append(("fetch_persons",))
        if self.delay_sec:
            await asyncio.sleep(self.delay_sec)
        return list(self.existing_users)

    async def create_person(self, emp, name, **kwargs):
        if self.delay_sec:
            await asyncio.sleep(self.delay_sec)
        self.calls.append(("create_person", emp, kwargs.get("door_rights"), kwargs.get("right_plan")))
        return True

    async def update_person(self, emp, name, **kwargs):
        if self.delay_sec:
            await asyncio.sleep(self.delay_sec)
        self.calls.append(("update_person", emp, kwargs.get("door_rights"), kwargs.get("right_plan")))
        return True

    async def delete_person(self, emp):
        if self.delay_sec:
            await asyncio.sleep(self.delay_sec)
        self.calls.append(("delete_person", emp))
        return True

    async def set_card(self, emp, card_no, *args, **kwargs):
        self.calls.append(("set_card", emp, card_no))
        return True

    async def upload_face_detailed(self, emp, **kwargs):
        self.calls.append(("upload_face", emp))
        return {"ok": True, "skipped": False, "message": "ok"}

    async def push_user_fingerprint(self, emp, finger_no, template_data, card_reader_nos=None, **kwargs):
        self.calls.append(("push_fp", emp, finger_no, list(card_reader_nos or [])))
        return {"ok": True, "skipped": False, "message": "ok"}


async def test_smart_delta_apply_union_skip_door_only_and_revocation(db, monkeypatch):
    dev = Device(
        name=f"DeltaAC-{_uid()}",
        host=f"10.22.6.{uuid.uuid4().int % 200 + 10}",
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

    # 5 DB persons:
    # - p_unchanged: already synced on dev with doorRight="1,2", name exact -> MUST SKIP (0 writes)
    # - p_door_delta: already synced on dev with doorRight="1", now also in g2 (door 2) -> union [1,2], 1 Modify + FP only for door 2 readers [3,4]!
    # - p_new: not on dev yet -> create_person + card + FP for readers [3,4], NO face call (supports_face=False)
    # - p_partial_revoke: was on dev with doorRight="1,2", removed from g2 (door 2) but still in g1 (door 1) -> Modify to [1]
    # - p_full_revoke: was on dev with doorRight="2", removed from g2 -> delete_person
    p_unchanged = await person_service.create_person(db, {
        "employee_no": f"DU1_{_uid()}", "full_name": "Unchanged Person",
    }, card_numbers=[f"C1_{_uid()}"])
    p_unchanged.sync_status = "synced"

    p_door_delta = await person_service.create_person(db, {
        "employee_no": f"DU2_{_uid()}", "full_name": "Door Delta Person",
    }, card_numbers=[f"C2_{_uid()}"])
    p_door_delta.sync_status = "synced"
    db.add(PersonFingerprint(person_id=p_door_delta.id, finger_no=1, finger_type="normalFP", template_data="TPL_DELTA"))

    p_new = await person_service.create_person(db, {
        "employee_no": f"DU3_{_uid()}", "full_name": "Brand New Person",
    }, card_numbers=[f"C3_{_uid()}"])
    p_new.face_image_path = "uploads/faces/fake_non_face_skip.jpg"
    db.add(PersonFingerprint(person_id=p_new.id, finger_no=1, finger_type="normalFP", template_data="TPL_NEW"))

    p_partial_revoke = await person_service.create_person(db, {
        "employee_no": f"DU4_{_uid()}", "full_name": "Partial Revoke Person",
    })
    p_partial_revoke.sync_status = "synced"

    p_full_revoke = await person_service.create_person(db, {
        "employee_no": f"DU5_{_uid()}", "full_name": "Full Revoke Person",
    })
    p_full_revoke.sync_status = "synced"
    await db.flush()
    await db.refresh(p_unchanged)
    await db.refresh(p_door_delta)
    await db.refresh(p_new)

    # Group 1 (door 1, already applied): p_unchanged, p_door_delta, p_partial_revoke
    g1 = await access_group_service.create_group(db, {
        "name": f"DeltaG1-{_uid()}",
        "doors": [{"device_id": dev.id, "door_no": 1}],
        "member_ids": [p_unchanged.id, p_door_delta.id, p_partial_revoke.id],
    })
    g1.sync_status = access_group_service.SYNC_STATUS_ALL_APPLIED

    # Group 2 (door 2, dirty/to_be_applied): p_unchanged, p_door_delta, p_new (p_partial_revoke & p_full_revoke were removed!)
    g2 = await access_group_service.create_group(db, {
        "name": f"DeltaG2-{_uid()}",
        "doors": [{"device_id": dev.id, "door_no": 2}],
        "member_ids": [p_unchanged.id, p_door_delta.id, p_new.id],
    })
    await db.flush()

    existing_hw_users = [
        {"employeeNo": p_unchanged.employee_no, "name": "Unchanged Person", "doorRight": "1,2",
         "RightPlan": [{"doorNo": 1, "planTemplateNo": "1"}, {"doorNo": 2, "planTemplateNo": "1"}]},
        {"employeeNo": p_door_delta.employee_no, "name": "Door Delta Person", "doorRight": "1",
         "RightPlan": [{"doorNo": 1, "planTemplateNo": "1"}]},
        {"employeeNo": p_partial_revoke.employee_no, "name": "Partial Revoke Person", "doorRight": "1,2",
         "RightPlan": [{"doorNo": 1, "planTemplateNo": "1"}, {"doorNo": 2, "planTemplateNo": "1"}]},
        {"employeeNo": p_full_revoke.employee_no, "name": "Full Revoke Person", "doorRight": "2",
         "RightPlan": [{"doorNo": 2, "planTemplateNo": "1"}]},
        # Unmanaged hardware user (NOT in DB) must never be deleted
        {"employeeNo": "HW_UNMANAGED_999", "name": "Local Admin", "doorRight": "2",
         "RightPlan": [{"doorNo": 2, "planTemplateNo": "1"}]},
    ]
    mock_ad = _SmartDeltaMockAdapter(existing_hw_users)
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: mock_ad)

    try:
        res = await access_group_service.apply_groups_bulk(
            db, group_ids=[g1.id, g2.id], only_changes=True, actor="admin"
        )
        assert res["ok"] is True
        assert res["skipped_all_applied"] == 1  # g1 skipped, only g2 dirty
        assert res["unchanged_skipped_count"] == 1  # p_unchanged skipped!
        assert res["updated_count"] == 3  # p_door_delta + p_new + p_partial_revoke (door drop via union)
        assert res["revoked_count"] == 1  # p_full_revoke deleted!
        assert res["failed_count"] == 0

        # 1) p_unchanged had ZERO write calls
        assert not any(len(c) > 1 and c[1] == p_unchanged.employee_no for c in mock_ad.calls)

        # 2) p_door_delta had 1 update_person with UNION [1, 2], NO set_card, FP ONLY on new door 2 readers [3, 4]
        delta_calls = [c for c in mock_ad.calls if len(c) > 1 and c[1] == p_door_delta.employee_no]
        assert ("update_person", p_door_delta.employee_no, [1, 2], {1: "1", 2: "1"}) in delta_calls
        assert not any(c[0] == "set_card" for c in delta_calls)
        assert ("push_fp", p_door_delta.employee_no, 1, [3, 4]) in delta_calls

        # 3) p_new used create_person first, set_card, push_fp, and ZERO upload_face (supports_face=False)
        new_calls = [c for c in mock_ad.calls if len(c) > 1 and c[1] == p_new.employee_no]
        assert any(c[0] == "create_person" and c[2] == [2] for c in new_calls)
        assert any(c[0] == "set_card" for c in new_calls)
        assert ("push_fp", p_new.employee_no, 1, [3, 4]) in new_calls
        assert not any(c[0] == "upload_face" for c in new_calls)

        # 4) p_partial_revoke dropped door 2 while preserving door 1
        assert ("update_person", p_partial_revoke.employee_no, [1], {1: "1"}) in mock_ad.calls

        # 5) p_full_revoke deleted from controller
        assert ("delete_person", p_full_revoke.employee_no) in mock_ad.calls

        # 6) Unmanaged hardware user untouched
        assert not any(len(c) > 1 and c[1] == "HW_UNMANAGED_999" for c in mock_ad.calls)
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.device_id == dev.id))
        await access_group_service.delete_group(db, g1.id)
        await access_group_service.delete_group(db, g2.id)
        for p in (p_unchanged, p_door_delta, p_new, p_partial_revoke, p_full_revoke):
            await person_service.delete_person(db, p.id)
        await db.delete(dev)
        await db.commit()


async def test_background_apply_job_progress_and_safe_cancel(db, monkeypatch):
    admin = await _make_user(db, "ADMIN")
    dev1 = Device(
        name=f"JobDev1-{_uid()}", host=f"10.22.7.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    dev2 = Device(
        name=f"JobDev2-{_uid()}", host=f"10.22.8.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    db.add_all([dev1, dev2])
    await db.flush()

    p1 = await person_service.create_person(db, {"employee_no": f"JP1_{_uid()}", "full_name": "Job Person 1"})
    p2 = await person_service.create_person(db, {"employee_no": f"JP2_{_uid()}", "full_name": "Job Person 2"})
    grp = await access_group_service.create_group(db, {
        "name": f"JobGrp-{_uid()}",
        "doors": [
            {"device_id": dev1.id, "door_no": 1},
            {"device_id": dev2.id, "door_no": 1},
        ],
        "member_ids": [p1.id, p2.id],
    })
    await db.commit()

    @asynccontextmanager
    async def _test_sf():
        yield db

    # 1) Normal completion with 0..100% progress and per-device metrics
    fast_ad1 = _SmartDeltaMockAdapter([{"employeeNo": p1.employee_no, "name": "Job Person 1", "doorRight": "1",
                                        "RightPlan": [{"doorNo": 1, "planTemplateNo": "1"}]}])
    p1.sync_status = "synced"
    await db.flush()
    fast_ad2 = _SmartDeltaMockAdapter([])
    monkeypatch.setattr(
        device_service,
        "adapter_for_device",
        lambda d: fast_ad1 if d.id == dev1.id else fast_ad2,
    )

    try:
        job_init = await apply_job_service.start_apply_job(
            group_ids=[grp.id],
            only_changes=True,
            actor=admin.username,
            session_factory=_test_sf,
        )
        assert job_init["job_id"].startswith("apply_")
        done = await apply_job_service.wait_for_job(job_init["job_id"], timeout=10.0)
        assert done is not None
        assert done["status"] == "completed"
        assert done["percent"] == 100
        assert done["total_devices"] == 2
        assert done["done_devices"] == 2
        assert done["unchanged_skipped_count"] == 1  # p1 skipped on dev1
        assert done["updated_count"] == 3  # p2 on dev1 + p1,p2 on dev2
        assert len(done["device_progress"]) == 2
        assert len(done["recent_logs"]) >= 2

        # 2) Cancel test on slow adapter
        grp.sync_status = access_group_service.SYNC_STATUS_TO_BE_APPLIED
        await db.flush()
        slow_ad = _SmartDeltaMockAdapter([], delay_sec=0.15)
        monkeypatch.setattr(device_service, "adapter_for_device", lambda d: slow_ad)

        job_slow = await apply_job_service.start_apply_job(
            group_ids=[grp.id],
            only_changes=False,
            actor=admin.username,
            session_factory=_test_sf,
        )
        await asyncio.sleep(0.05)
        cancelled_snap = apply_job_service.cancel_job(job_slow["job_id"])
        assert cancelled_snap is not None
        assert cancelled_snap["cancel_requested"] is True
        final_slow = await apply_job_service.wait_for_job(job_slow["job_id"], timeout=10.0)
        assert final_slow is not None
        assert final_slow["status"] == "cancelled"

        # 3) HTTP API endpoints for apply-jobs (GET status, active, cancel, 404)
        async def override_get_db():
            yield db

        app.dependency_overrides[get_db] = override_get_db
        try:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                r_get = await client.get(f"/api/v1/access-groups/apply-jobs/{done['job_id']}", headers=_bearer(admin))
                assert r_get.status_code == 200
                assert r_get.json()["status"] == "completed"

                r_act = await client.get("/api/v1/access-groups/apply-jobs/active", headers=_bearer(admin))
                assert r_act.status_code == 200
                assert "job" in r_act.json()

                r_404 = await client.get("/api/v1/access-groups/apply-jobs/nonexistent", headers=_bearer(admin))
                assert r_404.status_code == 404
        finally:
            app.dependency_overrides.pop(get_db, None)
    finally:
        await db.execute(delete(AuditLog).where(AuditLog.actor == admin.username))
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.device_id.in_([dev1.id, dev2.id])))
        await access_group_service.delete_group(db, grp.id)
        await person_service.delete_person(db, p1.id)
        await person_service.delete_person(db, p2.id)
        await db.delete(dev1)
        await db.delete(dev2)
        await db.delete(admin)
        await db.commit()


# ============================================================================
# 4. Esign-GMP Delta Integration Endpoint + sync_person_to_devices empty device_ids
# ============================================================================

async def test_sync_person_to_devices_empty_device_ids_only_revokes(db, monkeypatch):
    dev_keep = Device(
        name=f"KeepAC-{_uid()}", host=f"10.22.9.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    dev_rev = Device(
        name=f"RevAC-{_uid()}", host=f"10.22.10.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    db.add_all([dev_keep, dev_rev])
    await db.flush()

    p = await person_service.create_person(db, {"employee_no": f"RV_{_uid()}", "full_name": "Revoke Only"})
    grp = await access_group_service.create_group(db, {
        "name": f"KeepGrp-{_uid()}",
        "doors": [{"device_id": dev_keep.id, "door_no": 1}],
        "member_ids": [p.id],
    })
    await db.flush()

    calls_keep: list[tuple] = []
    calls_rev: list[tuple] = []

    class _TrackAdapter:
        def __init__(self, bucket, fail_delete=False):
            self.bucket = bucket
            self.fail_delete = fail_delete

        async def update_person(self, emp, name, **kwargs):
            self.bucket.append(("update_person", emp))
            return True

        async def create_person(self, emp, name, **kwargs):
            self.bucket.append(("create_person", emp))
            return True

        async def delete_person(self, emp):
            self.bucket.append(("delete_person", emp))
            return not self.fail_delete

        async def delete_card(self, emp, c=None):
            return True

        async def delete_face(self, emp):
            return True

    monkeypatch.setattr(
        device_service,
        "adapter_for_device",
        lambda d: _TrackAdapter(calls_keep if d.id == dev_keep.id else calls_rev),
    )

    try:
        # Passing device_ids=[] must NOT push to dev_keep; only revoke on dev_rev!
        res = await person_service.sync_person_to_devices(
            db, p.id, device_ids=[], revoke_device_ids=[dev_rev.id], action="test_revoke_only"
        )
        assert res["ok"] is True
        assert res["devices"] == []
        assert len(res["revoked_devices"]) == 1 and res["revoked_devices"][0]["ok"] is True
        assert calls_keep == []
        assert calls_rev == [("delete_person", p.employee_no)]

        # When revoke fails, ok must be False
        monkeypatch.setattr(
            device_service,
            "adapter_for_device",
            lambda d: _TrackAdapter(calls_rev, fail_delete=True),
        )
        res_fail = await person_service.sync_person_to_devices(
            db, p.id, device_ids=[], revoke_device_ids=[dev_rev.id], action="test_revoke_fail"
        )
        assert res_fail["ok"] is False
    finally:
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id == p.id))
        await access_group_service.delete_group(db, grp.id)
        await person_service.delete_person(db, p.id)
        await db.delete(dev_keep)
        await db.delete(dev_rev)
        await db.commit()


async def test_integration_apply_access_changes_frozen_contract(db, monkeypatch):
    admin = await _make_user(db, "ADMIN")
    viewer = await _make_user(db, "VIEWER")
    key_obj, raw_api_key = await api_key_service.create_api_key(db, f"EsignKey_{_uid()}", "ADMIN")

    dev1 = Device(
        name=f"IntAC1-{_uid()}", host=f"10.22.11.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    dev2 = Device(
        name=f"IntAC2-{_uid()}", host=f"10.22.12.{uuid.uuid4().int % 200 + 10}", port=80,
        username="admin", password="pw", model="DS-K2604T", door_count=4, supports_face=False,
        is_active=True, is_online=True, status="online",
    )
    db.add_all([dev1, dev2])
    await db.flush()

    # Existing person with 8-digit zero-padded MACC & another untouched bystander in the group
    emp_num = str(7000 + (uuid.uuid4().int % 900))
    emp_padded = emp_num.zfill(8)
    p_existing = await person_service.create_person(db, {
        "employee_no": emp_padded, "full_name": "Existing Worker", "status": "inactive",
    })
    p_bystander = await person_service.create_person(db, {
        "employee_no": f"BYST_{_uid()}", "full_name": "Untouched Member",
    })
    new_emp_short = str(8000 + (uuid.uuid4().int % 900))
    new_emp_padded = new_emp_short.zfill(8)

    stt_a = 910 + (uuid.uuid4().int % 40)
    stt_b = stt_a + 1
    stt_c = stt_a + 2

    g1 = await access_group_service.create_group(db, {
        "name": f"IntGrpA-{_uid()}",
        "description": f"[STT {stt_a} | Dept: QA] Door 1",
        "doors": [{"device_id": dev1.id, "door_no": 1}],
        "member_ids": [p_bystander.id],
    })
    g1.sync_status = access_group_service.SYNC_STATUS_ALL_APPLIED

    g2 = await access_group_service.create_group(db, {
        "name": f"IntGrpB-{_uid()}",
        "description": f"[STT {stt_b} | Dept: QA] Door 2",
        "doors": [{"device_id": dev1.id, "door_no": 2}],
        "member_ids": [p_existing.id, p_bystander.id],
    })
    g2.sync_status = access_group_service.SYNC_STATUS_ALL_APPLIED

    g3 = await access_group_service.create_group(db, {
        "name": f"IntGrpC-{_uid()}",
        "description": f"[STT {stt_c} | Dept: Prod] Dev2 Door 1",
        "doors": [{"device_id": dev2.id, "door_no": 1}],
        "member_ids": [],
    })
    g3.sync_status = access_group_service.SYNC_STATUS_ALL_APPLIED
    await db.flush()

    ad1 = _SmartDeltaMockAdapter([])
    ad2 = _SmartDeltaMockAdapter([])
    monkeypatch.setattr(
        device_service,
        "adapter_for_device",
        lambda d: ad1 if d.id == dev1.id else ad2,
    )

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    created_new_pid = None
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) VIEWER forbidden
            r_v = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers=_bearer(viewer),
                json={"request_ref": "CR-DENY", "changes": []},
            )
            assert r_v.status_code == 403

            # 2) Invalid group -> 400 BEFORE any device write
            r_bad = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers={"X-API-Key": raw_api_key},
                json={
                    "request_ref": "CR-BAD",
                    "changes": [{"employee_no": emp_num, "stt": 999999, "grant": True}],
                },
            )
            assert r_bad.status_code == 400
            assert ad1.calls == [] and ad2.calls == []

            # 3) auto_create_person=False for missing user with grant=True -> 404
            r_404 = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers={"X-API-Key": raw_api_key},
                json={
                    "request_ref": "CR-404",
                    "auto_create_person": False,
                    "changes": [{"employee_no": new_emp_short, "stt": stt_c, "grant": True}],
                },
            )
            assert r_404.status_code == 404

            # 4) Main delta request via X-API-Key (no CSRF needed):
            #    - Grant g1 (by stt) to unpadded MACC emp_num -> matches p_existing (0000xxxx), reactivates, union doors [1, 2] on dev1
            #    - Grant g3 (by access_group_name) to new_emp_short -> auto-creates 0000xxxx, pushes to dev2 door [1]
            #    - Revoke g2 (by access_group_id) for non-existent user -> safe noop_person_not_found
            r1 = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers={"X-API-Key": raw_api_key},
                json={
                    "request_ref": "CR-2026-0042",
                    "sync_to_devices": True,
                    "auto_create_person": True,
                    "changes": [
                        {"employee_no": emp_num, "full_name": "Existing Worker", "stt": stt_a, "grant": True},
                        {"employee_no": new_emp_short, "full_name": "New Esign User", "access_group_name": g3.name.lower(), "grant": True},
                        {"employee_no": "99998888", "access_group_id": g2.id, "grant": False},
                    ],
                },
            )
            assert r1.status_code == 200
            b1 = r1.json()
            assert b1["ok"] is True
            assert b1["request_ref"] == "CR-2026-0042"
            assert b1["summary"]["total_changes"] == 3
            assert b1["summary"]["persons_created"] == 1
            assert b1["summary"]["memberships_added"] == 2
            assert b1["summary"]["memberships_unchanged"] == 1
            assert b1["summary"]["device_ops_succeeded"] == 2
            assert b1["summary"]["device_ops_failed"] == 0

            c0, c1, c2 = b1["changes"]
            assert c0["employee_no"] == emp_padded and c0["action"] == "added" and c0["person_created"] is False
            assert c1["employee_no"] == new_emp_padded and c1["action"] == "added" and c1["person_created"] is True
            assert c2["action"] == "noop_person_not_found" and c2["membership_changed"] is False
            created_new_pid = c1["person_id"]

            # Reactivated inactive person
            await db.refresh(p_existing)
            assert p_existing.status == "active"

            # Bystander was NEVER pushed!
            assert not any(len(c) > 1 and c[1] == p_bystander.employee_no for c in ad1.calls)
            # p_existing pushed with UNION doors [1, 2] on dev1
            assert any(c[0] == "update_person" and c[1] == emp_padded and c[2] == [1, 2] for c in ad1.calls)
            # new user pushed to dev2 door [1]
            assert any(c[0] == "update_person" and c[1] == new_emp_padded and c[2] == [1] for c in ad2.calls)

            # 5) Revoke 1 of 2 groups on dev1 for p_existing (remove g2, keep g1) -> upsert_rights with doors=[1]
            ad1.calls.clear()
            r2 = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers={"X-API-Key": raw_api_key},
                json={
                    "request_ref": "CR-2026-0043",
                    "changes": [{"employee_no": emp_num, "stt": stt_b, "grant": False}],
                },
            )
            assert r2.status_code == 200
            b2 = r2.json()
            assert b2["ok"] is True
            assert b2["changes"][0]["action"] == "removed"
            assert b2["device_results"][0]["operation"] == "upsert_rights"
            assert b2["device_results"][0]["doors"] == [1]
            assert any(c[0] == "update_person" and c[1] == emp_padded and c[2] == [1] for c in ad1.calls)

            # 6) Revoke LAST group on dev1 for p_existing (remove g1) -> revoke_device (delete_person)
            ad1.calls.clear()
            r3 = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers={"X-API-Key": raw_api_key},
                json={
                    "request_ref": "CR-2026-0044",
                    "changes": [{"employee_no": emp_padded, "stt": stt_a, "grant": False}],
                },
            )
            assert r3.status_code == 200
            b3 = r3.json()
            assert b3["ok"] is True
            assert b3["changes"][0]["action"] == "removed"
            assert b3["device_results"][0]["operation"] == "revoke_device"
            assert b3["device_results"][0]["doors"] == []
            assert ("delete_person", emp_padded) in ad1.calls

            # 7) Idempotent retry of the exact same revoke when already_absent STILL pushes/revokes on device
            ad1.calls.clear()
            r4 = await client.post(
                "/api/v1/integrations/apply-access-changes",
                headers={"X-API-Key": raw_api_key},
                json={
                    "request_ref": "CR-2026-0044",
                    "changes": [{"employee_no": emp_padded, "stt": stt_a, "grant": False}],
                },
            )
            assert r4.status_code == 200
            b4 = r4.json()
            assert b4["ok"] is True
            assert b4["changes"][0]["action"] == "already_absent"
            assert b4["changes"][0]["membership_changed"] is False
            assert len(b4["device_results"]) == 1
            assert ("delete_person", emp_padded) in ad1.calls

            # Audit log recorded
            audit = (await db.execute(
                select(AuditLog)
                .where(AuditLog.action == "INTEGRATION_APPLY_ACCESS_CHANGES", AuditLog.resource_id == "CR-2026-0042")
                .order_by(AuditLog.id.desc())
            )).scalars().first()
            assert audit is not None
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(AuditLog).where(AuditLog.actor.in_([admin.username, viewer.username, f"apikey:{key_obj.name}"])))
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.device_id.in_([dev1.id, dev2.id])))
        for gid in (g1.id, g2.id, g3.id):
            await access_group_service.delete_group(db, gid)
        for pid in [p_existing.id, p_bystander.id] + ([created_new_pid] if created_new_pid else []):
            await person_service.delete_person(db, pid)
        await db.execute(delete(ApiKey).where(ApiKey.id == key_obj.id))
        await db.delete(dev1)
        await db.delete(dev2)
        await db.delete(admin)
        await db.delete(viewer)
        await db.commit()

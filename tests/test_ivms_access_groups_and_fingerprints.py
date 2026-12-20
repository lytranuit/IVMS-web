import json
import uuid

import httpx
import pytest
from sqlalchemy import delete, select

from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.person import Person, PersonCard, PersonFingerprint
from app.models.person_folder import PersonFolder
from app.models.person_sync_log import PersonSyncLog
from app.models.user import User
from app.services import access_group_service, device_service, folder_service, person_service

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_user(db, role: str) -> User:
    u = User(
        username=f"ivms_{role.lower()}_{_uid()}",
        password_hash=hash_password("Passw0rd!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


def _auth(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token({'sub': user.username})}"}


def _cookie_csrf(user: User) -> tuple[dict[str, str], dict[str, str]]:
    csrf = "csrf_" + _uid()
    cookies = {
        "access_token": create_access_token({"sub": user.username}),
        "csrf_token": csrf,
    }
    headers = {"X-CSRF-Token": csrf}
    return cookies, headers


class _MockApplyAdapter:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.calls: list[tuple] = []

    async def update_person(self, emp, name, **kwargs):
        self.calls.append(("update_person", emp, kwargs))
        return not self.fail

    async def create_person(self, emp, name, **kwargs):
        self.calls.append(("create_person", emp, kwargs))
        return not self.fail

    async def set_card(self, emp, card_no, *args, **kwargs):
        self.calls.append(("set_card", emp, card_no))
        return not self.fail

    async def push_user_fingerprint(self, emp, finger_no, template_data, **kwargs):
        self.calls.append(("push_fp", emp, finger_no, template_data))
        return {"ok": not self.fail, "skipped": False, "message": "ok" if not self.fail else "fail"}

    async def capture_fingerprint(self, reader_no=1, finger_no=1, timeout=20.0):
        self.calls.append(("capture_fp", reader_no, finger_no))
        return {
            "ok": True,
            "supported": True,
            "finger_no": finger_no,
            "template_data": "TXpBeEx3dWRKbjZZZGhjUkYxdDhEQ0dCSlU2czN4MWRKbTZ=",
            "quality": 92,
            "message": "Thu mẫu vân tay thành công",
        }

    async def get_user_fingerprints(self, employee_no, card_reader_no=None):
        self.calls.append(("get_fps", employee_no))
        return [
            {
                "finger_no": 1,
                "finger_type": "normalFP",
                "template_data": "UExVUzFfVEVNUExBVEVfQkFTRTY0X0RBVEE=",
                "card_reader_no": 1,
            },
            {
                "finger_no": 2,
                "finger_type": "normalFP",
                "template_data": "UExVUzJfVEVNUExBVEVfQkFTRTY0X0RBVEE=",
                "card_reader_no": 1,
            },
        ]


# -------------------- Adapter Fingerprint ISAPI Tests --------------------

async def test_hikvision_adapter_fingerprint_isapi_methods():
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = request.content.decode("utf-8", errors="replace") if request.content else ""
        calls.append({"method": request.method, "path": path, "body": body})
        if path == "/ISAPI/AccessControl/CaptureFingerPrint/capabilities":
            return httpx.Response(200, text=(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<CaptureFingerPrint version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">'
                '<CaptureFingerPrintCond><fingerNo min="1" max="10"/></CaptureFingerPrintCond>'
                '<fingerData min="1" max="512"/><fingerNo min="1" max="10"/>'
                '<fingerPrintQuality min="1" max="100"/></CaptureFingerPrint>'
            ))
        if path == "/ISAPI/AccessControl/CaptureFingerPrint":
            return httpx.Response(200, text=(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<CaptureFingerPrint version="2.0">'
                '<fingerData>BASE64TEMPLATE123456</fingerData>'
                '<fingerNo>3</fingerNo>'
                '<fingerPrintQuality>88</fingerPrintQuality>'
                '</CaptureFingerPrint>'
            ))
        if path == "/ISAPI/AccessControl/FingerPrintUpload":
            return httpx.Response(200, json={
                "FingerPrintInfo": {
                    "searchID": "fp1",
                    "status": "OK",
                    "FingerPrintList": [
                        {"cardReaderNo": 1, "fingerPrintID": 1, "fingerType": "normalFP", "fingerData": "TPL_ONE"},
                        {"cardReaderNo": 3, "fingerPrintID": 1, "fingerType": "normalFP", "fingerData": "TPL_ONE"},
                        {"cardReaderNo": 1, "fingerPrintID": 2, "fingerType": "hijackFP", "fingerData": "TPL_TWO"},
                    ],
                }
            })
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
            return httpx.Response(200, json={
                "FingerPrintStatus": {
                    "StatusList": [{"id": 1, "cardReaderRecvStatus": 1, "errorMsg": "ok"}],
                    "totalStatus": 1,
                }
            })
        return httpx.Response(404, text="not found")

    adapter = HikvisionAdapter(
        {"host": "192.0.2.50", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(handler),
    )

    cap_res = await adapter.capture_fingerprint(reader_no=1, finger_no=3, timeout=15)
    assert cap_res["ok"] is True
    assert cap_res["template_data"] == "BASE64TEMPLATE123456"
    assert cap_res["quality"] == 88
    assert cap_res["finger_no"] == 3

    fps = await adapter.get_user_fingerprints("00000007")
    assert len(fps) == 2
    assert fps[0]["finger_no"] == 1 and fps[0]["template_data"] == "TPL_ONE"
    assert fps[1]["finger_no"] == 2 and fps[1]["finger_type"] == "hijackFP"

    push_res = await adapter.push_user_fingerprint(
        "00000007", 1, "TPL_ONE", card_reader_nos=[1, 3, 99], finger_type="duressFP"
    )
    assert push_res["ok"] is True and push_res["skipped"] is False
    setup_call = next(c for c in calls if c["path"] == "/ISAPI/AccessControl/FingerPrint/SetUp")
    sent = json.loads(setup_call["body"])["FingerPrintCfg"]
    assert sent["enableCardReader"] == [1, 3]
    assert sent["fingerType"] == "hijackFP"

    # Unsupported device skips push gracefully
    def no_fp_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"subStatusCode": "notSupport"})

    adapter2 = HikvisionAdapter(
        {"host": "192.0.2.51", "port": 80, "username": "admin", "password": "pw"},
        transport=httpx.MockTransport(no_fp_handler),
    )
    skip_res = await adapter2.push_user_fingerprint("00000007", 1, "TPL_ONE")
    assert skip_res["ok"] is False and skip_res["skipped"] is True
    cap_unsupported = await adapter2.capture_fingerprint()
    assert cap_unsupported["ok"] is False and cap_unsupported["supported"] is False


# -------------------- Access Groups iVMS-4200 API & UI Tests --------------------

async def test_access_groups_bulk_delete_apply_changes_and_status(db, monkeypatch):
    from app.main import app

    admin = await _make_user(db, "ADMIN")
    hr = await _make_user(db, "HR")
    dev = Device(
        name=f"AGDev-{_uid()}", host=f"10.88.1.{uuid.uuid4().int % 200 + 1}", port=80,
        username="admin", password="pw", use_https=False, door_count=4, serial="SNAG1",
        door_labels=json.dumps({"1": {"code": "R.TEST.1", "name": "Test 1"}, "2": {"code": "R.TEST.2", "name": "Test 2"}}),
    )
    db.add(dev)
    await db.flush()
    person = await person_service.create_person(db, {
        "employee_no": f"AGP{_uid()}", "full_name": "AG Tester",
    })

    g_clean = await access_group_service.create_group(db, {
        "name": f"AG-Clean-{_uid()}", "doors": [{"device_id": dev.id, "door_no": 1}],
        "member_ids": [person.id],
    })
    g_dirty = await access_group_service.create_group(db, {
        "name": f"AG-Dirty-{_uid()}", "doors": [{"device_id": dev.id, "door_no": 2}],
        "member_ids": [person.id],
    })
    g_del1 = await access_group_service.create_group(db, {"name": f"AG-Del1-{_uid()}"})
    g_del2 = await access_group_service.create_group(db, {"name": f"AG-Del2-{_uid()}"})

    # Initially to_be_applied
    assert access_group_service.resolve_sync_status(g_clean) == "to_be_applied"
    assert access_group_service.resolve_sync_status(g_dirty) == "to_be_applied"

    # Apply g_clean -> becomes all_applied
    mock_ad = _MockApplyAdapter()
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: mock_ad)
    res_clean = await access_group_service.apply_group(db, g_clean.id, actor="admin")
    assert res_clean["ok"] is True
    await db.refresh(g_clean)
    assert g_clean.sync_status == "all_applied"

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) Apply Changes should SKIP g_clean (all_applied) and ONLY push g_dirty!
            mock_ad.calls.clear()
            r = await client.post(
                "/api/v1/access-groups/apply-changes",
                headers=_auth(admin),
                json={"group_ids": [g_clean.id, g_dirty.id]},
            )
            assert r.status_code == 200
            body = r.json()
            assert body["skipped_all_applied"] == 1
            assert body["total_candidates"] == 1
            assert body["applied_ok"] == 1
            assert len(mock_ad.calls) == 1
            await db.refresh(g_dirty)
            assert g_dirty.sync_status == "all_applied"

            # 2) Modifying a group's doors or removing a member flips sync_status back to to_be_applied
            r_upd = await client.put(
                f"/api/v1/access-groups/{g_clean.id}",
                headers=_auth(admin),
                json={"plan_template_no": "2"},
            )
            assert r_upd.status_code == 200
            assert r_upd.json()["sync_status"] == "to_be_applied"
            assert r_upd.json()["schedule_template"] == "Template #2"

            # 3) Apply All pushes even all_applied groups
            mock_ad.calls.clear()
            r_all = await client.post(
                "/api/v1/access-groups/apply-all",
                headers=_auth(admin),
                json={"group_ids": [g_clean.id, g_dirty.id]},
            )
            assert r_all.status_code == 200
            assert r_all.json()["total_candidates"] == 2
            assert r_all.json()["applied_ok"] == 2

            # 4) Applying Status endpoint returns summary & logs
            r_st = await client.get("/api/v1/access-groups/applying-status", headers=_auth(admin))
            assert r_st.status_code == 200
            st_data = r_st.json()
            assert st_data["summary"]["total"] >= 4
            assert len(st_data["logs"]) >= 2

            # 5) Bulk delete enforces ADMIN + CSRF + Audit Log
            r_hr = await client.post(
                "/api/v1/access-groups/bulk-delete",
                headers=_auth(hr),
                json={"group_ids": [g_del1.id]},
            )
            assert r_hr.status_code == 403

            cookies, csrf_hdr = _cookie_csrf(admin)
            # Cookie without CSRF header -> 403
            r_nocsrf = await client.post(
                "/api/v1/access-groups/bulk-delete",
                cookies=cookies,
                json={"group_ids": [g_del1.id]},
            )
            assert r_nocsrf.status_code == 403

            # Cookie WITH CSRF header -> 200
            r_del = await client.post(
                "/api/v1/access-groups/bulk-delete",
                cookies=cookies,
                headers=csrf_hdr,
                json={"group_ids": [g_del1.id, g_del2.id]},
            )
            assert r_del.status_code == 200
            assert r_del.json()["deleted"] == 2
            assert await access_group_service.get_group(db, g_del1.id) is None
            assert await access_group_service.get_group(db, g_del2.id) is None

            # Verify audit logs created
            audit_actions = set((await db.execute(
                select(AuditLog.action).where(AuditLog.actor == admin.username)
            )).scalars().all())
            assert "GROUP_BULK_DELETE" in audit_actions
            assert "GROUP_APPLY_ALL" in audit_actions
            assert "GROUP_APPLY_CHANGES" in audit_actions

            # 6) Verify /access-groups HTML has iVMS-4200 toolbar & columns
            rr = await client.get("/access-groups", cookies=cookies)
            assert rr.status_code == 200
            html = rr.text
            for token in (
                "Apply All to Device",
                "Apply Changes to Device",
                "Applying Status",
                "Schedule Template",
                "Number of Persons",
                "Access Control Points",
                "Operation",
                "All applied",
                "All-Day Authorized",
            ):
                assert token in html
    finally:
        app.dependency_overrides.pop(get_db, None)
        await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id == person.id))
        for gid in (g_clean.id, g_dirty.id):
            await access_group_service.delete_group(db, gid)
        await person_service.delete_person(db, person.id)
        await db.execute(delete(AuditLog).where(AuditLog.actor.in_([admin.username, hr.username])))
        await db.execute(delete(User).where(User.id.in_([admin.id, hr.id])))
        await db.delete(dev)
        await db.commit()


# -------------------- Person Fingerprints & Folder Sub-Organization Tests --------------------

async def test_person_fingerprints_create_capture_pull_and_rbac(db, monkeypatch):
    from app.main import app

    admin = await _make_user(db, "ADMIN")
    hr = await _make_user(db, "HR")
    viewer = await _make_user(db, "VIEWER")
    dev = Device(
        name=f"A.CC.Test-{_uid()}", host=f"10.88.2.{uuid.uuid4().int % 200 + 1}", port=80,
        username="admin", password="pw", use_https=False, door_count=0,
        model="DS-K1A802AMF-B", serial="SNFP1", is_active=True,
    )
    db.add(dev)
    await db.flush()

    mock_ad = _MockApplyAdapter()
    monkeypatch.setattr(device_service, "adapter_for_device", lambda d: mock_ad)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    created_pid = None
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1) Capture fingerprint endpoint (RBAC + CSRF)
            r_v = await client.post(
                "/api/v1/persons/fingerprints/capture",
                headers=_auth(viewer),
                json={"device_id": dev.id, "finger_no": 1},
            )
            assert r_v.status_code == 403

            hr_cookies, hr_csrf = _cookie_csrf(hr)
            r_nocsrf = await client.post(
                "/api/v1/persons/fingerprints/capture",
                cookies=hr_cookies,
                json={"device_id": dev.id, "finger_no": 1},
            )
            assert r_nocsrf.status_code == 403

            r_cap = await client.post(
                "/api/v1/persons/fingerprints/capture",
                cookies=hr_cookies,
                headers=hr_csrf,
                json={"device_id": dev.id, "reader_no": 1, "finger_no": 1},
            )
            assert r_cap.status_code == 200
            cap_data = r_cap.json()
            assert cap_data["ok"] is True
            tpl = cap_data["template_data"]
            assert tpl

            # 2) Create new Person WITH fingerprints + cards in single POST /api/v1/persons!
            emp_no = f"FP{_uid()}"
            r_create = await client.post(
                "/api/v1/persons",
                cookies=hr_cookies,
                headers=hr_csrf,
                json={
                    "employee_no": emp_no,
                    "full_name": "Nguyen Van Van Tay",
                    "card_numbers": [f"CFP-{emp_no}"],
                    "fingerprints": [
                        {
                            "finger_no": 1,
                            "finger_type": "normalFP",
                            "template_data": tpl,
                            "quality": 92,
                            "source_device": dev.name,
                        }
                    ],
                },
            )
            assert r_create.status_code == 201
            p_body = r_create.json()
            created_pid = p_body["id"]
            assert p_body["fingerprint_count"] == 1
            assert p_body["fingerprints"][0]["finger_no"] == 1
            assert p_body["fingerprints"][0]["label"] == "Normal Fingerprint"
            # Raw template_data must NOT be leaked in list/detail payloads
            assert "template_data" not in p_body["fingerprints"][0]
            assert tpl not in json.dumps(p_body)

            # 3) Add second fingerprint & delete first on existing person
            r_add = await client.post(
                f"/api/v1/persons/{created_pid}/fingerprints",
                headers=_auth(admin),
                json={
                    "finger_no": 2,
                    "finger_type": "hijackFP",
                    "template_data": "U0VDT05EX0ZQX1RFTVBMQVRF",
                    "quality": 85,
                },
            )
            assert r_add.status_code == 201
            fp2_id = r_add.json()["id"]
            assert r_add.json()["finger_no"] == 2
            assert "template_data" not in r_add.json()

            r_del = await client.delete(
                f"/api/v1/persons/{created_pid}/fingerprints/{fp2_id}",
                headers=_auth(admin),
            )
            assert r_del.status_code == 200

            # 4) Pull fingerprints from device
            r_pull = await client.post(
                f"/api/v1/persons/{created_pid}/fingerprints/pull-from-device",
                headers=_auth(hr),
                json={"device_id": dev.id},
            )
            assert r_pull.status_code == 200
            pull_body = r_pull.json()
            assert pull_body["ok"] is True
            assert pull_body["fetched"] == 2
            assert len(pull_body["fingerprints"]) == 2

            # 5) Sync pushes fingerprints to device
            mock_ad.calls.clear()
            r_sync = await client.post(
                f"/api/v1/persons/{created_pid}/sync",
                headers=_auth(hr),
                json={"device_ids": [dev.id]},
            )
            assert r_sync.status_code == 200
            fp_pushes = [c for c in mock_ad.calls if c[0] == "push_fp"]
            assert len(fp_pushes) == 2

            # 6) Check HTML /persons/new and /persons/{id}/edit contain Credential + Fingerprint UI
            for url in ("/persons/new", f"/persons/{created_pid}/edit"):
                rr = await client.get(url, cookies=hr_cookies)
                assert rr.status_code == 200
                for tok in ("Credential", "Add Fingerprint", "DS_K1F820_F", "Card Reader"):
                    assert tok in rr.text

            # Verify audit logs
            actions = set((await db.execute(
                select(AuditLog.action).where(AuditLog.actor.in_([admin.username, hr.username]))
            )).scalars().all())
            assert "PERSON_FINGERPRINT_CAPTURE" in actions
            assert "PERSON_FINGERPRINT_ADD" in actions
            assert "PERSON_FINGERPRINT_DELETE" in actions
            assert "PERSON_FINGERPRINT_PULL" in actions
    finally:
        app.dependency_overrides.pop(get_db, None)
        if created_pid:
            await db.execute(delete(PersonSyncLog).where(PersonSyncLog.person_id == created_pid))
            await person_service.delete_person(db, created_pid)
        await db.execute(delete(AuditLog).where(AuditLog.actor.in_([admin.username, hr.username])))
        await db.execute(delete(User).where(User.id.in_([admin.id, hr.id, viewer.id])))
        await db.delete(dev)
        await db.commit()


async def test_persons_include_subfolders_query_and_ui(db):
    from app.main import app

    admin = await _make_user(db, "ADMIN")
    await folder_service.ensure_default_folder(db)
    parent = await folder_service.create_folder(db, f"OrgParent-{_uid()}")
    child = await folder_service.create_folder(db, f"OrgChild-{_uid()}", parent_id=parent.id)
    grandchild = await folder_service.create_folder(db, f"OrgGrand-{_uid()}", parent_id=child.id)

    p_parent = await person_service.create_person(db, {
        "employee_no": f"SP{_uid()}", "full_name": "Direct Parent Person", "folder_id": parent.id,
    })
    p_child = await person_service.create_person(db, {
        "employee_no": f"SC{_uid()}", "full_name": "Child Folder Person", "folder_id": child.id,
    })
    p_grand = await person_service.create_person(db, {
        "employee_no": f"SG{_uid()}", "full_name": "Grandchild Folder Person", "folder_id": grandchild.id,
    })

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # include_subfolders=true -> returns all 3 (parent + child + grandchild)
            r_true = await client.get(
                f"/api/v1/persons?folder_id={parent.id}&include_subfolders=true",
                headers=_auth(admin),
            )
            assert r_true.status_code == 200
            ids_true = {item["id"] for item in r_true.json()["items"]}
            assert ids_true == {p_parent.id, p_child.id, p_grand.id}
            assert r_true.json()["total"] == 3

            # include_subfolders=false -> returns ONLY direct parent person!
            r_false = await client.get(
                f"/api/v1/persons?folder_id={parent.id}&include_subfolders=false",
                headers=_auth(admin),
            )
            assert r_false.status_code == 200
            ids_false = {item["id"] for item in r_false.json()["items"]}
            assert ids_false == {p_parent.id}
            assert r_false.json()["total"] == 1

            # Check /persons HTML renders iVMS-4200 folder tree controls
            cookies, _ = _cookie_csrf(admin)
            rr = await client.get("/persons", cookies=cookies)
            assert rr.status_code == 200
            assert "Show Persons in Sub Organization" in rr.text
            assert "chkIncludeSubfolders" in rr.text
            assert "folderSearch" in rr.text
    finally:
        app.dependency_overrides.pop(get_db, None)
        for p in (p_parent, p_child, p_grand):
            await person_service.delete_person(db, p.id)
        await folder_service.delete_folder(db, parent.id, force=True)
        await db.execute(delete(User).where(User.id == admin.id))
        await db.commit()

import base64
import io
import json
import sqlite3
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.access_event import AccessEvent
from app.models.access_group import AccessGroup, AccessGroupDoor, AccessGroupMember
from app.models.api_key import ApiKey
from app.models.audit_log import AuditLog
from app.models.device import Device
from app.models.person import Person, PersonCard, PersonFingerprint
from app.models.person_folder import PersonFolder
from app.models.user import User
from app.services import backup_service, device_service

pytestmark = pytest.mark.asyncio


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _make_user(db, role: str = "ADMIN") -> User:
    u = User(
        username=f"it16_{role.lower()}_{_uid()}",
        password_hash=hash_password("Passw0rd!"),
        role=role,
        is_active=True,
    )
    db.add(u)
    await db.flush()
    return u


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token({'sub': user.username})}"}


def _cookie_headers(user: User) -> tuple[dict[str, str], dict[str, str]]:
    csrf = "csrf_" + _uid()
    return (
        {"access_token": create_access_token({"sub": user.username}), "csrf_token": csrf},
        {"X-CSRF-Token": csrf},
    )


class _MockDeviceAdapter:
    def __init__(self, users=None, cards=None, fps=None, fp_count=None):
        self.calls: list[tuple] = []
        self.auth_failed = False
        self._users = users or []
        self._cards = cards or []
        self._fps = fps or {}
        self._fp_count = fp_count

    async def update_person(self, emp, name, **kwargs):
        self.calls.append(("update_person", emp, name, kwargs))
        return True

    async def create_person(self, emp, name, **kwargs):
        self.calls.append(("create_person", emp, name, kwargs))
        return True

    async def set_card(self, emp, card_no, *args, **kwargs):
        self.calls.append(("set_card", emp, card_no))
        return True

    async def delete_card(self, emp, card_no):
        self.calls.append(("delete_card", emp, card_no))
        return True

    async def delete_face(self, emp):
        self.calls.append(("delete_face", emp))
        return True

    async def delete_person(self, emp):
        self.calls.append(("delete_person", emp))
        return True

    async def upload_face_detailed(self, emp, image_bytes=b"", filename=""):
        self.calls.append(("upload_face", emp, len(image_bytes)))
        return {"ok": True, "skipped": False, "message": "face ok"}

    async def push_user_fingerprint(self, emp, finger_no, template_data, **kwargs):
        self.calls.append(("push_fp", emp, finger_no))
        return {"ok": True, "skipped": False, "message": "fp ok"}

    async def fetch_persons(self):
        self.calls.append(("fetch_persons",))
        return list(self._users)

    async def fetch_cards(self):
        self.calls.append(("fetch_cards",))
        return list(self._cards)

    async def get_fingerprint_count(self):
        return self._fp_count

    async def get_user_fingerprints(self, employee_no, card_reader_no=None):
        self.calls.append(("get_user_fingerprints", employee_no))
        return list(self._fps.get(employee_no, []))


async def test_persons_bulk_ops_csv_filters_and_device_import(db, monkeypatch):
    admin = await _make_user(db, "ADMIN")

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        mock_adapter = _MockDeviceAdapter(
            users=[
                {"employeeNo": "DEV_U1", "name": "Device User One", "numOfFP": 1},
                {"employeeNo": "DEV_U2", "name": "Device User Two", "numOfFP": 0},
            ],
            cards=[
                {"employeeNo": "DEV_U1", "cardNo": "9988776611", "cardType": "normalCard"},
            ],
            fps={
                "DEV_U1": [
                    {"finger_no": 1, "finger_type": "normalFP", "template_data": "RkFfVEVNUExBVEVfMDAx"},
                ]
            },
            fp_count=1,
        )
        monkeypatch.setattr(device_service, "adapter_for_device", lambda d: mock_adapter)

        f1 = PersonFolder(name=f"OrgA_{_uid()}", sort_order=1)
        f2 = PersonFolder(name=f"OrgB_{_uid()}", sort_order=2)
        db.add_all([f1, f2])
        dev = Device(
            name=f"AC_BULK_{_uid()}", host=f"10.99.{uuid.uuid4().int % 200}.10",
            port=80, username="admin", password="x", door_count=2, is_active=True, is_online=True,
            door_labels=json.dumps({"1": {"code": "R.TEST.1", "label": "Cửa Test 1"}}),
        )
        db.add(dev)
        await db.flush()

        grp = AccessGroup(name=f"GroupBulk_{_uid()}", is_active=True, plan_template_no="1")
        db.add(grp)
        await db.flush()
        db.add(AccessGroupDoor(access_group_id=grp.id, device_id=dev.id, door_no=1))
        await db.flush()

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            hdrs = _bearer(admin)

            # 1. Create two persons (one expired, one active)
            p1_r = await client.post("/api/v1/persons", headers=hdrs, json={
                "employee_no": f"P1_{_uid()}",
                "full_name": "Alpha Person",
                "folder_id": f1.id,
                "card_numbers": [f"CARD1_{_uid()}"],
                "validity_end": (datetime.now(timezone.utc) + timedelta(days=365)).isoformat(),
            })
            assert p1_r.status_code == 201, p1_r.text
            p1 = p1_r.json()
            assert p1["validity_status"] == "not_expired"

            p2_r = await client.post("/api/v1/persons", headers=hdrs, json={
                "employee_no": f"P2_{_uid()}",
                "full_name": "Beta Expired",
                "folder_id": f1.id,
                "validity_end": (datetime.now(timezone.utc) - timedelta(days=10)).isoformat(),
            })
            assert p2_r.status_code == 201
            p2 = p2_r.json()
            assert p2["is_expired"] is True

            # 2. Bulk change folder
            mv_r = await client.post("/api/v1/persons/bulk-change-folder", headers=hdrs, json={
                "person_ids": [p1["id"], p2["id"]],
                "folder_id": f2.id,
            })
            assert mv_r.status_code == 200
            assert mv_r.json()["updated"] == 2

            # 3. Bulk assign groups + sync to devices
            ag_r = await client.post("/api/v1/persons/bulk-assign-groups", headers=hdrs, json={
                "person_ids": [p1["id"]],
                "group_ids": [grp.id],
                "sync_to_devices": True,
            })
            assert ag_r.status_code == 200
            assert ag_r.json()["ok"] is True
            assert any(c[0] == "update_person" and c[1] == p1["employee_no"] for c in mock_adapter.calls)

            # 4. Access summary popup API
            sum_r = await client.get(f"/api/v1/persons/{p1['id']}/access-summary", headers=hdrs)
            assert sum_r.status_code == 200
            assert sum_r.json()["total_doors"] == 1
            assert sum_r.json()["doors"][0]["door_code"] == "R.TEST.1"

            # 5. Filters: credential=has_card, validity=expired, group_id=grp.id
            f_card = await client.get(f"/api/v1/persons?folder_id={f2.id}&credential=has_card", headers=hdrs)
            assert f_card.status_code == 200
            assert [x["id"] for x in f_card.json()["items"]] == [p1["id"]]

            f_exp = await client.get(f"/api/v1/persons?folder_id={f2.id}&validity=expired", headers=hdrs)
            assert [x["id"] for x in f_exp.json()["items"]] == [p2["id"]]

            f_grp = await client.get(f"/api/v1/persons?group_id={grp.id}", headers=hdrs)
            assert [x["id"] for x in f_grp.json()["items"]] == [p1["id"]]

            # 6. Export CSV & Import CSV
            csv_exp = await client.get(f"/api/v1/persons/export.csv?folder_id={f2.id}", headers=hdrs)
            assert csv_exp.status_code == 200
            assert p1["employee_no"] in csv_exp.text

            emp_csv = f"CSV_{_uid()}"
            card_csv = f"CSVCARD_{_uid()}"
            csv_body = (
                "employee_no,full_name,gender,organization,cards,access_groups\n"
                f"{emp_csv},Csv Imported User,female,{f2.name},{card_csv},{grp.name}\n"
            ).encode("utf-8-sig")
            csv_imp = await client.post(
                "/api/v1/persons/import-csv",
                headers=hdrs,
                files={"file": ("import.csv", csv_body, "text/csv")},
            )
            assert csv_imp.status_code == 200, csv_imp.text
            assert csv_imp.json()["created"] == 1
            assert csv_imp.json()["cards_added"] == 1
            assert csv_imp.json()["groups_assigned"] == 1

            # 7. Get from Device (UserInfo + CardInfo + FingerPrintUpload)
            imp_dev = await client.post("/api/v1/persons/import", headers=hdrs, json={
                "device_ids": [dev.id],
                "folder_id": f2.id,
                "include_persons": True,
                "include_cards": True,
                "include_fingerprints": True,
            })
            assert imp_dev.status_code == 200, imp_dev.text
            imp_data = imp_dev.json()
            assert imp_data["totals"]["created"] == 2
            assert imp_data["totals"]["cards_added"] == 1
            assert imp_data["totals"]["fingerprints_added"] == 1
            # DEV_U2 had numOfFP=0 so get_user_fingerprints must NOT have been called for DEV_U2
            fp_calls = [c[1] for c in mock_adapter.calls if c[0] == "get_user_fingerprints"]
            assert "DEV_U1" in fp_calls
            assert "DEV_U2" not in fp_calls

            # 8. Bulk delete
            del_r = await client.post("/api/v1/persons/bulk-delete", headers=hdrs, json={
                "person_ids": [p2["id"]],
                "delete_on_devices": False,
            })
            assert del_r.status_code == 200
            assert del_r.json()["deleted"] == 1
    finally:
        app.dependency_overrides.clear()


async def test_api_key_auth_provision_sync_and_revoke_flow(db, monkeypatch):
    admin = await _make_user(db, "ADMIN")

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        mock_adapter = _MockDeviceAdapter()
        monkeypatch.setattr(device_service, "adapter_for_device", lambda d: mock_adapter)

        dev = Device(
            name=f"AC_API_{_uid()}", host=f"10.98.{uuid.uuid4().int % 200}.20",
            port=80, username="admin", password="x", door_count=4, is_active=True, is_online=True,
            door_labels=json.dumps({"1": {"code": "R.QC.99", "label": "Cửa QC API"}}),
        )
        db.add(dev)
        await db.flush()
        grp_name = f"Nhóm QC API {_uid()}"
        grp = AccessGroup(name=grp_name, is_active=True, plan_template_no="1")
        db.add(grp)
        await db.flush()
        db.add(AccessGroupDoor(access_group_id=grp.id, device_id=dev.id, door_no=1))
        await db.flush()

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Create API Key as ADMIN
            k_resp = await client.post(
                "/api/v1/integrations/api-keys",
                headers=_bearer(admin),
                json={"name": "ERP_Sync_Test", "role": "ADMIN"},
            )
            assert k_resp.status_code == 201, k_resp.text
            key_data = k_resp.json()
            raw_key = key_data["api_key"]
            assert raw_key.startswith("hik_")

            # 2. Invalid API Key must be rejected with 401
            bad_r = await client.post(
                "/api/v1/integrations/provision-person",
                headers={"X-API-Key": "hik_invalid_key_123"},
                json={"employee_no": "X1", "full_name": "Bad"},
            )
            assert bad_r.status_code == 401

            # 3. Provision person using X-API-Key WITHOUT any CSRF cookie!
            emp_no = f"NV_API_{_uid()}"
            card_no = f"CARD_API_{_uid()}"
            prov_r = await client.post(
                "/api/v1/integrations/provision-person",
                headers={"X-API-Key": raw_key},
                json={
                    "employee_no": emp_no,
                    "full_name": "Nguyễn Văn Tích Hợp",
                    "folder_name": f"Phòng API {_uid()}",
                    "gender": "male",
                    "phone": "0909888777",
                    "cards": [card_no],
                    "access_group_names": [grp_name],
                    "door_codes": ["R.QC.99"],
                    "sync_to_devices": True,
                },
            )
            assert prov_r.status_code == 200, prov_r.text
            pdata = prov_r.json()
            assert pdata["ok"] is True
            assert pdata["created"] is True
            assert len(pdata["assigned_groups"]) == 1
            assert pdata["sync"]["synced"] == 1
            assert any(c[0] == "update_person" and c[1] == emp_no for c in mock_adapter.calls)
            assert any(c[0] == "set_card" and c[1] == emp_no and c[2] == card_no for c in mock_adapter.calls)

            # Verify Audit Log records API Key actor name
            logs = (await db.execute(
                select(AuditLog).where(AuditLog.action == "INTEGRATION_PROVISION_PERSON").order_by(AuditLog.id.desc())
            )).scalars().all()
            assert any(l.actor == "apikey:ERP_Sync_Test" for l in logs)

            # 4. Sync single person via /api/v1/persons/{id}/sync-devices using Bearer hik_...
            pid = pdata["person"]["id"]
            sync_r = await client.post(
                f"/api/v1/persons/{pid}/sync-devices",
                headers={"Authorization": f"Bearer {raw_key}"},
                json={},
            )
            assert sync_r.status_code == 200
            assert sync_r.json()["ok"] is True

            # 5. Revoke person on offboarding
            rev_r = await client.post(
                "/api/v1/integrations/revoke-person",
                headers={"X-API-Key": raw_key},
                json={"employee_no": emp_no, "deactivate_person": True, "remove_from_groups": True, "delete_on_devices": True},
            )
            assert rev_r.status_code == 200, rev_r.text
            rdata = rev_r.json()
            assert rdata["ok"] is True
            assert rdata["removed_groups_count"] == 1
            assert rdata["revoked_ok"] == 1
            assert any(c[0] == "delete_person" and c[1] == emp_no for c in mock_adapter.calls)

            # 6. Disable API Key -> must immediately reject requests
            tog_r = await client.post(
                f"/api/v1/integrations/api-keys/{key_data['id']}/toggle",
                headers=_bearer(admin),
            )
            assert tog_r.status_code == 200
            assert tog_r.json()["is_active"] is False

            revoked_call = await client.get("/api/v1/persons", headers={"X-API-Key": raw_key})
            assert revoked_call.status_code == 401
    finally:
        app.dependency_overrides.clear()


async def test_backup_and_restore_end_to_end(tmp_path: Path):
    """Test real SQLite online backup (.zip + manifest + faces), corruption guard, and full restore with pre_restore."""
    live_db = tmp_path / "hikaccess.db"
    backups_dir = tmp_path / "backups"
    faces_dir = tmp_path / "faces"
    faces_dir.mkdir(parents=True)
    (faces_dir / "person_nv1.jpg").write_bytes(b"\xff\xd8\xff\xe0FAKEJPEG")

    # Seed a valid SQLite DB with core tables + WAL mode
    conn = sqlite3.connect(str(live_db))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
    conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("CREATE TABLE persons (id INTEGER PRIMARY KEY, employee_no TEXT, full_name TEXT)")
    conn.execute("CREATE TABLE person_cards (id INTEGER PRIMARY KEY, card_no TEXT)")
    conn.execute("CREATE TABLE person_fingerprints (id INTEGER PRIMARY KEY, finger_no INTEGER)")
    conn.execute("CREATE TABLE access_groups (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("CREATE TABLE access_events (id INTEGER PRIMARY KEY, card_no TEXT)")
    conn.execute("INSERT INTO users (username) VALUES ('admin')")
    conn.execute("INSERT INTO persons (employee_no, full_name) VALUES ('NV001', 'Original Person')")
    conn.commit()
    conn.close()

    # 1. Online backup
    bak = await backup_service.create_backup(
        note="Before mutation",
        trigger="manual",
        actor="admin",
        db_path=live_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
    )
    bak_path = Path(bak["path"])
    assert bak_path.is_file()
    assert bak["stats"]["persons"] == 1
    assert bak["faces_count"] == 1

    with zipfile.ZipFile(bak_path, "r") as zf:
        names = set(zf.namelist())
        assert "hikaccess.db" in names
        assert "manifest.json" in names
        assert "uploads/faces/person_nv1.jpg" in names

    # 2. Mutate live DB (delete person + add bogus row) and remove face photo
    conn = sqlite3.connect(str(live_db))
    conn.execute("DELETE FROM persons")
    conn.execute("INSERT INTO persons (employee_no, full_name) VALUES ('NV999', 'Mutated Person')")
    conn.commit()
    conn.close()
    (faces_dir / "person_nv1.jpg").unlink()

    # 3. Reject corrupted backup safely without touching live DB
    bad_zip = tmp_path / "corrupt.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("hikaccess.db", b"NOT A SQLITE FILE")
    with pytest.raises(ValueError):
        await backup_service.restore_backup(
            bad_zip,
            actor="admin",
            db_path=live_db,
            backups_dir=backups_dir,
            faces_dir=faces_dir,
            dispose_engine_fn=lambda: _noop_async(),
        )

    # 4. Restore valid backup -> creates pre_restore_*.zip and restores original person + face
    res = await backup_service.restore_backup(
        bak_path,
        actor="admin",
        db_path=live_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
        dispose_engine_fn=lambda: _noop_async(),
    )
    assert res["ok"] is True
    assert res["pre_restore_backup"].startswith("pre_restore_")
    assert (backups_dir / res["pre_restore_backup"]).is_file()
    assert (faces_dir / "person_nv1.jpg").is_file()

    # Verify restored DB content
    conn = sqlite3.connect(str(live_db))
    rows = conn.execute("SELECT employee_no, full_name FROM persons").fetchall()
    conn.close()
    assert rows == [("NV001", "Original Person")]


async def _noop_async():
    return None


async def test_backup_http_api_endpoints(db, tmp_path: Path, monkeypatch):
    admin = await _make_user(db, "ADMIN")

    live_db = tmp_path / "api_live.db"
    backups_dir = tmp_path / "api_backups"
    faces_dir = tmp_path / "api_faces"
    faces_dir.mkdir(parents=True)
    conn = sqlite3.connect(str(live_db))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
    conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("CREATE TABLE persons (id INTEGER PRIMARY KEY, employee_no TEXT, full_name TEXT)")
    conn.execute("CREATE TABLE person_cards (id INTEGER PRIMARY KEY, card_no TEXT)")
    conn.execute("CREATE TABLE person_fingerprints (id INTEGER PRIMARY KEY, finger_no INTEGER)")
    conn.execute("CREATE TABLE access_groups (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("CREATE TABLE access_events (id INTEGER PRIMARY KEY, card_no TEXT)")
    conn.execute("INSERT INTO persons (employee_no, full_name) VALUES ('B01', 'Backup API User')")
    conn.commit()
    conn.close()

    monkeypatch.setattr(backup_service, "BACKUPS_DIR", backups_dir)
    monkeypatch.setattr(backup_service, "FACES_DIR", faces_dir)
    monkeypatch.setattr(backup_service, "resolve_sqlite_db_path", lambda *a, **kw: live_db)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        hdrs = _bearer(admin)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            c_r = await client.post("/api/v1/backup/create", headers=hdrs, json={"note": "API test snapshot"})
            assert c_r.status_code == 201, c_r.text
            fname = c_r.json()["backup"]["filename"]
            assert fname.endswith(".zip")

            l_r = await client.get("/api/v1/backup", headers=hdrs)
            assert l_r.status_code == 200
            assert any(item["filename"] == fname for item in l_r.json()["items"])

            dl_r = await client.get(f"/api/v1/backup/{fname}/download", headers=hdrs)
            assert dl_r.status_code == 200
            assert dl_r.content[:2] == b"PK"

            sch_r = await client.put(
                "/api/v1/backup/schedule",
                headers=hdrs,
                json={"enabled": True, "hour": 3, "minute": 30, "keep_count": 14},
            )
            assert sch_r.status_code == 200
            assert sch_r.json()["schedule"]["enabled"] is True
            assert sch_r.json()["schedule"]["keep_count"] == 14

            del_r = await client.delete(f"/api/v1/backup/{fname}", headers=hdrs)
            assert del_r.status_code == 200
    finally:
        app.dependency_overrides.clear()


async def test_ui_pages_render_200(db):
    admin = await _make_user(db, "ADMIN")

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        cookies, _ = _cookie_headers(admin)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test", cookies=cookies) as client:
            for path in ("/persons", "/persons/new", "/access-groups", "/access-groups/new", "/backup", "/api-integration"):
                r = await client.get(path)
                assert r.status_code == 200, f"{path} returned {r.status_code}"
    finally:
        app.dependency_overrides.clear()

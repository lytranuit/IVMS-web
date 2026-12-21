"""Tests for Item 24: fast /backup page, config_and_persons mode, async jobs, and Windows-safe Restore."""

import asyncio
import json
import sqlite3
import uuid
import zipfile
from pathlib import Path

import httpx
import pytest

from app.core.database import get_db
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.user import User
from app.services import backup_service, poller, sql_server_service


def _uid() -> str:
    return uuid.uuid4().hex[:8]


async def _noop_async():
    return None


async def _make_admin(db) -> User:
    user = User(
        username=f"bak_admin_{_uid()}",
        password_hash=hash_password("AdminPass!123"),
        role="ADMIN",
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


def _seed_sample_sqlite(db_file: Path, *, legacy_schema: bool = False, events_count: int = 50) -> None:
    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT)")
    if legacy_schema:
        conn.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")
        conn.execute("CREATE TABLE access_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")
    else:
        conn.execute(
            "CREATE TABLE devices (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, area_name TEXT, door_labels TEXT)"
        )
        conn.execute(
            "CREATE TABLE access_groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, "
            "sync_status TEXT, member_match_mode TEXT)"
        )
    conn.execute("CREATE TABLE persons (id INTEGER PRIMARY KEY AUTOINCREMENT, employee_no TEXT, full_name TEXT)")
    conn.execute("CREATE TABLE person_cards (id INTEGER PRIMARY KEY AUTOINCREMENT, person_id INTEGER, card_no TEXT)")
    conn.execute(
        "CREATE TABLE person_fingerprints (id INTEGER PRIMARY KEY AUTOINCREMENT, person_id INTEGER, finger_no INTEGER)"
    )
    conn.execute("CREATE TABLE api_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT)")
    conn.execute("CREATE TABLE third_party_db_configs (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT)")
    conn.execute("CREATE TABLE access_events (id INTEGER PRIMARY KEY AUTOINCREMENT, card_no TEXT)")
    conn.execute("CREATE TABLE person_sync_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, detail TEXT)")
    conn.execute("CREATE TABLE device_sync_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, detail TEXT)")

    conn.execute("INSERT INTO users (username) VALUES ('admin')")
    conn.execute("INSERT INTO devices (name) VALUES ('Door-A1')")
    conn.execute("INSERT INTO access_groups (name) VALUES ('Group-Alpha')")
    conn.execute("INSERT INTO persons (employee_no, full_name) VALUES ('EMP001', 'Sample User')")
    conn.execute("INSERT INTO person_cards (person_id, card_no) VALUES (1, '100001')")
    conn.execute("INSERT INTO person_fingerprints (person_id, finger_no) VALUES (1, 1)")
    conn.execute("INSERT INTO api_keys (name) VALUES ('integration-key')")
    conn.execute("INSERT INTO third_party_db_configs (host) VALUES ('db.example.local')")

    conn.executemany(
        "INSERT INTO access_events (card_no) VALUES (?)",
        [(f"CARD{i:04d}",) for i in range(events_count)],
    )
    conn.executemany(
        "INSERT INTO person_sync_logs (detail) VALUES (?)",
        [(f"sync-{i}",) for i in range(10)],
    )
    conn.executemany(
        "INSERT INTO device_sync_logs (detail) VALUES (?)",
        [(f"devsync-{i}",) for i in range(10)],
    )
    conn.commit()
    conn.close()


async def test_config_and_persons_backup_preserves_live_db_and_excludes_logs(tmp_path: Path):
    """Mode config_and_persons must exclude log rows in backup while leaving live DB 100% untouched."""
    live_db = tmp_path / "hikaccess.db"
    backups_dir = tmp_path / "backups"
    faces_dir = tmp_path / "faces"
    faces_dir.mkdir(parents=True)
    (faces_dir / "emp001.jpg").write_bytes(b"\xff\xd8\xff\xe0TESTFACE")
    _seed_sample_sqlite(live_db, events_count=120)

    # 1. Create config_and_persons backup
    cfg_bak = await backup_service.create_backup(
        note="Migration snapshot",
        mode=backup_service.BACKUP_MODE_CONFIG_AND_PERSONS,
        trigger="manual",
        actor="admin",
        db_path=live_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
    )
    cfg_zip = Path(cfg_bak["path"])
    assert cfg_zip.name.startswith("hikaccess_config_")
    assert cfg_bak["mode"] == "config_and_persons"
    assert cfg_bak["stats"]["persons"] == 1
    assert cfg_bak["stats"]["devices"] == 1
    assert cfg_bak["stats"]["cards"] == 1
    assert cfg_bak["stats"]["fingerprints"] == 1
    assert cfg_bak["stats"]["access_groups"] == 1
    assert cfg_bak["stats"]["api_keys"] == 1
    assert cfg_bak["stats"]["events"] == 0
    assert cfg_bak["faces_count"] == 1

    # Verify extracted snapshot DB has empty log tables but intact config/persons + schema
    extract_dir = tmp_path / "verify_cfg"
    extract_dir.mkdir()
    with zipfile.ZipFile(cfg_zip, "r") as zf:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["mode"] == "config_and_persons"
        assert set(manifest["excluded_tables"]) == {
            "access_events",
            "person_sync_logs",
            "device_sync_logs",
        }
        assert "uploads/faces/emp001.jpg" in zf.namelist()
        zf.extract("hikaccess.db", extract_dir)

    c_snap = sqlite3.connect(str(extract_dir / "hikaccess.db"))
    try:
        assert c_snap.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert c_snap.execute("SELECT COUNT(*) FROM persons").fetchone()[0] == 1
        assert c_snap.execute("SELECT COUNT(*) FROM third_party_db_configs").fetchone()[0] == 1
        assert c_snap.execute("SELECT COUNT(*) FROM access_events").fetchone()[0] == 0
        assert c_snap.execute("SELECT COUNT(*) FROM person_sync_logs").fetchone()[0] == 0
        assert c_snap.execute("SELECT COUNT(*) FROM device_sync_logs").fetchone()[0] == 0
    finally:
        c_snap.close()

    # CRITICAL SAFETY CHECK: Live DB must still have 100% of its original rows!
    c_live = sqlite3.connect(str(live_db))
    try:
        assert c_live.execute("SELECT COUNT(*) FROM access_events").fetchone()[0] == 120
        assert c_live.execute("SELECT COUNT(*) FROM person_sync_logs").fetchone()[0] == 10
        assert c_live.execute("SELECT COUNT(*) FROM device_sync_logs").fetchone()[0] == 10
    finally:
        c_live.close()

    # 2. Full backup must still include all 120 access_events
    full_bak = await backup_service.create_backup(
        note="Full snapshot",
        mode=backup_service.BACKUP_MODE_FULL,
        trigger="manual",
        actor="admin",
        db_path=live_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
    )
    assert Path(full_bak["path"]).name.startswith("hikaccess_backup_")
    assert full_bak["mode"] == "full"
    assert full_bak["stats"]["events"] == 120


async def test_list_backups_uses_manifest_cache_and_fast_stats(tmp_path: Path, monkeypatch):
    """Repeated list_backups calls should hit RAM manifest cache without re-opening zip files."""
    live_db = tmp_path / "fast_stats.db"
    backups_dir = tmp_path / "cached_backups"
    faces_dir = tmp_path / "faces"
    faces_dir.mkdir(parents=True)
    _seed_sample_sqlite(live_db, events_count=5)

    # Simulate a high MAX(id) (> LARGE_EVENTS_THRESHOLD) to exercise O(log N) fast path
    conn = sqlite3.connect(str(live_db))
    conn.execute("INSERT INTO access_events (id, card_no) VALUES (12000, 'HIGH_ID')")
    conn.commit()
    conn.close()

    backup_service.invalidate_caches()
    await backup_service.create_backup(
        note="Cached item",
        mode=backup_service.BACKUP_MODE_CONFIG_AND_PERSONS,
        db_path=live_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
    )

    # First list populates/reads cache; second list must NOT open ZipFile again
    items1 = await backup_service.list_backups(backups_dir=backups_dir)
    assert len(items1) == 1
    assert items1[0]["mode"] == "config_and_persons"

    open_calls = 0
    orig_zipfile = zipfile.ZipFile

    def _counting_zipfile(*args, **kwargs):
        nonlocal open_calls
        open_calls += 1
        return orig_zipfile(*args, **kwargs)

    monkeypatch.setattr(backup_service.zipfile, "ZipFile", _counting_zipfile)
    items2 = await backup_service.list_backups(backups_dir=backups_dir)
    assert len(items2) == 1
    assert open_calls == 0, "Expected manifest cache hit with 0 ZipFile opens"

    # Live status uses O(log N) fast path without error
    live = await backup_service.get_live_status(db_path=live_db, faces_dir=faces_dir, backups_dir=backups_dir)
    assert live["stats"]["persons"] == 1
    assert live["stats"]["events"] >= 6


async def test_restore_windows_winerror32_fallback_and_schema_migration(tmp_path: Path):
    """Simulate Windows WinError 32 (locked DB handle + PermissionError on os.replace) & legacy schema migration."""
    legacy_src_db = tmp_path / "legacy_source.db"
    live_db = tmp_path / "live_target.db"
    backups_dir = tmp_path / "backups"
    faces_dir = tmp_path / "faces"
    faces_dir.mkdir(parents=True)
    (faces_dir / "emp001.jpg").write_bytes(b"\xff\xd8\xff\xe0LEGACYFACE")

    # Build legacy backup (missing newer columns member_match_mode, sync_status, area_name, door_labels)
    _seed_sample_sqlite(legacy_src_db, legacy_schema=True, events_count=15)
    bak = await backup_service.create_backup(
        note="Legacy backup",
        mode=backup_service.BACKUP_MODE_CONFIG_AND_PERSONS,
        db_path=legacy_src_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
    )
    bak_zip = Path(bak["path"])

    # Seed a different live target DB and delete the face file
    _seed_sample_sqlite(live_db, legacy_schema=False, events_count=200)
    conn_mut = sqlite3.connect(str(live_db))
    conn_mut.execute("UPDATE persons SET full_name = 'Different Live Name'")
    conn_mut.commit()
    conn_mut.close()
    (faces_dir / "emp001.jpg").unlink()

    # Keep an active SQLite connection open to live_db AND force PermissionError on os.replace (WinError 32!)
    held_conn = sqlite3.connect(str(live_db), timeout=30.0)
    held_conn.execute("SELECT COUNT(*) FROM persons").fetchone()

    def _raise_winerror32(_src, _dst):
        raise PermissionError(13, "The process cannot access the file because it is being used by another process")

    try:
        res = await backup_service.restore_backup(
            bak_zip,
            actor="admin",
            db_path=live_db,
            backups_dir=backups_dir,
            faces_dir=faces_dir,
            dispose_engine_fn=_noop_async,
            replace_fn=_raise_winerror32,
        )
    finally:
        held_conn.close()

    assert res["ok"] is True
    assert res["restore_method"] == "sqlite_online_backup"
    assert res["pre_restore_backup"].startswith("pre_restore_")
    assert (backups_dir / res["pre_restore_backup"]).is_file()
    assert (faces_dir / "emp001.jpg").read_bytes() == b"\xff\xd8\xff\xe0LEGACYFACE"

    # Verify restored data AND post-restore auto-migrated columns!
    verify_conn = sqlite3.connect(str(live_db))
    try:
        assert verify_conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert verify_conn.execute("SELECT full_name FROM persons").fetchone()[0] == "Sample User"
        ag_cols = {r[1] for r in verify_conn.execute("PRAGMA table_info('access_groups')").fetchall()}
        dev_cols = {r[1] for r in verify_conn.execute("PRAGMA table_info('devices')").fetchall()}
        assert "member_match_mode" in ag_cols
        assert "sync_status" in ag_cols
        assert "area_name" in dev_cols
        assert "door_labels" in dev_cols
        match_mode = verify_conn.execute("SELECT member_match_mode FROM access_groups").fetchone()[0]
        assert match_mode == "all_doors"
    finally:
        verify_conn.close()


async def test_backup_jobs_and_upload_restore_with_csrf(db, tmp_path: Path, monkeypatch):
    """Verify async backup jobs endpoint + FormData upload restore with CSRF & streaming size limit."""
    admin = await _make_admin(db)

    live_db = tmp_path / "http_live.db"
    backups_dir = tmp_path / "http_backups"
    faces_dir = tmp_path / "http_faces"
    faces_dir.mkdir(parents=True)
    _seed_sample_sqlite(live_db, events_count=25)

    monkeypatch.setattr(backup_service, "BACKUPS_DIR", backups_dir)
    monkeypatch.setattr(backup_service, "FACES_DIR", faces_dir)
    monkeypatch.setattr(backup_service, "resolve_backups_dir", lambda d=None: Path(d) if d else backups_dir)
    monkeypatch.setattr(backup_service, "resolve_sqlite_db_path", lambda *a, **kw: live_db)

    # Ensure restore_backup uses noop engine dispose so it doesn't touch the test fixture's engine
    orig_restore = backup_service.restore_backup

    async def _wrapped_restore(source_path, **kwargs):
        kwargs.setdefault("dispose_engine_fn", _noop_async)
        return await orig_restore(source_path, **kwargs)

    monkeypatch.setattr(backup_service, "restore_backup", _wrapped_restore)

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    try:
        token = create_access_token({"sub": admin.username})
        csrf = "csrf-backup-restore-test-token"
        cookies = {"access_token": token, "csrf_token": csrf}
        csrf_hdr = {"X-CSRF-Token": csrf}

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test", cookies=cookies) as client:
            # 1. Start async backup job (config_and_persons)
            j_r = await client.post(
                "/api/v1/backup/jobs",
                headers=csrf_hdr,
                json={"note": "Async fast test", "mode": "config_and_persons"},
            )
            assert j_r.status_code == 202, j_r.text
            job_id = j_r.json()["job"]["job_id"]

            # Poll until completed
            job_data = None
            for _ in range(50):
                st_r = await client.get(f"/api/v1/backup/jobs/{job_id}")
                assert st_r.status_code == 200
                job_data = st_r.json()["job"]
                if job_data["status"] in ("completed", "failed"):
                    break
                await asyncio.sleep(0.05)

            assert job_data is not None and job_data["status"] == "completed", job_data
            assert job_data["percent"] == 100
            bak_fname = job_data["backup"]["filename"]
            assert bak_fname.startswith("hikaccess_config_")
            bak_bytes = (backups_dir / bak_fname).read_bytes()

            # Mutate live_db so we can verify restore via FormData upload
            c = sqlite3.connect(str(live_db))
            c.execute("UPDATE persons SET full_name = 'Overwritten Name'")
            c.commit()
            c.close()

            # 2. FormData upload WITHOUT CSRF header must be blocked (403)
            no_csrf_r = await client.post(
                "/api/v1/backup/restore-upload",
                files={"file": (bak_fname, bak_bytes, "application/zip")},
            )
            assert no_csrf_r.status_code == 403

            # 3. FormData upload with invalid non-SQLite .db must be rejected (400)
            bad_db_r = await client.post(
                "/api/v1/backup/restore-upload",
                headers=csrf_hdr,
                files={"file": ("fake.db", b"NOT_A_VALID_SQLITE_HEADER_BYTES", "application/octet-stream")},
            )
            assert bad_db_r.status_code == 400
            assert "SQLite" in bad_db_r.json()["detail"]

            # 4. FormData upload WITH CSRF header succeeds and restores data!
            up_r = await client.post(
                "/api/v1/backup/restore-upload",
                headers=csrf_hdr,
                files={"file": (bak_fname, bak_bytes, "application/zip")},
            )
            assert up_r.status_code == 200, up_r.text
            up_data = up_r.json()
            assert up_data["ok"] is True
            assert up_data["pre_restore_backup"].startswith("pre_restore_")

            c2 = sqlite3.connect(str(live_db))
            assert c2.execute("SELECT full_name FROM persons").fetchone()[0] == "Sample User"
            c2.close()

            # 5. Streaming upload size cap rejects early with 400
            monkeypatch.setattr(backup_service, "MAX_RESTORE_UPLOAD_BYTES", 1024)
            big_r = await client.post(
                "/api/v1/backup/restore-upload",
                headers=csrf_hdr,
                files={"file": ("too_big.zip", b"X" * 2048, "application/zip")},
            )
            assert big_r.status_code == 400
    finally:
        app.dependency_overrides.clear()


async def test_background_tasks_yield_while_restore_in_progress(db, monkeypatch):
    """Poller and SQL Server sync must skip DB writes while restore_in_progress flag is active."""
    monkeypatch.setattr(backup_service, "_restore_in_progress", True)
    assert backup_service.is_restore_in_progress() is True

    fp_res = await poller.run_fast_poll_once(device_ids=[1])
    assert fp_res["polled"] == 0

    sql_res = await sql_server_service.sync_pending_events(db, force=True)
    assert sql_res["status"] == "skipped"

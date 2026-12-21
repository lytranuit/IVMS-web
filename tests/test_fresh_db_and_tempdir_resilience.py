"""Regression tests for fresh DB startup, legacy .env compatibility, and TEMP/backups/.tmp resilience."""

import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings
from app.core.database import get_db
from app.core.security import create_access_token
from app.main import (
    _bootstrap_sync,
    _bootstrap_system_settings,
    _ensure_indexes,
    _ensure_safe_tempdir,
    _ensure_tables,
    _migrate_columns,
    _migrate_plaintext_secrets,
    app,
)
from app.services import backup_service

pytestmark = pytest.mark.asyncio
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_settings_ignores_legacy_env_vars(tmp_path):
    """Settings must accept old .env files containing removed AI/legacy variables without error."""
    legacy_env = tmp_path / ".env"
    legacy_env.write_text(
        "\n".join([
            "APP_NAME=Hik Access System",
            "SECRET_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "AI_ENABLED=true",
            "AI_PROVIDER=openrouter",
            "OPENAI_API_KEY=sk-legacy-dummy",
            "OPENROUTER_API_KEY=or-legacy-dummy",
            "AZURE_OPENAI_ENDPOINT=https://legacy.example.invalid",
            "DEVICE_HOST=192.0.2.99",
            "LATE_THRESHOLD_HOUR=9",
            "UNKNOWN_FUTURE_VAR=hello",
        ]),
        encoding="utf-8",
    )
    loaded = Settings(_env_file=str(legacy_env))
    assert loaded.app_name == "Hik Access System"
    assert not hasattr(loaded, "ai_enabled")
    assert not hasattr(loaded, "openai_api_key")


async def test_fresh_empty_sqlite_db_startup_and_routes(tmp_path):
    """A brand-new empty SQLite DB runs Alembic + ORM bootstrap cleanly and serves HTTP 200."""
    fresh_db = tmp_path / "fresh_hikaccess.db"
    db_url = f"sqlite+aiosqlite:///{fresh_db.resolve().as_posix()}"

    env = dict(os.environ)
    env["DATABASE_URL"] = db_url
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"Alembic failed on fresh DB: {res.stderr}"

    sync_engine = create_engine(f"sqlite:///{fresh_db.resolve().as_posix()}")
    try:
        with sync_engine.begin() as conn:
            _ensure_tables(conn)
            _migrate_columns(conn)
            _ensure_indexes(conn)
            _bootstrap_system_settings(conn)
            _bootstrap_sync(conn)
            _migrate_plaintext_secrets(conn)
            tables = {
                row[0]
                for row in conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type='table'")
                ).fetchall()
            }
    finally:
        sync_engine.dispose()

    # Core tables exist; legacy removed tables are NOT created on a fresh install
    for required in (
        "users", "devices", "person_folders", "persons", "person_cards",
        "person_fingerprints", "access_groups", "access_group_doors",
        "access_group_members", "access_events", "device_sync_logs",
        "person_sync_logs", "third_party_db_configs", "api_keys",
        "audit_logs", "system_settings",
    ):
        assert required in tables, f"Missing table on fresh DB: {required}"

    for legacy in ("employees", "holidays", "attendance_records", "ai_settings", "ai_request_logs", "conversations"):
        assert legacy not in tables, f"Legacy table should not be created on fresh DB: {legacy}"

    # Verify active Web UI & OpenAPI routes return HTTP 200 on this fresh DB
    fresh_engine = create_async_engine(db_url, echo=False)
    fresh_factory = async_sessionmaker(fresh_engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with fresh_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db
    try:
        admin_cookie = {"access_token": create_access_token({"sub": "admin"})}
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            for path in (
                "/", "/login", "/docs", "/dashboard", "/devices", "/persons",
                "/access-groups", "/events", "/doors", "/sql-server",
                "/settings", "/health", "/backup", "/api-integration", "/audit-logs",
            ):
                r = await client.get(path, cookies=admin_cookie)
                assert r.status_code == 200, f"{path} returned {r.status_code}: {r.text[:200]}"

            # Legacy removed API & HTML routes must return 404
            for old_path in (
                "/api/v1/employees", "/api/v1/holidays", "/api/v1/attendance",
                "/api/v1/reports/daily", "/api/v1/ai/settings", "/api/v1/device/health",
                "/api/v1/access-events", "/api/v1/setup/status", "/setup",
            ):
                r = await client.get(old_path, cookies=admin_cookie)
                assert r.status_code == 404, f"Legacy route {old_path} still active: {r.status_code}"
    finally:
        app.dependency_overrides.pop(get_db, None)
        await fresh_engine.dispose()


async def test_backup_and_restore_survive_deleted_tempdir(tmp_path, monkeypatch):
    """Even when tempfile.tempdir / TEMP points to a deleted directory (WinError 3 scenario),
    create_backup and restore_backup stage inside <backup_dir>/.tmp and succeed 100%."""
    live_db = tmp_path / "live.db"
    backups_dir = tmp_path / "backups"
    faces_dir = tmp_path / "faces"
    faces_dir.mkdir()

    # Seed minimal valid SQLite DB with required tables
    conn = sqlite3.connect(str(live_db))
    try:
        conn.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);
            CREATE TABLE devices (id INTEGER PRIMARY KEY, name TEXT);
            CREATE TABLE persons (id INTEGER PRIMARY KEY, employee_no TEXT, full_name TEXT);
            CREATE TABLE access_groups (id INTEGER PRIMARY KEY, name TEXT);
            INSERT INTO users (id, username) VALUES (1, 'admin');
            INSERT INTO persons (id, employee_no, full_name) VALUES (1, 'NV001', 'Temp Test');
        """)
        conn.commit()
    finally:
        conn.close()

    # Simulate Orca/agent deleting the launcher's ephemeral TEMP directory
    deleted_tmp = tmp_path / "orca" / "acp-temp" / "run-deleted"
    assert not deleted_tmp.exists()
    monkeypatch.setenv("TEMP", str(deleted_tmp))
    monkeypatch.setenv("TMP", str(deleted_tmp))
    monkeypatch.setattr(tempfile, "tempdir", str(deleted_tmp))

    # 1. create_backup must succeed using backups/.tmp without hitting WinError 3
    info = await backup_service.create_backup(
        note="temp-resilience-test",
        mode=backup_service.BACKUP_MODE_FULL,
        actor="tester",
        db_path=live_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
    )
    archive_path = backups_dir / info["filename"]
    assert archive_path.is_file()
    assert (backups_dir / ".tmp").is_dir()

    # .tmp directory must never appear in list_backups
    listed = await backup_service.list_backups(backups_dir=backups_dir)
    assert [x["filename"] for x in listed] == [info["filename"]]

    # 2. restore_backup must also succeed using backups/.tmp without hitting WinError 3
    async def _noop_dispose():
        return None

    res = await backup_service.restore_backup(
        archive_path,
        actor="tester",
        db_path=live_db,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
        dispose_engine_fn=_noop_dispose,
    )
    assert res["ok"] is True
    assert res["pre_restore_backup"] is not None

    # 3. _ensure_safe_tempdir normalizes broken/acp-temp TEMP to an existing persistent dir
    chosen = _ensure_safe_tempdir()
    assert os.path.isdir(chosen)
    assert "acp-temp" not in chosen.lower()
    assert tempfile.gettempdir() == chosen

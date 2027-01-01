import asyncio
import os
import sys
import tempfile
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.v1 import (
    auth, audit_logs, devices, folders, persons, access_groups, events,
    sql_server, backup, integrations,
)
from app.api.v1.settings import router as settings_router
from app.core.config import DEFAULT_SECRET_KEY_PLACEHOLDER, settings

from app.core.csrf import csrf_middleware
from app.core.database import async_session_factory, engine
from app.core.logging import setup_logging
from app.core.security import decrypt_secret, encrypt_secret, is_encrypted_secret
from app.dashboard import router as dashboard_router
from app.models.base import Base
import app.models.user  # noqa: F401
import app.models.access_event  # noqa: F401
import app.models.audit_log  # noqa: F401
import app.models.device_sync_log  # noqa: F401
import app.models.system_settings  # noqa: F401
import app.models.device  # noqa: F401
import app.models.person_folder  # noqa: F401
import app.models.person  # noqa: F401
import app.models.access_group  # noqa: F401
import app.models.person_sync_log  # noqa: F401
import app.models.third_party_db  # noqa: F401
import app.models.api_key  # noqa: F401

logger = setup_logging()

_poll_stop_event: asyncio.Event | None = None


def _ensure_safe_tempdir() -> str:
    """Ensure TEMP/TMP/tempfile.tempdir points to a persistent, existing, writable directory.

    Prevents WinError 3 / PermissionError in tempfile/UploadFile when spawned from an
    ephemeral shell (e.g. acp-temp) or under NT AUTHORITY\\SYSTEM (systemprofile).
    """
    def _is_ephemeral_or_unusable(path_str: str | None) -> bool:
        if not path_str or not path_str.strip():
            return True
        low = path_str.replace("/", "\\").lower()
        if "acp-temp" in low or "\\orca\\" in low or "systemprofile" in low:
            return True
        return not os.path.isdir(path_str)

    current_tmp = os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.tempdir
    if not _is_ephemeral_or_unusable(current_tmp):
        try:
            actual = tempfile.gettempdir()
            if not _is_ephemeral_or_unusable(actual):
                return actual
        except Exception:
            pass

    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates: list[str] = []
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data and "systemprofile" not in local_app_data.replace("/", "\\").lower():
        candidates.append(os.path.join(local_app_data, "Temp"))
    candidates.append(os.path.join(project_dir, "logs", "tmp"))

    chosen = candidates[-1]
    for cand in candidates:
        try:
            os.makedirs(cand, exist_ok=True)
            if os.path.isdir(cand):
                chosen = cand
                break
        except OSError:
            continue

    os.environ["TEMP"] = chosen
    os.environ["TMP"] = chosen
    tempfile.tempdir = chosen
    logger.info("Normalized process temp directory to: %s", chosen)
    return chosen


_ensure_safe_tempdir()


def _ensure_tables(sync_conn):
    Base.metadata.create_all(sync_conn, checkfirst=True)
    logger.info("Ensured any missing ORM tables")


def _run_alembic_migrations():
    import subprocess
    import sys
    import os
    project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=project_dir,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        logger.error("Alembic migration failed: %s", result.stderr)
        raise RuntimeError(f"Alembic migration failed: {result.stderr}")
    logger.info("Alembic migrations up to date")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _poll_stop_event
    _ensure_safe_tempdir()
    logger.info("Starting %s (env=%s)", settings.app_name, settings.app_env)
    if (
        not settings.secret_key
        or settings.secret_key == DEFAULT_SECRET_KEY_PLACEHOLDER
        or len(settings.secret_key) < 32
    ):
        logger.warning(
            "SECURITY WARNING: SECRET_KEY is using a weak or default placeholder value! "
            "Set a strong random 64-char SECRET_KEY in .env before exposing this server."
        )
    await asyncio.to_thread(_run_alembic_migrations)
    async with engine.begin() as conn:
        await conn.run_sync(_ensure_tables)
        await conn.run_sync(_migrate_columns)
        await conn.run_sync(_ensure_indexes)
        await conn.run_sync(_bootstrap_system_settings)
        await conn.run_sync(_bootstrap_sync)
        await conn.run_sync(_migrate_plaintext_secrets)
        await conn.run_sync(_repair_legacy_event_classifications)
    await _seed_initial_data()
    from app.services import alert_stream, backup_service, sql_server_service
    sql_server_service.warm_caches_in_background()
    backup_service.warm_caches_in_background()
    _poll_stop_event = asyncio.Event()
    poll_task = asyncio.create_task(_run_polling(_poll_stop_event))
    fast_poll_task = asyncio.create_task(_run_fast_polling(_poll_stop_event))
    stream_task = asyncio.create_task(_run_alert_streams(_poll_stop_event))
    usb_bridge_handle = None
    if (
        sys.platform == "win32"
        and settings.usb_fp_bridge_auto_start
        and not os.environ.get("PYTEST_CURRENT_TEST")
    ):
        try:
            from tools.dsk1f820_local_bridge import start_bridge_in_background

            usb_bridge_handle = await asyncio.to_thread(
                start_bridge_in_background,
                "127.0.0.1",
                settings.usb_fp_bridge_port,
            )
        except Exception as e:
            logger.warning("USB fingerprint bridge auto-start skipped: %s", e)
    yield
    if usb_bridge_handle is not None:
        try:
            from tools.dsk1f820_local_bridge import stop_bridge_server

            await asyncio.to_thread(stop_bridge_server, usb_bridge_handle)
        except Exception as e:
            logger.warning("USB fingerprint bridge shutdown warning: %s", e)
    _poll_stop_event.set()
    await sql_server_service.finish_drain()
    await alert_stream.alert_stream_manager.stop()
    poll_task.cancel()
    fast_poll_task.cancel()
    stream_task.cancel()
    for t in (poll_task, fast_poll_task, stream_task):
        try:
            await t
        except asyncio.CancelledError:
            pass
    from app.adapters.device_connection_manager import close_all_http_clients

    closed_clients = await close_all_http_clients()
    if closed_clients:
        logger.info("Closed %d pooled Hikvision HTTP Keep-Alive client(s)", closed_clients)
    await engine.dispose()
    logger.info("Shutdown complete")


async def _seed_initial_data():
    from app.services import access_group_service, device_service, folder_service, sql_server_service
    try:
        async with async_session_factory() as db:
            created = await device_service.seed_default_devices(db)
            await folder_service.ensure_default_folder(db)
            await access_group_service.seed_standard_access_groups(db, only_if_empty=True)
            await sql_server_service.get_or_create_config(db)
            await db.commit()
            if created:
                logger.info("Device seed complete: %d new device(s)", created)
    except Exception as e:
        logger.warning("Initial seed failed: %s", e)


def _bootstrap_system_settings(sync_conn):
    from datetime import datetime, timezone
    from sqlalchemy import text as sa_text
    import json
    defaults = {
        "system": {"deployment_mode": "localhost", "server_host": "0.0.0.0", "server_port": 8000, "custom_domain": "", "setup_completed": False},
        "device": {"polling_interval": 60, "heartbeat_interval": 60},
    }
    now = datetime.now(timezone.utc)
    for cat, cfg in defaults.items():
        r = sync_conn.execute(sa_text("SELECT COUNT(*) FROM system_settings WHERE category = :cat"), {"cat": cat})
        if r.scalar() == 0:
            sync_conn.execute(
                sa_text("INSERT INTO system_settings (category, settings, created_at, updated_at) VALUES (:cat, :cfg, :c, :u)"),
                {"cat": cat, "cfg": json.dumps(cfg), "c": now, "u": now},
            )
    logger.info("System settings bootstrapped")


def _bootstrap_sync(sync_conn):
    from datetime import datetime, timezone
    from sqlalchemy import text
    r = sync_conn.execute(text("SELECT COUNT(*) FROM users"))
    if r.scalar() == 0:
        from app.core.security import hash_password
        now = datetime.now(timezone.utc)
        username = (settings.default_admin_username or "admin").strip() or "admin"
        pw = settings.effective_bootstrap_admin_password()
        if not pw or pw in ("admin", "changeme", "changeme-on-first-login", "change-this-immediately"):
            pw = pw or "changeme"
            logger.warning(
                "SECURITY WARNING: Bootstrapping default admin '%s' with a placeholder password. "
                "Set DEFAULT_ADMIN_PASSWORD in .env and change it immediately after login!",
                username,
            )
        sync_conn.execute(
            text("INSERT INTO users (username, password_hash, role, is_active, created_at, updated_at) VALUES (:u, :p, :r, :a, :c, :u2)"),
            {"u": username, "p": hash_password(pw), "r": "ADMIN", "a": True, "c": now, "u2": now},
        )
        logger.info("Bootstrap admin user '%s' created", username)


def _migrate_plaintext_secrets(sync_conn):
    """Transparently encrypt legacy plaintext device & SQL Server passwords at rest."""
    from sqlalchemy import text
    migrated_devices = 0
    migrated_sql = 0
    try:
        rows = sync_conn.execute(text("SELECT id, password FROM devices WHERE password IS NOT NULL AND password != ''")).fetchall()
        for dev_id, pw in rows:
            if pw and not is_encrypted_secret(pw):
                plain = decrypt_secret(pw)
                if plain:
                    enc = encrypt_secret(plain)
                    sync_conn.execute(
                        text("UPDATE devices SET password = :enc WHERE id = :id"),
                        {"enc": enc, "id": dev_id},
                    )
                    migrated_devices += 1
    except Exception as e:
        logger.warning("Device password encryption migration skipped: %s", e)

    try:
        rows = sync_conn.execute(
            text("SELECT id, password_encrypted FROM third_party_db_configs WHERE password_encrypted IS NOT NULL AND password_encrypted != ''")
        ).fetchall()
        for cfg_id, pw in rows:
            if pw and not is_encrypted_secret(pw):
                plain = decrypt_secret(pw)
                if plain:
                    enc = encrypt_secret(plain)
                    sync_conn.execute(
                        text("UPDATE third_party_db_configs SET password_encrypted = :enc WHERE id = :id"),
                        {"enc": enc, "id": cfg_id},
                    )
                    migrated_sql += 1
    except Exception as e:
        logger.warning("SQL Server password encryption migration skipped: %s", e)

    if migrated_devices or migrated_sql:
        logger.info(
            "Encrypted secrets at rest: devices=%d, sql_server_configs=%d",
            migrated_devices, migrated_sql,
        )


def _repair_legacy_event_classifications(sync_conn, *, force: bool = False) -> int:
    """Repair historical access_events misclassified under legacy Hikvision minor codes.

    Specifically fixes major=5, minor IN (3, 4, 5, 6, 7, 8, 27) where old code stored
    ACCESS_GRANTED / wrong Vietnamese labels (e.g. minor 27 = 'Xác thực hợp lệ' instead of
    'Mở cửa bất thường', minor 6 = 'Thẻ + khuôn mặt hợp lệ' instead of 'Không có quyền mở cửa').
    Uses a one-time marker in system_settings so subsequent restarts take <1ms.
    """
    from datetime import datetime, timezone
    import json
    from sqlalchemy import text
    from app.services.event_service import event_kind, label_for

    marker_key = "minor_classification_repair_v1"
    existing_mig_row = None
    existing_mig_data: dict = {}
    if not force:
        try:
            existing_mig_row = sync_conn.execute(
                text("SELECT id, settings FROM system_settings WHERE category = 'migrations'")
            ).fetchone()
            if existing_mig_row and existing_mig_row[1]:
                parsed = json.loads(existing_mig_row[1])
                if isinstance(parsed, dict):
                    existing_mig_data = parsed
                    if existing_mig_data.get(marker_key):
                        return 0
        except Exception:
            pass

    target_minors = (3, 4, 5, 6, 7, 8, 27)
    type_cases = " ".join(
        f"WHEN {m} THEN :et_{m}" for m in target_minors
    )
    label_cases = " ".join(
        f"WHEN {m} THEN :el_{m}" for m in target_minors
    )
    params: dict[str, str] = {}
    for m in target_minors:
        params[f"et_{m}"] = event_kind(5, m)
        params[f"el_{m}"] = label_for(5, m)

    repaired = 0
    try:
        res = sync_conn.execute(
            text(
                f"UPDATE access_events "
                f"SET event_type = CASE minor {type_cases} ELSE event_type END, "
                f"    event_label = CASE minor {label_cases} ELSE event_label END "
                f"WHERE major = 5 AND minor IN (3, 4, 5, 6, 7, 8, 27) "
                f"  AND (event_type IS NULL OR event_type != CASE minor {type_cases} ELSE event_type END "
                f"       OR event_label IS NULL OR event_label != CASE minor {label_cases} ELSE event_label END)"
            ),
            params,
        )
        repaired = int(res.rowcount or 0)
    except Exception as e:
        logger.warning("Legacy event classification repair skipped: %s", e)
        return 0

    try:
        now = datetime.now(timezone.utc)
        existing_mig_data[marker_key] = True
        payload_json = json.dumps(existing_mig_data)
        if existing_mig_row is None:
            existing_mig_row = sync_conn.execute(
                text("SELECT id FROM system_settings WHERE category = 'migrations'")
            ).fetchone()
        if existing_mig_row is not None:
            sync_conn.execute(
                text("UPDATE system_settings SET settings = :cfg, updated_at = :u WHERE id = :id"),
                {"cfg": payload_json, "u": now, "id": existing_mig_row[0]},
            )
        else:
            sync_conn.execute(
                text(
                    "INSERT INTO system_settings (category, settings, created_at, updated_at) "
                    "VALUES ('migrations', :cfg, :c, :u)"
                ),
                {"cfg": payload_json, "c": now, "u": now},
            )
    except Exception as e:
        logger.debug("Could not persist migration marker %s: %s", marker_key, e)

    if repaired:
        logger.info("Repaired %d legacy access_events rows for major=5 minor in (3,4,5,6,7,8,27)", repaired)
    return repaired


def _migrate_columns(sync_conn):
    from sqlalchemy import text, inspect
    # SQLite does not support ADD COLUMN IF NOT EXISTS: sync missing ORM columns manually
    if sync_conn.dialect.name == "sqlite":
        from sqlalchemy.schema import CreateColumn
        inspector = inspect(sync_conn)
        for table in Base.metadata.sorted_tables:
            existing = {c["name"] for c in inspector.get_columns(table.name)}
            if not existing:
                continue
            for column in table.columns:
                if column.name in existing:
                    continue
                col_ddl = str(CreateColumn(column).compile(dialect=sync_conn.dialect))
                # SQLite cannot add NOT NULL columns without a constant default
                col_ddl = col_ddl.replace(" NOT NULL", "")
                try:
                    sync_conn.execute(text(f'ALTER TABLE "{table.name}" ADD COLUMN {col_ddl}'))
                    logger.info("SQLite: added column %s.%s", table.name, column.name)
                except Exception as e:
                    logger.warning("SQLite: failed to add %s.%s: %s", table.name, column.name, e)
        try:
            sync_conn.execute(text(
                "UPDATE access_groups SET member_match_mode = 'all_doors' "
                "WHERE member_match_mode IS NULL OR member_match_mode = ''"
            ))
        except Exception:
            pass
        return
    cols = [
        ("access_events", "employee_id", "INTEGER"),
        ("access_events", "raw_payload", "TEXT"),
        ("audit_logs", "actor", "VARCHAR(100)"),
        ("audit_logs", "resource_type", "VARCHAR(50)"),
        ("audit_logs", "resource_id", "VARCHAR(50)"),
        ("audit_logs", "ip_address", "VARCHAR(45)"),
        ("device_sync_logs", "events_synced", "INTEGER DEFAULT 0"),
        ("device_sync_logs", "events_skipped", "INTEGER DEFAULT 0"),
        ("device_sync_logs", "synced_at", "TIMESTAMP WITH TIME ZONE"),
        ("access_events", "device_id", "INTEGER"),
        ("access_events", "device_name", "VARCHAR(120)"),
        ("access_events", "employee_no", "VARCHAR(64)"),
        ("access_events", "person_name", "VARCHAR(200)"),
        ("access_events", "event_time", "TIMESTAMP WITH TIME ZONE"),
        ("access_events", "major", "INTEGER"),
        ("access_events", "minor", "INTEGER"),
        ("access_events", "door_no", "INTEGER"),
        ("access_events", "card_no", "VARCHAR(64)"),
        ("access_events", "verify_mode", "VARCHAR(64)"),
        ("access_events", "event_label", "VARCHAR(200)"),
        ("access_events", "sql_synced", "BOOLEAN DEFAULT FALSE"),
        ("access_events", "sql_synced_at", "TIMESTAMP WITH TIME ZONE"),
        ("access_events", "sql_sync_error", "TEXT"),
        ("third_party_db_configs", "format_options", "TEXT DEFAULT '{}'"),
        ("device_sync_logs", "device_id", "INTEGER"),
        ("device_sync_logs", "device_name", "VARCHAR(120)"),
        ("devices", "area_name", "VARCHAR(120)"),
        ("devices", "door_labels", "TEXT"),
        ("devices", "status", "VARCHAR(32) DEFAULT 'offline'"),
        ("access_groups", "sync_status", "VARCHAR(32) DEFAULT 'to_be_applied'"),
        ("access_groups", "member_match_mode", "VARCHAR(16) DEFAULT 'all_doors'"),
    ]
    for table, col, coltype in cols:
        try:
            sync_conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col} {coltype}"))
        except Exception:
            pass


def _ensure_indexes(sync_conn):
    """Create partial & covering indexes on access_events idempotently for fast status/events queries."""
    from sqlalchemy import text

    false_lit = "0" if sync_conn.dialect.name == "sqlite" else "FALSE"
    ddl_statements = [
        (
            "ix_access_events_sql_pending",
            f"CREATE INDEX IF NOT EXISTS ix_access_events_sql_pending "
            f"ON access_events(event_type, timestamp, id) WHERE sql_synced = {false_lit}",
        ),
        (
            "ix_access_events_sql_errors",
            "CREATE INDEX IF NOT EXISTS ix_access_events_sql_errors "
            "ON access_events(timestamp DESC, id DESC) "
            "WHERE sql_sync_error IS NOT NULL AND sql_sync_error != ''",
        ),
        (
            "ix_access_events_device_time",
            "CREATE INDEX IF NOT EXISTS ix_access_events_device_time "
            "ON access_events(device_id, event_time DESC)",
        ),
        (
            "ix_access_events_device_timestamp",
            "CREATE INDEX IF NOT EXISTS ix_access_events_device_timestamp "
            "ON access_events(device_id, timestamp DESC)",
        ),
    ]
    for name, ddl in ddl_statements:
        try:
            sync_conn.execute(text(ddl))
        except Exception as e:
            logger.warning("Failed to ensure index %s: %s", name, e)
    logger.info("Ensured access_events performance indexes")


async def _run_polling(stop_event: asyncio.Event):
    from app.services.poller import poll_loop
    await poll_loop(stop_event)


async def _run_fast_polling(stop_event: asyncio.Event):
    from app.services.poller import fast_poll_loop
    await fast_poll_loop(stop_event)


async def _run_alert_streams(stop_event: asyncio.Event):
    from app.services.alert_stream import alert_stream_manager
    await alert_stream_manager.run(stop_event)


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=()"
        return response


app.add_middleware(SecurityHeadersMiddleware)
app.middleware("http")(csrf_middleware)


@app.exception_handler(HTTPException)
async def redirect_unauthorized(request: Request, exc: HTTPException):
    is_api = request.url.path.startswith("/api/")
    if exc.status_code == status.HTTP_401_UNAUTHORIZED and not is_api:
        return RedirectResponse(url="/login", status_code=302)
    if exc.status_code == status.HTTP_403_FORBIDDEN and not is_api:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000", "https://localhost:8000"],
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-CSRF-Token", "X-API-Key"],
)

os.makedirs("app/static/uploads", exist_ok=True)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.mount("/uploads", StaticFiles(directory="app/static/uploads"), name="uploads")

app.include_router(dashboard_router)
app.include_router(auth.router)
app.include_router(audit_logs.router)
app.include_router(devices.router)
app.include_router(folders.router)
app.include_router(persons.router)
app.include_router(access_groups.router)
app.include_router(events.router)
app.include_router(sql_server.router)
app.include_router(backup.router)
app.include_router(integrations.router)
app.include_router(settings_router)


@app.get("/")
async def root():
    return {"message": "Hik Access System API", "version": "1.0.0"}

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.models.user import User
from app.services import alert_stream, audit_service, sql_server_service

router = APIRouter(prefix="/api/v1/sql-server", tags=["SQL Server"])

ANY_ROLE = ("ADMIN", "HR", "VIEWER")


class SqlConfigIn(BaseModel):
    enabled: bool | None = None
    host: str | None = None
    port: int | None = None
    database: str | None = None
    username: str | None = None
    password: str | None = None
    clear_password: bool | None = None
    schema_name: str | None = None
    table_name: str | None = None
    only_valid_auth: bool | None = None
    driver_preference: str | None = None
    encrypt_connection: bool | None = None
    direction_default: str | None = None
    column_mapping: dict[str, Any] | None = None
    format_options: dict[str, Any] | None = None


class PreviewSqlIn(BaseModel):
    schema_name: str = "dbo"
    table_name: str = "access_events_log"
    column_mapping: dict[str, Any]
    format_options: dict[str, Any] | None = None
    driver_preference: str | None = None


class SyncNowIn(BaseModel):
    limit: int = 500
    force: bool = True


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/config")
async def get_config(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    cfg = await sql_server_service.get_or_create_config(db)
    await db.commit()
    return {
        "config": sql_server_service.serialize_config(cfg),
        "fields": sql_server_service.FIELD_SPECS,
        "presets": sql_server_service.get_presets(),
        "format_choices": sql_server_service.FORMAT_CHOICES,
        "drivers": sql_server_service.detect_available_drivers(),
    }


@router.put("/config", dependencies=[Depends(require_csrf)])
async def update_config(
    body: SqlConfigIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        cfg = await sql_server_service.update_config(db, body.model_dump(exclude_unset=True))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db,
        current_user.username,
        "SQL_SERVER_CONFIG_UPDATE",
        "third_party_db",
        str(cfg.id),
        f"enabled={cfg.enabled} host={cfg.host}:{cfg.port} db={cfg.database} table={cfg.schema_name}.{cfg.table_name}",
        _ip(request),
    )
    await db.commit()
    return {
        "status": "ok",
        "config": sql_server_service.serialize_config(cfg),
    }


@router.post("/preview-sql", dependencies=[Depends(require_csrf)])
async def preview_sql(
    body: PreviewSqlIn,
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    try:
        create_sql = sql_server_service.build_create_table_sql(
            body.schema_name, body.table_name, body.column_mapping
        )
        pref = (body.driver_preference or "auto").strip().lower()
        if pref == "pyodbc":
            placeholder = "?"
        elif pref == "pymssql":
            placeholder = "%s"
        else:
            drivers = sql_server_service.detect_available_drivers()
            placeholder = "%s" if drivers.get("recommended_backend") == "pymssql" else "?"
        insert_sql, keys = sql_server_service.build_insert_sql(
            body.schema_name, body.table_name, body.column_mapping, placeholder=placeholder
        )
        distinct_keys = list(dict.fromkeys(keys))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"create_table_sql": create_sql, "insert_sql": insert_sql, "mapped_fields": distinct_keys}


@router.post("/test", dependencies=[Depends(require_csrf)])
async def test_connection(
    body: SqlConfigIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    override = body.model_dump(exclude_unset=True) if body else None
    try:
        res = await sql_server_service.test_connection(db, override=override)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db,
        current_user.username,
        "SQL_SERVER_TEST",
        "third_party_db",
        "default",
        f"ok={res.get('ok')} {res.get('message', '')[:200]}",
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/create-table", dependencies=[Depends(require_csrf)])
async def create_table(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        res = await sql_server_service.create_target_table(db)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db,
        current_user.username,
        "SQL_SERVER_CREATE_TABLE",
        "third_party_db",
        "default",
        f"ok={res.get('ok')} {res.get('message', '')[:200]}",
        _ip(request),
    )
    await db.commit()
    return res


@router.post("/sync-now", dependencies=[Depends(require_csrf)])
async def sync_now(
    body: SyncNowIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    limit = body.limit if body else 200
    force = body.force if body else True
    res = await sql_server_service.sync_and_commit(db, limit=limit, force=force)
    if res["status"] == "busy":
        raise HTTPException(409, "Đang đồng bộ tất cả. Xem tiến độ trên trang SQL Server.")
    await audit_service.log(
        db,
        current_user.username,
        "SQL_SERVER_SYNC_NOW",
        "third_party_db",
        "default",
        f"status={res.get('status')} synced={res.get('synced', 0)} failed={res.get('failed', 0)}",
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/sync-all", dependencies=[Depends(require_csrf)])
async def sync_all(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        return await sql_server_service.start_drain(db, current_user.username)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@router.get("/status")
async def get_status(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    stats = await sql_server_service.get_sync_stats(db)
    await db.commit()
    stream_info = alert_stream.alert_stream_manager.get_status()
    base = str(request.base_url).rstrip("/")
    return {
        "stats": stats,
        "drain": sql_server_service.drain_status(),
        "drivers": sql_server_service.detect_available_drivers(),
        "realtime": {
            **stream_info,
            "webhook_url": f"{base}/api/v1/events/hikvision-push",
        },
    }

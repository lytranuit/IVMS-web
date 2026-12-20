import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.csrf import require_csrf
from app.core.database import async_session_factory, get_db
from app.core.deps import require_role
from app.models.user import User
from app.services import audit_service, backup_service

router = APIRouter(prefix="/api/v1/backup", tags=["Backup & Restore"])


class BackupCreateIn(BaseModel):
    note: str | None = ""


class BackupScheduleIn(BaseModel):
    enabled: bool = False
    hour: int = 2
    minute: int = 0
    keep_count: int = 7


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("")
async def list_backups(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    items = await backup_service.list_backups()
    schedule = await backup_service.get_schedule_config(db)
    live = await backup_service.get_live_status()
    return {
        "items": items,
        "schedule": schedule,
        "live": live,
    }


@router.post("/create", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def create_backup(
    body: BackupCreateIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    req = body or BackupCreateIn()
    try:
        info = await backup_service.create_backup(
            note=req.note or "",
            trigger="manual",
            actor=current_user.username,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db,
        current_user.username,
        "BACKUP_CREATE",
        "backup",
        info["filename"],
        f"size={info['size_bytes']} note={info.get('note') or ''}",
        _ip(request) if request else None,
    )
    await db.commit()
    return {"status": "ok", "backup": info}


@router.get("/{filename}/download")
async def download_backup(
    filename: str,
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        path = backup_service.get_backup_file_path(filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return FileResponse(
        path=str(path),
        media_type="application/zip",
        filename=path.name,
    )


@router.delete("/{filename}", dependencies=[Depends(require_csrf)])
async def delete_backup(
    filename: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        backup_service.delete_backup_file(filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    await audit_service.log(
        db, current_user.username, "BACKUP_DELETE", "backup", filename, "deleted", _ip(request)
    )
    await db.commit()
    return {"status": "ok", "filename": filename}


@router.post("/{filename}/restore", dependencies=[Depends(require_csrf)])
async def restore_from_server_backup(
    filename: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        source_path = backup_service.get_backup_file_path(filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))

    actor = current_user.username
    ip = _ip(request)
    # Close current request session before swapping the SQLite file
    await db.close()

    try:
        res = await backup_service.restore_backup(source_path, actor=actor)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    # Log into the newly restored DB using a fresh session
    try:
        async with async_session_factory() as fresh_db:
            await audit_service.log(
                fresh_db,
                actor,
                "BACKUP_RESTORE",
                "backup",
                filename,
                f"pre_restore={res.get('pre_restore_backup')} stats={res.get('restored_stats')}",
                ip,
            )
            await fresh_db.commit()
    except Exception:
        pass
    return res


@router.post("/restore-upload", dependencies=[Depends(require_csrf)])
async def restore_from_upload(
    request: Request,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    orig_name = (file.filename or "upload.zip").strip()
    lower = orig_name.lower()
    if not (lower.endswith(".zip") or lower.endswith(".db")):
        raise HTTPException(status_code=400, detail="Chỉ hỗ trợ file backup .zip hoặc .db")

    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="File upload rỗng")
    if len(content) > 500 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File quá lớn (tối đa 500MB)")

    actor = current_user.username
    ip = _ip(request)
    await db.close()

    with tempfile.TemporaryDirectory(prefix="hik_up_restore_") as tmp:
        safe_name = Path(orig_name).name
        up_path = Path(tmp) / safe_name
        up_path.write_bytes(content)
        try:
            res = await backup_service.restore_backup(up_path, actor=actor)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    try:
        async with async_session_factory() as fresh_db:
            await audit_service.log(
                fresh_db,
                actor,
                "BACKUP_RESTORE_UPLOAD",
                "backup",
                safe_name,
                f"pre_restore={res.get('pre_restore_backup')} stats={res.get('restored_stats')}",
                ip,
            )
            await fresh_db.commit()
    except Exception:
        pass
    return res


@router.put("/schedule", dependencies=[Depends(require_csrf)])
async def update_backup_schedule(
    body: BackupScheduleIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    cfg = await backup_service.update_schedule_config(db, body.model_dump())
    await audit_service.log(
        db,
        current_user.username,
        "BACKUP_SCHEDULE_UPDATE",
        "backup",
        "schedule",
        f"enabled={cfg['enabled']} time={cfg['hour']:02d}:{cfg['minute']:02d} keep={cfg['keep_count']}",
        _ip(request),
    )
    await db.commit()
    return {"status": "ok", "schedule": cfg}

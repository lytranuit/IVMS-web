import asyncio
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
    mode: str | None = backup_service.BACKUP_MODE_FULL


class BackupScheduleIn(BaseModel):
    enabled: bool = False
    hour: int = 2
    minute: int = 0
    keep_count: int = 7


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _stream_upload_to_file(upload: UploadFile, dest_path: Path, max_bytes: int) -> int:
    """Stream an UploadFile to disk in 1 MB chunks without buffering whole file in RAM."""
    total = 0
    chunk_size = backup_service.UPLOAD_CHUNK_BYTES

    def _open_file():
        return open(dest_path, "wb")

    fh = await asyncio.to_thread(_open_file)
    try:
        while True:
            chunk = await upload.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(
                    status_code=400,
                    detail=f"File quá lớn (tối đa {max_bytes // (1024 * 1024)}MB)",
                )
            await asyncio.to_thread(fh.write, chunk)
    finally:
        await asyncio.to_thread(fh.close)
        await upload.close()
    return total


@router.get("")
async def list_backups(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    items, live = await asyncio.gather(
        backup_service.list_backups(),
        backup_service.get_live_status(),
    )
    schedule = await backup_service.get_schedule_config(db)
    return {
        "items": items,
        "schedule": schedule,
        "live": live,
        "active_job": backup_service.get_latest_active_job(),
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
            mode=req.mode or backup_service.BACKUP_MODE_FULL,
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
        f"mode={info.get('mode', 'full')} size={info['size_bytes']} note={info.get('note') or ''}",
        _ip(request) if request else None,
    )
    await db.commit()
    return {"status": "ok", "backup": info}


@router.post("/jobs", status_code=status.HTTP_202_ACCEPTED, dependencies=[Depends(require_csrf)])
async def start_backup_job(
    body: BackupCreateIn | None = None,
    request: Request = None,
    current_user: User = Depends(require_role("ADMIN")),
):
    req = body or BackupCreateIn()
    actor = current_user.username
    ip = _ip(request) if request else None

    async def _on_complete(info: dict):
        async with async_session_factory() as fresh_db:
            await audit_service.log(
                fresh_db,
                actor,
                "BACKUP_CREATE",
                "backup",
                info["filename"],
                f"mode={info.get('mode', 'full')} size={info['size_bytes']} note={info.get('note') or ''}",
                ip,
            )
            await fresh_db.commit()

    try:
        job = backup_service.start_backup_job(
            note=req.note or "",
            mode=req.mode or backup_service.BACKUP_MODE_CONFIG_AND_PERSONS,
            trigger="manual",
            actor=actor,
            on_complete=_on_complete,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"status": "accepted", "job": job}


@router.get("/jobs/active")
async def get_active_backup_job(
    current_user: User = Depends(require_role("ADMIN")),
):
    return {"job": backup_service.get_latest_active_job()}


@router.get("/jobs/{job_id}")
async def get_backup_job_status(
    job_id: str,
    current_user: User = Depends(require_role("ADMIN")),
):
    job = backup_service.get_backup_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy tiến trình sao lưu")
    return {"job": job}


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

    actor = current_user.username
    ip = _ip(request)
    try:
        await db.rollback()
    except Exception:
        pass
    await db.close()

    staging_root = backup_service.ensure_staging_root()
    with tempfile.TemporaryDirectory(prefix="hik_up_restore_", dir=str(staging_root)) as tmp:
        safe_name = Path(orig_name).name
        up_path = Path(tmp) / safe_name
        written = await _stream_upload_to_file(
            file,
            up_path,
            max_bytes=backup_service.MAX_RESTORE_UPLOAD_BYTES,
        )
        if written <= 0:
            raise HTTPException(status_code=400, detail="File upload rỗng")
        try:
            res = await backup_service.restore_backup(up_path, actor=actor)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except RuntimeError as e:
            raise HTTPException(status_code=409, detail=str(e))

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
    # Close current request session cleanly before swapping the SQLite file
    try:
        await db.rollback()
    except Exception:
        pass
    await db.close()

    try:
        res = await backup_service.restore_backup(source_path, actor=actor)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))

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

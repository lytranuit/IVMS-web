import asyncio
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.system_settings import SystemSettings

logger = logging.getLogger("hik-access")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
FACES_DIR = PROJECT_ROOT / "app" / "static" / "uploads" / "faces"

MAX_ZIP_ENTRIES = 20000
MAX_ZIP_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB


def resolve_backups_dir(backups_dir: Path | None = None) -> Path:
    if backups_dir is not None:
        return Path(backups_dir)
    raw = (getattr(settings, "backup_dir", None) or "backups").strip() or "backups"
    p = Path(raw)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return p


BACKUPS_DIR = resolve_backups_dir()

REQUIRED_TABLES = {"users", "devices", "persons", "access_groups"}
STATS_TABLES = (
    ("devices", "devices"),
    ("persons", "persons"),
    ("cards", "person_cards"),
    ("fingerprints", "person_fingerprints"),
    ("access_groups", "access_groups"),
    ("events", "access_events"),
    ("users", "users"),
    ("api_keys", "api_keys"),
)

DEFAULT_BACKUP_SCHEDULE = {
    "enabled": False,
    "hour": 2,
    "minute": 0,
    "keep_count": max(1, int(getattr(settings, "backup_retention_count", 14) or 14)),
    "last_auto_backup_date": "",
}


def resolve_sqlite_db_path(database_url: str | None = None) -> Path:
    url = database_url or settings.database_url
    if not url.startswith("sqlite"):
        raise ValueError("Chỉ hỗ trợ sao lưu nóng SQLite trên cấu hình hiện tại")
    raw = url.split(":///", 1)[1] if ":///" in url else "hikaccess.db"
    if raw in ("", ":memory:"):
        raise ValueError("Không thể backup cơ sở dữ liệu in-memory")
    p = Path(raw)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return p


def validate_backup_filename(filename: str) -> str:
    name = (filename or "").strip()
    if not name or os.path.basename(name) != name or "/" in name or "\\" in name or ".." in name:
        raise ValueError("Tên file backup không hợp lệ")
    if not name.lower().endswith(".zip"):
        raise ValueError("Chỉ hỗ trợ file backup định dạng .zip")
    return name


def _collect_db_stats_sync(db_file: Path) -> dict[str, int]:
    stats: dict[str, int] = {}
    conn = sqlite3.connect(str(db_file), timeout=15)
    try:
        cur = conn.cursor()
        tables = {
            row[0]
            for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        for label, tbl in STATS_TABLES:
            if tbl in tables:
                try:
                    stats[label] = int(cur.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0] or 0)
                except Exception:
                    stats[label] = 0
            else:
                stats[label] = 0
    finally:
        conn.close()
    return stats


def _create_backup_sync(
    *,
    note: str = "",
    trigger: str = "manual",
    actor: str = "admin",
    prefix: str | None = None,
    db_path: Path | None = None,
    backups_dir: Path | None = None,
    faces_dir: Path | None = None,
) -> dict:
    src_db = db_path or resolve_sqlite_db_path()
    if not src_db.is_file():
        raise ValueError(f"Không tìm thấy file cơ sở dữ liệu: {src_db}")
    out_dir = resolve_backups_dir(backups_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    f_dir = faces_dir if faces_dir is not None else FACES_DIR

    now_utc = datetime.now(timezone.utc)
    try:
        local_now = now_utc.astimezone(ZoneInfo(settings.timezone))
    except Exception:
        local_now = now_utc
    stamp = local_now.strftime("%Y%m%d_%H%M%S")
    tag = prefix or ("auto_backup" if trigger == "auto" else ("pre_restore" if trigger == "pre_restore" else "hikaccess_backup"))
    filename = f"{tag}_{stamp}.zip"
    target_zip = out_dir / filename
    # Avoid collision if created twice in the same second
    counter = 1
    while target_zip.exists():
        filename = f"{tag}_{stamp}_{counter}.zip"
        target_zip = out_dir / filename
        counter += 1

    with tempfile.TemporaryDirectory(prefix="hik_bak_") as tmp:
        tmp_path = Path(tmp)
        snap_db = tmp_path / "hikaccess.db"

        src_conn = sqlite3.connect(str(src_db), timeout=30)
        dst_conn = sqlite3.connect(str(snap_db))
        try:
            src_conn.backup(dst_conn)
            dst_conn.commit()
        finally:
            dst_conn.close()
            src_conn.close()

        stats = _collect_db_stats_sync(snap_db)

        face_files: list[Path] = []
        if f_dir.is_dir():
            for item in sorted(f_dir.rglob("*")):
                if item.is_file():
                    face_files.append(item)

        manifest = {
            "app": "Hik Access System",
            "version": "2.0.0",
            "filename": filename,
            "created_at": now_utc.isoformat(),
            "trigger": trigger,
            "actor": actor,
            "note": (note or "").strip()[:500],
            "stats": stats,
            "faces_count": len(face_files),
        }

        tmp_zip = tmp_path / filename
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.write(snap_db, arcname="hikaccess.db")
            zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
            for fp in face_files:
                rel = fp.relative_to(f_dir).as_posix()
                zf.write(fp, arcname=f"uploads/faces/{rel}")

        shutil.move(str(tmp_zip), str(target_zip))

    size_bytes = target_zip.stat().st_size
    return {
        **manifest,
        "size_bytes": size_bytes,
        "path": str(target_zip),
    }


async def create_backup(
    *,
    note: str = "",
    trigger: str = "manual",
    actor: str = "admin",
    prefix: str | None = None,
    db_path: Path | None = None,
    backups_dir: Path | None = None,
    faces_dir: Path | None = None,
) -> dict:
    return await asyncio.to_thread(
        _create_backup_sync,
        note=note,
        trigger=trigger,
        actor=actor,
        prefix=prefix,
        db_path=db_path,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
    )


def _list_backups_sync(backups_dir: Path | None = None) -> list[dict]:
    out_dir = resolve_backups_dir(backups_dir)
    if not out_dir.is_dir():
        return []
    entries: list[dict] = []
    for p in out_dir.glob("*.zip"):
        if not p.is_file():
            continue
        stat = p.stat()
        meta: dict = {
            "filename": p.name,
            "size_bytes": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            "trigger": (
                "pre_restore" if p.name.startswith("pre_restore_")
                else ("auto" if p.name.startswith("auto_backup_") else "manual")
            ),
            "actor": "",
            "note": "",
            "stats": {},
            "faces_count": 0,
            "version": "",
        }
        try:
            with zipfile.ZipFile(p, "r") as zf:
                if "manifest.json" in zf.namelist():
                    m = json.loads(zf.read("manifest.json").decode("utf-8"))
                    if isinstance(m, dict):
                        meta.update({
                            "created_at": m.get("created_at") or meta["created_at"],
                            "trigger": m.get("trigger") or meta["trigger"],
                            "actor": m.get("actor") or "",
                            "note": m.get("note") or "",
                            "stats": m.get("stats") or {},
                            "faces_count": int(m.get("faces_count") or 0),
                            "version": m.get("version") or "",
                        })
        except Exception:
            meta["corrupted"] = True
        entries.append(meta)
    entries.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return entries


async def list_backups(backups_dir: Path | None = None) -> list[dict]:
    return await asyncio.to_thread(_list_backups_sync, backups_dir)


def get_backup_file_path(filename: str, backups_dir: Path | None = None) -> Path:
    clean = validate_backup_filename(filename)
    out_dir = resolve_backups_dir(backups_dir).resolve()
    target = (out_dir / clean).resolve()
    if not target.is_relative_to(out_dir) or target.parent != out_dir:
        raise ValueError("Đường dẫn backup không hợp lệ")
    if not target.is_file():
        raise FileNotFoundError(f"Không tìm thấy bản backup: {clean}")
    return target


def delete_backup_file(filename: str, backups_dir: Path | None = None) -> bool:
    target = get_backup_file_path(filename, backups_dir=backups_dir)
    target.unlink()
    return True


def _validate_sqlite_file_sync(db_file: Path) -> dict[str, int]:
    try:
        conn = sqlite3.connect(str(db_file), timeout=15)
    except Exception as e:
        raise ValueError(f"Không thể mở file SQLite: {e}") from e
    try:
        cur = conn.cursor()
        chk = cur.execute("PRAGMA integrity_check").fetchone()
        if not chk or str(chk[0]).strip().lower() != "ok":
            raise ValueError(f"File SQLite không toàn vẹn (integrity_check: {chk})")
        tables = {
            row[0]
            for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        missing = sorted(REQUIRED_TABLES - tables)
        if missing:
            raise ValueError(
                f"File backup thiếu các bảng cốt lõi: {', '.join(missing)}. Từ chối khôi phục để bảo vệ dữ liệu."
            )
    except sqlite3.DatabaseError as e:
        raise ValueError(f"File không phải cơ sở dữ liệu SQLite hợp lệ: {e}") from e
    finally:
        conn.close()
    return _collect_db_stats_sync(db_file)


def _extract_and_validate_sync(source_path: Path, tmp_dir: Path) -> tuple[Path, Path | None, dict, dict[str, int]]:
    if not source_path.is_file():
        raise ValueError("Không tìm thấy file backup nguồn")
    manifest: dict = {}
    extracted_faces: Path | None = None
    lower_name = source_path.name.lower()

    if lower_name.endswith(".zip") or zipfile.is_zipfile(source_path):
        try:
            with zipfile.ZipFile(source_path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ZIP_ENTRIES:
                    raise ValueError("File .zip chứa quá nhiều tệp (vượt giới hạn an toàn)")
                total_uncompressed = 0
                for info in infos:
                    mname = info.filename
                    norm_m = mname.replace("\\", "/")
                    if (
                        norm_m.startswith("/")
                        or ":" in norm_m
                        or ".." in Path(norm_m).parts
                    ):
                        raise ValueError(f"Phát hiện đường dẫn không an toàn trong file .zip (Zip Slip): {mname}")
                    total_uncompressed += max(0, int(info.file_size or 0))
                    if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                        raise ValueError("Tổng dung lượng giải nén file .zip vượt giới hạn an toàn (2GB)")

                names = [i.filename for i in infos]
                db_member = None
                for candidate in ("hikaccess.db",):
                    if candidate in names:
                        db_member = candidate
                        break
                if db_member is None:
                    db_candidates = [n for n in names if n.lower().endswith(".db") and "/" not in n and "\\" not in n]
                    if db_candidates:
                        db_member = db_candidates[0]
                if db_member is None:
                    raise ValueError("File .zip backup không chứa hikaccess.db")

                # Safe extraction (prevent zip-slip)
                extracted_db = tmp_dir / "hikaccess.db"
                with zf.open(db_member, "r") as src, open(extracted_db, "wb") as dst:
                    shutil.copyfileobj(src, dst)

                if "manifest.json" in names:
                    try:
                        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                    except Exception:
                        manifest = {}

                faces_members = [n for n in names if n.startswith("uploads/faces/") and not n.endswith("/")]
                if faces_members:
                    extracted_faces = tmp_dir / "faces"
                    extracted_faces.mkdir(parents=True, exist_ok=True)
                    base_resolved = extracted_faces.resolve()
                    for member in faces_members:
                        rel = member[len("uploads/faces/"):].lstrip("/")
                        if not rel or ".." in Path(rel).parts:
                            continue
                        dest = (extracted_faces / rel).resolve()
                        if base_resolved not in dest.parents and dest != base_resolved:
                            continue
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(member, "r") as src, open(dest, "wb") as dst:
                            shutil.copyfileobj(src, dst)
        except zipfile.BadZipFile as e:
            raise ValueError("File .zip bị hỏng hoặc sai định dạng") from e
    else:
        extracted_db = tmp_dir / "hikaccess.db"
        shutil.copy2(source_path, extracted_db)

    stats = _validate_sqlite_file_sync(extracted_db)
    return extracted_db, extracted_faces, manifest, stats


async def restore_backup(
    source_path: Path,
    *,
    actor: str = "admin",
    db_path: Path | None = None,
    backups_dir: Path | None = None,
    faces_dir: Path | None = None,
    dispose_engine_fn: Callable[[], Awaitable[None]] | None = None,
) -> dict:
    """Safely validate archive, take pre_restore snapshot, dispose SQLAlchemy pool, replace DB + clean WAL/SHM."""
    target_db = db_path or resolve_sqlite_db_path()
    out_dir = resolve_backups_dir(backups_dir)
    f_dir = faces_dir if faces_dir is not None else FACES_DIR

    with tempfile.TemporaryDirectory(prefix="hik_restore_") as tmp:
        tmp_path = Path(tmp)
        # 1. Validate BEFORE touching live DB or creating pre_restore
        extracted_db, extracted_faces, manifest, restored_stats = await asyncio.to_thread(
            _extract_and_validate_sync, source_path, tmp_path
        )

        # 2. Automatic pre_restore safety snapshot
        pre_restore_info = None
        if target_db.is_file():
            pre_restore_info = await create_backup(
                note=f"Tự động tạo trước khi khôi phục từ {source_path.name}",
                trigger="pre_restore",
                actor=actor,
                prefix="pre_restore",
                db_path=target_db,
                backups_dir=out_dir,
                faces_dir=f_dir,
            )

        # 3. Dispose SQLAlchemy engine to release file locks on Windows
        if dispose_engine_fn is not None:
            await dispose_engine_fn()
        else:
            from app.core.database import engine
            await engine.dispose()

        # 4. Replace DB and remove stale -wal / -shm files
        def _swap_files():
            for suffix in ("-wal", "-shm"):
                stale = Path(str(target_db) + suffix)
                if stale.exists():
                    try:
                        stale.unlink()
                    except OSError as e:
                        logger.warning("Could not remove stale %s: %s", stale, e)
            target_db.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(extracted_db, target_db)
            # Re-clean any wal/shm just in case
            for suffix in ("-wal", "-shm"):
                stale = Path(str(target_db) + suffix)
                if stale.exists():
                    try:
                        stale.unlink()
                    except OSError:
                        pass
            faces_restored = 0
            if extracted_faces is not None and extracted_faces.is_dir():
                f_dir.mkdir(parents=True, exist_ok=True)
                for item in extracted_faces.rglob("*"):
                    if item.is_file():
                        rel = item.relative_to(extracted_faces)
                        dst = f_dir / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(item, dst)
                        faces_restored += 1
            return faces_restored

        faces_restored = await asyncio.to_thread(_swap_files)

    return {
        "ok": True,
        "source": source_path.name,
        "pre_restore_backup": pre_restore_info["filename"] if pre_restore_info else None,
        "restored_stats": restored_stats,
        "faces_restored": faces_restored,
        "manifest": manifest,
    }


def _get_live_status_sync(db_path: Path | None = None, faces_dir: Path | None = None, backups_dir: Path | None = None) -> dict:
    src_db = db_path or resolve_sqlite_db_path()
    f_dir = faces_dir if faces_dir is not None else FACES_DIR
    out_dir = resolve_backups_dir(backups_dir)
    db_size = src_db.stat().st_size if src_db.is_file() else 0
    wal_path = Path(str(src_db) + "-wal")
    wal_size = wal_path.stat().st_size if wal_path.is_file() else 0
    faces_count = sum(1 for p in f_dir.rglob("*") if p.is_file()) if f_dir.is_dir() else 0
    stats = _collect_db_stats_sync(src_db) if src_db.is_file() else {}
    disk_free_bytes = 0
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        disk_free_bytes = shutil.disk_usage(str(out_dir)).free
    except Exception:
        pass
    return {
        "db_path": str(src_db),
        "db_size_bytes": db_size,
        "wal_size_bytes": wal_size,
        "faces_count": faces_count,
        "stats": stats,
        "backups_dir": str(out_dir),
        "disk_free_bytes": disk_free_bytes,
    }


async def get_live_status(db_path: Path | None = None, faces_dir: Path | None = None, backups_dir: Path | None = None) -> dict:
    return await asyncio.to_thread(_get_live_status_sync, db_path, faces_dir, backups_dir)


async def get_schedule_config(db: AsyncSession) -> dict:
    row = (await db.execute(
        select(SystemSettings).where(SystemSettings.category == "backup")
    )).scalar_one_or_none()
    cfg = dict(DEFAULT_BACKUP_SCHEDULE)
    if row and isinstance(row.settings, dict):
        cfg.update(row.settings)
    return cfg


async def update_schedule_config(db: AsyncSession, data: dict) -> dict:
    row = (await db.execute(
        select(SystemSettings).where(SystemSettings.category == "backup")
    )).scalar_one_or_none()
    cfg = dict(DEFAULT_BACKUP_SCHEDULE)
    if row and isinstance(row.settings, dict):
        cfg.update(row.settings)
    if "enabled" in data:
        cfg["enabled"] = bool(data["enabled"])
    if "hour" in data:
        cfg["hour"] = max(0, min(int(data["hour"]), 23))
    if "minute" in data:
        cfg["minute"] = max(0, min(int(data["minute"]), 59))
    if "keep_count" in data:
        cfg["keep_count"] = max(1, min(int(data["keep_count"]), 90))
    if "last_auto_backup_date" in data:
        cfg["last_auto_backup_date"] = str(data["last_auto_backup_date"] or "")

    if row is None:
        row = SystemSettings(category="backup", settings=cfg)
        db.add(row)
    else:
        row.settings = cfg
    await db.flush()
    return cfg


def prune_auto_backups_sync(keep_count: int = 7, backups_dir: Path | None = None) -> list[str]:
    out_dir = resolve_backups_dir(backups_dir)
    if not out_dir.is_dir():
        return []
    keep = max(1, int(keep_count or 7))
    auto_files = sorted(
        [p for p in out_dir.glob("auto_backup_*.zip") if p.is_file()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    removed: list[str] = []
    for old in auto_files[keep:]:
        try:
            old.unlink()
            removed.append(old.name)
        except OSError:
            pass
    return removed


async def maybe_run_scheduled_backup(db: AsyncSession) -> dict | None:
    """Check if daily auto-backup is due and run it safely."""
    cfg = await get_schedule_config(db)
    if not cfg.get("enabled"):
        return None
    try:
        now_local = datetime.now(ZoneInfo(settings.timezone))
    except Exception:
        now_local = datetime.now(timezone.utc)
    today_str = now_local.strftime("%Y-%m-%d")
    if cfg.get("last_auto_backup_date") == today_str:
        return None
    target_hour = int(cfg.get("hour", 2))
    target_min = int(cfg.get("minute", 0))
    if (now_local.hour, now_local.minute) < (target_hour, target_min):
        return None

    info = await create_backup(
        note=f"Tự động sao lưu hằng ngày ({today_str})",
        trigger="auto",
        actor="system",
        prefix="auto_backup",
    )
    pruned = await asyncio.to_thread(prune_auto_backups_sync, int(cfg.get("keep_count", 7)))
    await update_schedule_config(db, {"last_auto_backup_date": today_str})
    logger.info("Scheduled daily backup created: %s (pruned=%d)", info["filename"], len(pruned))
    return info

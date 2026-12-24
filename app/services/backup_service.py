import asyncio
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.system_settings import SystemSettings

logger = logging.getLogger("hik-access")

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
FACES_DIR = PROJECT_ROOT / "app" / "static" / "uploads" / "faces"

MAX_ZIP_ENTRIES = 20000
MAX_ZIP_UNCOMPRESSED_BYTES = 5 * 1024 * 1024 * 1024  # 5 GB
MAX_RESTORE_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB
UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MB streaming chunks
SQLITE_MAGIC_HEADER = b"SQLite format 3\x00"

BACKUP_MODE_FULL = "full"
BACKUP_MODE_CONFIG_AND_PERSONS = "config_and_persons"
VALID_BACKUP_MODES = {BACKUP_MODE_FULL, BACKUP_MODE_CONFIG_AND_PERSONS}
CONFIG_ONLY_EXCLUDED_TABLES = (
    "access_events",
    "person_sync_logs",
    "device_sync_logs",
)

SQLITE_BACKUP_PAGES_PER_STEP = 2000
SQLITE_BACKUP_SLEEP_SEC = 0.01
ZIP_COMPRESS_LEVEL = 1
ZIP_STREAM_CHUNK_BYTES = 1024 * 1024  # 1 MB chunks for progress tracking

LARGE_EVENTS_THRESHOLD = 5000
EVENTS_COUNT_CACHE_TTL = 30.0
FACES_COUNT_CACHE_TTL = 15.0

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

# In-memory caches & job tracking (thread-safe)
_cache_lock = threading.Lock()
_manifest_cache: dict[tuple[str, int, int], dict[str, Any]] = {}
_events_exact_cache: dict[str, dict[str, Any]] = {}
_events_refresh_inflight: set[str] = set()
_faces_count_cache: dict[str, dict[str, Any]] = {}

_jobs_lock = threading.Lock()
_backup_jobs: dict[str, dict[str, Any]] = {}
_active_job_id: str | None = None
_MAX_STORED_JOBS = 20

_restore_state_lock = threading.Lock()
_restore_in_progress = False


def is_restore_in_progress() -> bool:
    """Return True while a database restore is swapping/rewriting SQLite."""
    return _restore_in_progress


def resolve_backups_dir(backups_dir: Path | None = None) -> Path:
    if backups_dir is not None:
        return Path(backups_dir)
    raw = (getattr(settings, "backup_dir", None) or "backups").strip() or "backups"
    p = Path(raw)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return p


BACKUPS_DIR = resolve_backups_dir()


def ensure_staging_root(backups_dir: Path | None = None) -> Path:
    """Return a persistent same-drive staging directory (`<backup_dir>/.tmp`)."""
    out_dir = resolve_backups_dir(backups_dir)
    staging_root = out_dir / ".tmp"
    staging_root.mkdir(parents=True, exist_ok=True)
    return staging_root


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


def normalize_backup_mode(mode: str | None) -> str:
    val = (mode or BACKUP_MODE_FULL).strip().lower()
    if val not in VALID_BACKUP_MODES:
        raise ValueError(
            f"Chế độ backup không hợp lệ: '{mode}'. Chỉ hỗ trợ: {', '.join(sorted(VALID_BACKUP_MODES))}"
        )
    return val


def validate_backup_filename(filename: str) -> str:
    name = (filename or "").strip()
    if not name or os.path.basename(name) != name or "/" in name or "\\" in name or ".." in name:
        raise ValueError("Tên file backup không hợp lệ")
    if not name.lower().endswith(".zip"):
        raise ValueError("Chỉ hỗ trợ file backup định dạng .zip")
    return name


def invalidate_caches() -> None:
    """Clear cached stats, face counts, and zip manifest metadata."""
    with _cache_lock:
        _manifest_cache.clear()
        _events_exact_cache.clear()
        _faces_count_cache.clear()


def _connect_sqlite_readonly(db_file: Path, timeout: float = 5.0) -> sqlite3.Connection:
    """Open SQLite database strictly read-only so live DB is never modified or write-locked."""
    try:
        uri = db_file.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=timeout)
    except Exception:
        conn = sqlite3.connect(str(db_file), timeout=timeout)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
    except Exception:
        pass
    return conn


def _refresh_exact_events_count_bg(db_file: Path, db_key: str) -> None:
    try:
        conn = _connect_sqlite_readonly(db_file, timeout=15.0)
        try:
            cur = conn.cursor()
            max_id = int(cur.execute('SELECT COALESCE(MAX(id), 0) FROM "access_events"').fetchone()[0] or 0)
            exact = int(cur.execute('SELECT COUNT(*) FROM "access_events"').fetchone()[0] or 0)
        finally:
            conn.close()
        with _cache_lock:
            _events_exact_cache[db_key] = {
                "count": exact,
                "max_id": max_id,
                "updated_at": time.monotonic(),
            }
    except Exception as e:
        logger.debug("Background exact access_events count failed for %s: %s", db_key, e)
    finally:
        with _cache_lock:
            _events_refresh_inflight.discard(db_key)


def _schedule_exact_events_count_refresh(db_file: Path, db_key: str) -> None:
    with _cache_lock:
        if db_key in _events_refresh_inflight:
            return
        _events_refresh_inflight.add(db_key)
    t = threading.Thread(
        target=_refresh_exact_events_count_bg,
        args=(db_file, db_key),
        name="backup-events-count",
        daemon=True,
    )
    t.start()


def _fast_events_count(
    cur: sqlite3.Cursor,
    db_file: Path,
    *,
    fast: bool = True,
    use_cache: bool = True,
) -> tuple[int, bool]:
    """Return (events_count, is_estimate). O(log N) on large tables via MAX(id) + 30s exact cache."""
    max_id = int(cur.execute('SELECT COALESCE(MAX(id), 0) FROM "access_events"').fetchone()[0] or 0)
    if not fast or max_id <= LARGE_EVENTS_THRESHOLD:
        exact = int(cur.execute('SELECT COUNT(*) FROM "access_events"').fetchone()[0] or 0)
        return exact, False

    if not use_cache:
        return max_id, True

    db_key = str(db_file.resolve())
    now_mono = time.monotonic()
    with _cache_lock:
        cached = _events_exact_cache.get(db_key)

    if cached is not None:
        base_count = int(cached["count"])
        base_max_id = int(cached["max_id"])
        delta = max(0, max_id - base_max_id)
        if (now_mono - float(cached["updated_at"])) > EVENTS_COUNT_CACHE_TTL:
            _schedule_exact_events_count_refresh(db_file, db_key)
        return base_count + delta, delta > 0

    # Cold cache: return instant MAX(id) (~0.1ms) and warm exact count in background thread
    _schedule_exact_events_count_refresh(db_file, db_key)
    return max_id, True


def _collect_db_stats_sync(
    db_file: Path,
    *,
    fast: bool = True,
    use_cache: bool = True,
) -> dict[str, int]:
    stats: dict[str, int] = {}
    conn = _connect_sqlite_readonly(db_file, timeout=10.0)
    try:
        cur = conn.cursor()
        tables = {
            row[0]
            for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        for label, tbl in STATS_TABLES:
            if tbl not in tables:
                stats[label] = 0
                continue
            try:
                if tbl == "access_events":
                    cnt, _ = _fast_events_count(cur, db_file, fast=fast, use_cache=use_cache)
                    stats[label] = cnt
                else:
                    stats[label] = int(cur.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0] or 0)
            except Exception:
                stats[label] = 0
    finally:
        conn.close()
    return stats


def _count_faces_cached_sync(f_dir: Path) -> int:
    if not f_dir.is_dir():
        return 0
    key = str(f_dir.resolve())
    now_mono = time.monotonic()
    try:
        dir_mtime = f_dir.stat().st_mtime_ns
    except OSError:
        dir_mtime = 0
    with _cache_lock:
        cached = _faces_count_cache.get(key)
        if (
            cached is not None
            and cached.get("mtime_ns") == dir_mtime
            and (now_mono - float(cached.get("updated_at", 0.0))) <= FACES_COUNT_CACHE_TTL
        ):
            return int(cached["count"])
    count = sum(1 for p in f_dir.rglob("*") if p.is_file())
    with _cache_lock:
        _faces_count_cache[key] = {
            "count": count,
            "mtime_ns": dir_mtime,
            "updated_at": now_mono,
        }
    return count


def _snapshot_full_sqlite_sync(
    src_db: Path,
    snap_db: Path,
    progress_cb: Callable[[str, str, int, str], None] | None = None,
) -> None:
    """Create a WAL-safe online snapshot of the full SQLite DB without starving writers."""
    src_conn = sqlite3.connect(str(src_db), timeout=30)
    dst_conn = sqlite3.connect(str(snap_db))
    try:
        def _on_sqlite_progress(_status: int, remaining: int, total: int) -> None:
            if progress_cb and total > 0:
                copied = max(0, total - remaining)
                ratio = min(1.0, copied / total)
                pct = 5 + int(ratio * 45)  # 5% -> 50%
                progress_cb(
                    "sqlite_backup",
                    "Đang sao chụp SQLite...",
                    pct,
                    f"{copied:,}/{total:,} trang SQLite",
                )

        src_conn.backup(
            dst_conn,
            pages=SQLITE_BACKUP_PAGES_PER_STEP,
            progress=_on_sqlite_progress,
            sleep=SQLITE_BACKUP_SLEEP_SEC,
        )
        dst_conn.commit()
    finally:
        dst_conn.close()
        src_conn.close()


def _snapshot_config_and_persons_sync(
    src_db: Path,
    snap_db: Path,
    progress_cb: Callable[[str, str, int, str], None] | None = None,
) -> None:
    """Create a super-fast, ACID-consistent SQLite snapshot excluding giant event/sync log tables.

    Opens src_db strictly read-only (`?mode=ro`) so live DB is 100% untouched.
    Copies complete schema (tables, indexes, views, triggers, alembic_version, user_version)
    and all rows from every configuration/personnel table into snap_db.
    """
    excluded_set = set(CONFIG_ONLY_EXCLUDED_TABLES)
    if progress_cb:
        progress_cb(
            "sqlite_backup",
            "Đang trích xuất Cấu hình & Nhân sự (read-only)...",
            15,
            "Đọc schema và dữ liệu cấu hình từ SQLite",
        )

    try:
        dst_uri = snap_db.resolve().as_uri() + "?mode=rwc"
        src_uri = src_db.resolve().as_uri() + "?mode=ro"
        dst_conn = sqlite3.connect(dst_uri, uri=True, timeout=30)
        try:
            dst_conn.execute("PRAGMA foreign_keys=OFF")
            dst_conn.execute("PRAGMA synchronous=OFF")
            dst_conn.execute("PRAGMA journal_mode=MEMORY")
            dst_conn.execute("ATTACH DATABASE ? AS src", (src_uri,))
            try:
                dst_conn.execute("BEGIN")
                uv = dst_conn.execute("PRAGMA src.user_version").fetchone()[0]
                if uv:
                    dst_conn.execute(f"PRAGMA main.user_version = {int(uv)}")

                tables = dst_conn.execute(
                    "SELECT name, sql FROM src.sqlite_master "
                    "WHERE type='table' AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL "
                    "ORDER BY rowid"
                ).fetchall()
                for _, create_sql in tables:
                    dst_conn.execute(create_sql)

                copy_tables = [name for name, _ in tables if name not in excluded_set]
                total_t = max(1, len(copy_tables))
                for idx, tbl_name in enumerate(copy_tables, start=1):
                    q = tbl_name.replace('"', '""')
                    dst_conn.execute(f'INSERT INTO main."{q}" SELECT * FROM src."{q}"')
                    if progress_cb:
                        pct = 20 + int((idx / total_t) * 35)  # 20% -> 55%
                        progress_cb(
                            "sqlite_backup",
                            "Đang sao chép bảng cấu hình & nhân sự...",
                            pct,
                            f"{idx}/{total_t} bảng ({tbl_name})",
                        )

                # Preserve sqlite_sequence for non-excluded AUTOINCREMENT tables if present
                has_src_seq = dst_conn.execute(
                    "SELECT 1 FROM src.sqlite_master WHERE type='table' AND name='sqlite_sequence'"
                ).fetchone()
                has_dst_seq = dst_conn.execute(
                    "SELECT 1 FROM main.sqlite_master WHERE type='table' AND name='sqlite_sequence'"
                ).fetchone()
                if has_src_seq and has_dst_seq:
                    placeholders = ",".join("?" for _ in CONFIG_ONLY_EXCLUDED_TABLES)
                    dst_conn.execute("DELETE FROM main.sqlite_sequence")
                    dst_conn.execute(
                        f"INSERT INTO main.sqlite_sequence SELECT * FROM src.sqlite_sequence "
                        f"WHERE name NOT IN ({placeholders})",
                        CONFIG_ONLY_EXCLUDED_TABLES,
                    )

                others = dst_conn.execute(
                    "SELECT sql FROM src.sqlite_master "
                    "WHERE type IN ('index', 'view', 'trigger') AND sql IS NOT NULL "
                    "ORDER BY CASE type WHEN 'index' THEN 1 WHEN 'view' THEN 2 WHEN 'trigger' THEN 3 ELSE 4 END, rowid"
                ).fetchall()
                for (create_sql,) in others:
                    dst_conn.execute(create_sql)

                dst_conn.commit()
            finally:
                dst_conn.execute("DETACH DATABASE src")

            dst_conn.execute("PRAGMA journal_mode=DELETE")
            dst_conn.execute("PRAGMA foreign_keys=ON")
            chk = dst_conn.execute("PRAGMA integrity_check").fetchone()
            if not chk or str(chk[0]).strip().lower() != "ok":
                raise RuntimeError(f"Snapshot integrity_check failed: {chk}")
        finally:
            dst_conn.close()
        return
    except Exception as exc:
        logger.warning(
            "Fast read-only ATTACH snapshot fell back to sqlite3.backup + temp prune: %s",
            exc,
        )
        if snap_db.exists():
            try:
                snap_db.unlink()
            except OSError:
                pass

    # Fallback: online backup into temp copy, then prune excluded tables + VACUUM ONLY on temp copy
    _snapshot_full_sqlite_sync(src_db, snap_db, progress_cb=progress_cb)
    if progress_cb:
        progress_cb(
            "pruning_temp",
            "Đang rút gọn bảng sự kiện trên bản sao tạm...",
            55,
            "DELETE log tables + VACUUM trên file tạm",
        )
    prune_conn = sqlite3.connect(str(snap_db), timeout=30)
    try:
        prune_conn.execute("PRAGMA foreign_keys=OFF")
        existing = {
            r[0]
            for r in prune_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        for tbl in CONFIG_ONLY_EXCLUDED_TABLES:
            if tbl in existing:
                q = tbl.replace('"', '""')
                prune_conn.execute(f'DELETE FROM "{q}"')
        prune_conn.commit()
        prune_conn.execute("VACUUM")
    finally:
        prune_conn.close()


def _write_file_to_zip_with_progress(
    zf: zipfile.ZipFile,
    src_file: Path,
    arcname: str,
    *,
    progress_cb: Callable[[str, str, int, str], None] | None = None,
    pct_start: int = 55,
    pct_end: int = 95,
) -> None:
    total_size = max(1, src_file.stat().st_size)
    zinfo = zipfile.ZipInfo.from_file(src_file, arcname=arcname)
    zinfo.compress_type = zipfile.ZIP_DEFLATED
    written = 0
    last_pct = -1
    with zf.open(zinfo, "w", force_zip64=True) as dst_f, open(src_file, "rb") as src_f:
        while True:
            chunk = src_f.read(ZIP_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            dst_f.write(chunk)
            written += len(chunk)
            if progress_cb:
                ratio = min(1.0, written / total_size)
                pct = pct_start + int(ratio * (pct_end - pct_start))
                if pct != last_pct:
                    last_pct = pct
                    mb_done = written / (1024 * 1024)
                    mb_total = total_size / (1024 * 1024)
                    progress_cb(
                        "compressing",
                        "Đang đóng gói .zip...",
                        pct,
                        f"{mb_done:.1f} / {mb_total:.1f} MB",
                    )


def _create_backup_sync(
    *,
    note: str = "",
    mode: str = BACKUP_MODE_FULL,
    trigger: str = "manual",
    actor: str = "admin",
    prefix: str | None = None,
    db_path: Path | None = None,
    backups_dir: Path | None = None,
    faces_dir: Path | None = None,
    progress_cb: Callable[[str, str, int, str], None] | None = None,
) -> dict:
    t_start = time.perf_counter()
    norm_mode = normalize_backup_mode(mode)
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
    if prefix:
        tag = prefix
    elif trigger == "auto":
        tag = "auto_backup"
    elif trigger == "pre_restore":
        tag = "pre_restore"
    elif norm_mode == BACKUP_MODE_CONFIG_AND_PERSONS:
        tag = "hikaccess_config"
    else:
        tag = "hikaccess_backup"
    filename = f"{tag}_{stamp}.zip"
    target_zip = out_dir / filename
    counter = 1
    while target_zip.exists():
        filename = f"{tag}_{stamp}_{counter}.zip"
        target_zip = out_dir / filename
        counter += 1

    if progress_cb:
        progress_cb("starting", "Đang chuẩn bị sao lưu...", 2, f"Chế độ: {norm_mode}")

    staging_root = ensure_staging_root(out_dir)
    with tempfile.TemporaryDirectory(prefix="hik_bak_", dir=str(staging_root)) as tmp:
        tmp_path = Path(tmp)
        snap_db = tmp_path / "hikaccess.db"

        if norm_mode == BACKUP_MODE_CONFIG_AND_PERSONS:
            _snapshot_config_and_persons_sync(src_db, snap_db, progress_cb=progress_cb)
        else:
            _snapshot_full_sqlite_sync(src_db, snap_db, progress_cb=progress_cb)

        # Fast stats on snapshot (O(log N) for giant access_events; exact for small/empty tables)
        stats = _collect_db_stats_sync(snap_db, fast=True, use_cache=False)

        face_files: list[Path] = []
        if f_dir.is_dir():
            for item in sorted(f_dir.rglob("*")):
                if item.is_file():
                    face_files.append(item)

        manifest = {
            "app": "Hik Access System",
            "version": "2.1.0",
            "filename": filename,
            "mode": norm_mode,
            "excluded_tables": (
                list(CONFIG_ONLY_EXCLUDED_TABLES)
                if norm_mode == BACKUP_MODE_CONFIG_AND_PERSONS
                else []
            ),
            "created_at": now_utc.isoformat(),
            "trigger": trigger,
            "actor": actor,
            "note": (note or "").strip()[:500],
            "stats": stats,
            "faces_count": len(face_files),
        }

        if progress_cb:
            progress_cb("compressing", "Đang đóng gói .zip...", 55, "Nén SQLite (mức nhanh)")

        tmp_zip = tmp_path / filename
        with zipfile.ZipFile(
            tmp_zip,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=ZIP_COMPRESS_LEVEL,
        ) as zf:
            _write_file_to_zip_with_progress(
                zf,
                snap_db,
                "hikaccess.db",
                progress_cb=progress_cb,
                pct_start=55,
                pct_end=92,
            )
            if progress_cb and face_files:
                progress_cb("compressing", "Đang đóng gói ảnh khuôn mặt...", 94, f"{len(face_files)} ảnh")
            for fp in face_files:
                rel = fp.relative_to(f_dir).as_posix()
                zf.write(fp, arcname=f"uploads/faces/{rel}")
            manifest["duration_ms"] = int((time.perf_counter() - t_start) * 1000)
            zf.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))

        if progress_cb:
            progress_cb("finalizing", "Đang hoàn tất lưu file...", 98, filename)
        shutil.move(str(tmp_zip), str(target_zip))

    size_bytes = target_zip.stat().st_size
    elapsed_ms = int((time.perf_counter() - t_start) * 1000)
    manifest["duration_ms"] = elapsed_ms

    # Prime manifest cache immediately so the very next GET /api/v1/backup is instant
    try:
        st = target_zip.stat()
        cache_key = (str(target_zip.resolve()), st.st_mtime_ns, st.st_size)
        with _cache_lock:
            _manifest_cache[cache_key] = {
                "filename": filename,
                "size_bytes": st.st_size,
                "created_at": manifest["created_at"],
                "trigger": trigger,
                "mode": norm_mode,
                "actor": actor,
                "note": manifest["note"],
                "stats": stats,
                "faces_count": len(face_files),
                "version": manifest["version"],
            }
    except OSError:
        pass

    if progress_cb:
        progress_cb("completed", "Hoàn tất sao lưu!", 100, f"{filename} ({size_bytes:,} B)")

    return {
        **manifest,
        "size_bytes": size_bytes,
        "path": str(target_zip),
    }


async def create_backup(
    *,
    note: str = "",
    mode: str = BACKUP_MODE_FULL,
    trigger: str = "manual",
    actor: str = "admin",
    prefix: str | None = None,
    db_path: Path | None = None,
    backups_dir: Path | None = None,
    faces_dir: Path | None = None,
    progress_cb: Callable[[str, str, int, str], None] | None = None,
) -> dict:
    return await asyncio.to_thread(
        _create_backup_sync,
        note=note,
        mode=mode,
        trigger=trigger,
        actor=actor,
        prefix=prefix,
        db_path=db_path,
        backups_dir=backups_dir,
        faces_dir=faces_dir,
        progress_cb=progress_cb,
    )


def _snapshot_job(job: dict[str, Any]) -> dict[str, Any]:
    out = dict(job)
    started_mono = out.pop("_started_mono", None)
    if started_mono is not None and out.get("status") in ("queued", "running"):
        out["elapsed_ms"] = int((time.monotonic() - started_mono) * 1000)
    return out


def get_backup_job(job_id: str) -> dict[str, Any] | None:
    with _jobs_lock:
        job = _backup_jobs.get(job_id)
        return _snapshot_job(job) if job is not None else None


def get_latest_active_job() -> dict[str, Any] | None:
    with _jobs_lock:
        if _active_job_id and _active_job_id in _backup_jobs:
            job = _backup_jobs[_active_job_id]
            if job.get("status") in ("queued", "running"):
                return _snapshot_job(job)
    return None


def _prune_old_jobs_locked() -> None:
    if len(_backup_jobs) <= _MAX_STORED_JOBS:
        return
    finished = [
        (jid, j.get("started_at", ""))
        for jid, j in _backup_jobs.items()
        if j.get("status") not in ("queued", "running")
    ]
    finished.sort(key=lambda x: x[1])
    for jid, _ in finished[: max(0, len(_backup_jobs) - _MAX_STORED_JOBS)]:
        _backup_jobs.pop(jid, None)


def start_backup_job(
    *,
    note: str = "",
    mode: str = BACKUP_MODE_CONFIG_AND_PERSONS,
    trigger: str = "manual",
    actor: str = "admin",
    db_path: Path | None = None,
    backups_dir: Path | None = None,
    faces_dir: Path | None = None,
    on_complete: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Start an asynchronous online backup job on a background worker thread with live progress."""
    global _active_job_id
    norm_mode = normalize_backup_mode(mode)
    job_id = uuid.uuid4().hex[:16]
    now_iso = datetime.now(timezone.utc).isoformat()
    started_mono = time.monotonic()

    with _jobs_lock:
        if _active_job_id and _active_job_id in _backup_jobs:
            cur = _backup_jobs[_active_job_id]
            if cur.get("status") in ("queued", "running"):
                raise RuntimeError("Đang có một tiến trình sao lưu khác đang chạy, vui lòng đợi hoàn tất.")
        job: dict[str, Any] = {
            "job_id": job_id,
            "status": "running",
            "mode": norm_mode,
            "trigger": trigger,
            "actor": actor,
            "note": (note or "").strip()[:500],
            "phase": "starting",
            "phase_label": "Đang khởi tạo tiến trình sao lưu...",
            "percent": 1,
            "detail": "",
            "started_at": now_iso,
            "finished_at": None,
            "elapsed_ms": 0,
            "backup": None,
            "error": None,
            "_started_mono": started_mono,
        }
        _backup_jobs[job_id] = job
        _active_job_id = job_id
        _prune_old_jobs_locked()
        initial_snapshot = _snapshot_job(job)

    def _progress_cb(phase: str, phase_label: str, percent: int, detail: str) -> None:
        with _jobs_lock:
            j = _backup_jobs.get(job_id)
            if j is None:
                return
            j["phase"] = phase
            j["phase_label"] = phase_label
            j["percent"] = max(0, min(100, int(percent)))
            j["detail"] = detail

    async def _runner() -> None:
        global _active_job_id
        try:
            info = await create_backup(
                note=note,
                mode=norm_mode,
                trigger=trigger,
                actor=actor,
                db_path=db_path,
                backups_dir=backups_dir,
                faces_dir=faces_dir,
                progress_cb=_progress_cb,
            )
            with _jobs_lock:
                j = _backup_jobs.get(job_id)
                if j is not None:
                    j["status"] = "completed"
                    j["phase"] = "completed"
                    j["phase_label"] = "Hoàn tất sao lưu!"
                    j["percent"] = 100
                    j["detail"] = info["filename"]
                    j["finished_at"] = datetime.now(timezone.utc).isoformat()
                    j["elapsed_ms"] = int((time.monotonic() - started_mono) * 1000)
                    j["backup"] = info
                if _active_job_id == job_id:
                    _active_job_id = None
            if on_complete is not None:
                try:
                    await on_complete(info)
                except Exception as cb_err:
                    logger.warning("Backup job %s on_complete hook failed: %s", job_id, cb_err)
        except Exception as exc:
            logger.exception("Backup job %s failed", job_id)
            with _jobs_lock:
                j = _backup_jobs.get(job_id)
                if j is not None:
                    j["status"] = "failed"
                    j["phase"] = "failed"
                    j["phase_label"] = "Sao lưu thất bại"
                    j["finished_at"] = datetime.now(timezone.utc).isoformat()
                    j["elapsed_ms"] = int((time.monotonic() - started_mono) * 1000)
                    j["error"] = str(exc)
                if _active_job_id == job_id:
                    _active_job_id = None

    loop = asyncio.get_running_loop()
    loop.create_task(_runner())
    return initial_snapshot


def _list_backups_sync(backups_dir: Path | None = None) -> list[dict]:
    out_dir = resolve_backups_dir(backups_dir)
    if not out_dir.is_dir():
        return []
    out_dir_prefix = str(out_dir.resolve())
    entries: list[dict] = []
    live_keys: set[tuple[str, int, int]] = set()

    with os.scandir(out_dir) as it:
        for dir_entry in it:
            if dir_entry.name.startswith(".") or not dir_entry.name.lower().endswith(".zip"):
                continue
            try:
                if not dir_entry.is_file():
                    continue
                stat = dir_entry.stat()
            except OSError:
                continue

            resolved_str = str(Path(dir_entry.path).resolve())
            cache_key = (resolved_str, stat.st_mtime_ns, stat.st_size)
            live_keys.add(cache_key)

            with _cache_lock:
                cached = _manifest_cache.get(cache_key)
            if cached is not None:
                entries.append(dict(cached))
                continue

            name = dir_entry.name
            inferred_mode = (
                BACKUP_MODE_CONFIG_AND_PERSONS
                if name.startswith("hikaccess_config_")
                else BACKUP_MODE_FULL
            )
            meta: dict[str, Any] = {
                "filename": name,
                "size_bytes": stat.st_size,
                "created_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                "trigger": (
                    "pre_restore" if name.startswith("pre_restore_")
                    else ("auto" if name.startswith("auto_backup_") else "manual")
                ),
                "mode": inferred_mode,
                "actor": "",
                "note": "",
                "stats": {},
                "faces_count": 0,
                "version": "",
            }
            try:
                with zipfile.ZipFile(dir_entry.path, "r") as zf:
                    if "manifest.json" in zf.namelist():
                        m = json.loads(zf.read("manifest.json").decode("utf-8"))
                        if isinstance(m, dict):
                            meta.update({
                                "created_at": m.get("created_at") or meta["created_at"],
                                "trigger": m.get("trigger") or meta["trigger"],
                                "mode": m.get("mode") or meta["mode"],
                                "actor": m.get("actor") or "",
                                "note": m.get("note") or "",
                                "stats": m.get("stats") or {},
                                "faces_count": int(m.get("faces_count") or 0),
                                "version": m.get("version") or "",
                            })
            except Exception:
                meta["corrupted"] = True

            with _cache_lock:
                _manifest_cache[cache_key] = dict(meta)
            entries.append(meta)

    # Evict stale cache entries belonging to this directory
    with _cache_lock:
        stale = [
            k for k in _manifest_cache
            if k[0].startswith(out_dir_prefix) and k not in live_keys
        ]
        for k in stale:
            _manifest_cache.pop(k, None)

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
    resolved_str = str(target.resolve())
    target.unlink()
    with _cache_lock:
        for k in [key for key in _manifest_cache if key[0] == resolved_str]:
            _manifest_cache.pop(k, None)
    return True


def _validate_sqlite_file_sync(db_file: Path) -> dict[str, int]:
    try:
        with open(db_file, "rb") as fh:
            header = fh.read(len(SQLITE_MAGIC_HEADER))
    except OSError as e:
        raise ValueError(f"Không thể đọc file SQLite: {e}") from e
    if header != SQLITE_MAGIC_HEADER:
        raise ValueError("File không phải cơ sở dữ liệu SQLite hợp lệ (sai magic header SQLite format 3)")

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
    return _collect_db_stats_sync(db_file, fast=True, use_cache=False)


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
                        raise ValueError("Tổng dung lượng giải nén file .zip vượt giới hạn an toàn (5GB)")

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
                    shutil.copyfileobj(src, dst, length=ZIP_STREAM_CHUNK_BYTES)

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
                            shutil.copyfileobj(src, dst, length=256 * 1024)
        except zipfile.BadZipFile as e:
            raise ValueError("File .zip bị hỏng hoặc sai định dạng") from e
    else:
        extracted_db = tmp_dir / "hikaccess.db"
        shutil.copy2(source_path, extracted_db)

    stats = _validate_sqlite_file_sync(extracted_db)
    return extracted_db, extracted_faces, manifest, stats


def _swap_sqlite_db_sync(
    extracted_db: Path,
    target_db: Path,
    extracted_faces: Path | None,
    faces_dir: Path,
    *,
    replace_fn: Callable[[Path, Path], None] | None = None,
) -> tuple[int, str]:
    """Replace target SQLite DB safely on Windows & Linux.

    Strategy A: Atomic same-directory os.replace after cleanly removing -wal/-shm.
    Strategy B (fallback on WinError 32 / PermissionError / OSError): Online SQLite
    page-copy (`src_conn.backup(dst_conn)`) directly into the open DB file + WAL
    truncate checkpoint, avoiding physical file deletion/rename completely.
    """
    target_db.parent.mkdir(parents=True, exist_ok=True)
    do_replace = replace_fn or os.replace
    method = "file_replace"
    staged_db = target_db.parent / f".restore_stage_{uuid.uuid4().hex[:8]}.db"

    try:
        shutil.copy2(extracted_db, staged_db)
        wal_clean = True
        for suffix in ("-wal", "-shm"):
            stale = Path(str(target_db) + suffix)
            if stale.exists():
                try:
                    stale.unlink()
                except OSError as e:
                    logger.info("Cannot unlink %s during restore (%s); will use SQLite page-copy fallback", stale.name, e)
                    wal_clean = False

        if wal_clean:
            try:
                do_replace(staged_db, target_db)
                for suffix in ("-wal", "-shm"):
                    stale = Path(str(target_db) + suffix)
                    if stale.exists():
                        try:
                            stale.unlink()
                        except OSError:
                            pass
            except OSError as e:
                logger.info(
                    "Atomic replace failed on %s (%s); falling back to online SQLite page-copy restore",
                    target_db.name,
                    e,
                )
                wal_clean = False

        if not wal_clean:
            method = "sqlite_online_backup"
            src_conn = sqlite3.connect(str(extracted_db), timeout=30.0)
            dst_conn = sqlite3.connect(str(target_db), timeout=60.0)
            try:
                dst_conn.execute("PRAGMA busy_timeout=60000")
                src_conn.backup(
                    dst_conn,
                    pages=SQLITE_BACKUP_PAGES_PER_STEP,
                    sleep=SQLITE_BACKUP_SLEEP_SEC,
                )
                dst_conn.commit()
                try:
                    dst_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.OperationalError:
                    pass
            finally:
                dst_conn.close()
                src_conn.close()
    finally:
        if staged_db.exists():
            try:
                staged_db.unlink()
            except OSError:
                pass

    faces_restored = 0
    if extracted_faces is not None and extracted_faces.is_dir():
        faces_dir.mkdir(parents=True, exist_ok=True)
        for item in extracted_faces.rglob("*"):
            if item.is_file():
                rel = item.relative_to(extracted_faces)
                dst = faces_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, dst)
                faces_restored += 1

    return faces_restored, method


def _migrate_restored_sqlite_sync(target_db: Path) -> None:
    """Ensure tables, newly added ORM columns, and indexes exist on a restored SQLite DB."""
    from sqlalchemy import create_engine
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
    from app.main import _ensure_indexes, _migrate_columns

    sync_engine = create_engine(
        f"sqlite:///{target_db.resolve().as_posix()}",
        connect_args={"timeout": 30},
    )
    try:
        with sync_engine.begin() as conn:
            Base.metadata.create_all(conn, checkfirst=True)
            _migrate_columns(conn)
            _ensure_indexes(conn)
    finally:
        sync_engine.dispose()


def _audit_restored_device_passwords_sync(target_db: Path) -> list[str]:
    """Return device names whose encrypted passwords cannot be decrypted with this server's key."""
    from app.core.security import decrypt_secret, is_encrypted_secret

    undecryptable: list[str] = []
    conn = _connect_sqlite_readonly(target_db, timeout=10.0)
    try:
        cur = conn.cursor()
        tables = {
            row[0]
            for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "devices" not in tables:
            return []
        for name, pw in cur.execute("SELECT name, password FROM devices WHERE password IS NOT NULL AND password != ''").fetchall():
            if not pw:
                continue
            looks_encrypted = is_encrypted_secret(pw) or (isinstance(pw, str) and pw.startswith("gAAAAA") and len(pw) >= 60)
            if looks_encrypted and not decrypt_secret(pw):
                undecryptable.append(str(name or ""))
    except Exception as e:
        logger.debug("Audit restored device passwords skipped: %s", e)
    finally:
        conn.close()
    return undecryptable


async def restore_backup(
    source_path: Path,
    *,
    actor: str = "admin",
    db_path: Path | None = None,
    backups_dir: Path | None = None,
    faces_dir: Path | None = None,
    dispose_engine_fn: Callable[[], Awaitable[None]] | None = None,
    replace_fn: Callable[[Path, Path], None] | None = None,
) -> dict:
    """Safely validate archive, take pre_restore snapshot, dispose pool, replace/copy DB, and migrate schema."""
    global _restore_in_progress
    target_db = db_path or resolve_sqlite_db_path()
    out_dir = resolve_backups_dir(backups_dir)
    f_dir = faces_dir if faces_dir is not None else FACES_DIR

    with _restore_state_lock:
        if _restore_in_progress:
            raise RuntimeError("Đang có một tiến trình khôi phục khác đang chạy, vui lòng đợi hoàn tất.")
        _restore_in_progress = True

    try:
        staging_root = ensure_staging_root(out_dir)
        with tempfile.TemporaryDirectory(prefix="hik_restore_", dir=str(staging_root)) as tmp:
            tmp_path = Path(tmp)
            # 1. Validate BEFORE touching live DB or creating pre_restore
            extracted_db, extracted_faces, manifest, restored_stats = await asyncio.to_thread(
                _extract_and_validate_sync, source_path, tmp_path
            )

            # 2. Automatic pre_restore safety snapshot (runs on worker thread with compresslevel=1)
            pre_restore_info = None
            if target_db.is_file():
                pre_restore_info = await create_backup(
                    note=f"Tự động tạo trước khi khôi phục từ {source_path.name}",
                    mode=BACKUP_MODE_FULL,
                    trigger="pre_restore",
                    actor=actor,
                    prefix="pre_restore",
                    db_path=target_db,
                    backups_dir=out_dir,
                    faces_dir=f_dir,
                )

            # 3. Briefly let in-flight short background DB ops finish, then dispose pool
            await asyncio.sleep(0.1)
            if dispose_engine_fn is not None:
                await dispose_engine_fn()
            else:
                from app.core.database import engine
                await engine.dispose()

            # 4. Replace DB (atomic os.replace with automatic SQLite online page-copy fallback on WinError 32)
            faces_restored, restore_method = await asyncio.to_thread(
                _swap_sqlite_db_sync,
                extracted_db,
                target_db,
                extracted_faces,
                f_dir,
                replace_fn=replace_fn,
            )

            # 5. Dispose pool again and ensure restored DB has all latest ORM columns & indexes
            if dispose_engine_fn is not None:
                await dispose_engine_fn()
            else:
                from app.core.database import engine
                await engine.dispose()

            await asyncio.to_thread(_migrate_restored_sqlite_sync, target_db)
    finally:
        with _restore_state_lock:
            _restore_in_progress = False

    invalidate_caches()
    try:
        from app.adapters.device_connection_manager import device_connection_manager
        from app.services import device_service, sql_server_service

        await device_connection_manager.close_all_clients()
        device_connection_manager.reset_all()
        device_service.invalidate_door_status_cache()
        sql_server_service.invalidate_stats_cache()
    except Exception:
        pass

    undecryptable_devices = await asyncio.to_thread(_audit_restored_device_passwords_sync, target_db)
    if undecryptable_devices:
        logger.warning(
            "Restored DB contains %d device(s) whose encrypted passwords could not be decrypted with "
            "this server's ENCRYPTION_KEY/SECRET_KEY (%s). Copy the original .env key or re-enter passwords.",
            len(undecryptable_devices),
            ", ".join(undecryptable_devices[:10]),
        )

    return {
        "ok": True,
        "source": source_path.name,
        "pre_restore_backup": pre_restore_info["filename"] if pre_restore_info else None,
        "restored_stats": restored_stats,
        "faces_restored": faces_restored,
        "restore_method": restore_method,
        "manifest": manifest,
        "undecryptable_device_passwords": undecryptable_devices,
    }


def _get_live_status_sync(
    db_path: Path | None = None,
    faces_dir: Path | None = None,
    backups_dir: Path | None = None,
) -> dict:
    src_db = db_path or resolve_sqlite_db_path()
    f_dir = faces_dir if faces_dir is not None else FACES_DIR
    out_dir = resolve_backups_dir(backups_dir)
    db_size = src_db.stat().st_size if src_db.is_file() else 0
    wal_path = Path(str(src_db) + "-wal")
    wal_size = wal_path.stat().st_size if wal_path.is_file() else 0
    faces_count = _count_faces_cached_sync(f_dir)
    stats = _collect_db_stats_sync(src_db, fast=True, use_cache=True) if src_db.is_file() else {}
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


async def get_live_status(
    db_path: Path | None = None,
    faces_dir: Path | None = None,
    backups_dir: Path | None = None,
) -> dict:
    return await asyncio.to_thread(_get_live_status_sync, db_path, faces_dir, backups_dir)


async def warm_caches() -> None:
    """Pre-warm backup manifest cache and live stats at startup without blocking."""
    try:
        await asyncio.gather(
            list_backups(),
            get_live_status(),
            return_exceptions=True,
        )
    except Exception as e:
        logger.debug("Backup warm_caches failed: %s", e)


def warm_caches_in_background() -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    loop.create_task(warm_caches())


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
        mode=BACKUP_MODE_FULL,
        trigger="auto",
        actor="system",
        prefix="auto_backup",
    )
    pruned = await asyncio.to_thread(prune_auto_backups_sync, int(cfg.get("keep_count", 7)))
    await update_schedule_config(db, {"last_auto_backup_date": today_str})
    logger.info("Scheduled daily backup created: %s (pruned=%d)", info["filename"], len(pruned))
    return info

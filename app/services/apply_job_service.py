"""Background Apply Job manager with real-time progress tracking & safe cancellation."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from app.core.database import async_session_factory
from app.services import access_group_service, audit_service

logger = logging.getLogger("hik-access")

MAX_RETAINED_JOBS = 25
MAX_RECENT_LOGS = 60
MAX_ERROR_DETAILS = 200

_JOBS: dict[str, dict[str, Any]] = {}
_JOB_CANCEL_EVENTS: dict[str, asyncio.Event] = {}
_JOB_TASKS: dict[str, asyncio.Task] = {}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _prune_old_jobs() -> None:
    if len(_JOBS) <= MAX_RETAINED_JOBS:
        return
    finished = [
        (jid, j.get("finished_at") or j.get("started_at") or "")
        for jid, j in _JOBS.items()
        if j.get("status") != "running"
    ]
    finished.sort(key=lambda kv: kv[1])
    while len(_JOBS) > MAX_RETAINED_JOBS and finished:
        jid, _ = finished.pop(0)
        _JOBS.pop(jid, None)
        _JOB_CANCEL_EVENTS.pop(jid, None)
        _JOB_TASKS.pop(jid, None)


def _snapshot(job: dict[str, Any]) -> dict[str, Any]:
    started_mono = job.get("_started_mono")
    finished_mono = job.get("_finished_mono")
    if started_mono is not None:
        end_m = finished_mono if finished_mono is not None else time.perf_counter()
        elapsed = round(max(0.0, end_m - started_mono), 2)
    else:
        elapsed = 0.0
    out = {k: v for k, v in job.items() if not k.startswith("_")}
    out["elapsed_seconds"] = elapsed
    # Copy nested mutable lists/dicts for safe JSON serialization
    out["device_progress"] = [dict(d) for d in job.get("device_progress") or []]
    out["recent_logs"] = list(job.get("recent_logs") or [])
    out["error_details"] = [dict(e) for e in job.get("error_details") or []]
    return out


def get_job(job_id: str) -> dict[str, Any] | None:
    job = _JOBS.get(job_id)
    return _snapshot(job) if job is not None else None


def get_active_job() -> dict[str, Any] | None:
    running = [j for j in _JOBS.values() if j.get("status") == "running"]
    if running:
        running.sort(key=lambda j: j.get("started_at") or "", reverse=True)
        return _snapshot(running[0])
    # Also surface the most recently finished job (within 30s) so UI badge can show final state if just completed
    now_m = time.perf_counter()
    recent = [
        j for j in _JOBS.values()
        if j.get("_finished_mono") is not None and (now_m - j["_finished_mono"]) <= 30.0
    ]
    if recent:
        recent.sort(key=lambda j: j.get("_finished_mono") or 0.0, reverse=True)
        return _snapshot(recent[0])
    return None


def list_jobs(limit: int = 10) -> list[dict[str, Any]]:
    items = sorted(_JOBS.values(), key=lambda j: j.get("started_at") or "", reverse=True)
    return [_snapshot(j) for j in items[:max(1, min(limit, MAX_RETAINED_JOBS))]]


def cancel_job(job_id: str) -> dict[str, Any] | None:
    job = _JOBS.get(job_id)
    if job is None:
        return None
    ev = _JOB_CANCEL_EVENTS.get(job_id)
    if ev is not None and job.get("status") == "running":
        ev.set()
        job["cancel_requested"] = True
        job["current_step"] = "Đang dừng an toàn sau thao tác hiện tại..."
        _append_log(job, "warning", None, "Đã nhận yêu cầu dừng (Cancel) — chờ hoàn tất request hiện tại...")
    return _snapshot(job)


def _append_log(job: dict[str, Any], level: str, device_name: str | None, text: str) -> None:
    logs = job.setdefault("recent_logs", [])
    logs.append({
        "ts": datetime.now(timezone.utc).strftime("%H:%M:%S"),
        "level": level,
        "device_name": device_name or "",
        "text": text,
    })
    if len(logs) > MAX_RECENT_LOGS:
        del logs[:-MAX_RECENT_LOGS]


def _append_error_detail(job: dict[str, Any], detail: dict[str, Any] | None) -> None:
    if not isinstance(detail, dict):
        return
    errs = job.setdefault("error_details", [])
    if len(errs) >= MAX_ERROR_DETAILS:
        return
    errs.append({
        "device_id": detail.get("device_id"),
        "device_name": str(detail.get("device_name") or ""),
        "employee_no": str(detail.get("employee_no") or "--"),
        "full_name": str(detail.get("full_name") or "--"),
        "step": str(detail.get("step") or "Đồng bộ"),
        "message": str(detail.get("message") or "")[:500],
        "time": str(detail.get("time") or datetime.now(timezone.utc).strftime("%H:%M:%S")),
    })


def _recompute_percent(job: dict[str, Any]) -> None:
    if job.get("status") in ("completed", "partial", "failed", "cancelled"):
        if job.get("status") in ("completed", "partial"):
            job["percent"] = 100
        return
    total_ops = int(job.get("total_operations") or 0)
    done_ops = int(job.get("processed_operations") or 0)
    total_devs = int(job.get("total_devices") or 0)
    done_devs = int(job.get("done_devices") or 0)
    if total_ops > 0:
        pct = int(round((done_ops / total_ops) * 95))
        job["percent"] = max(int(job.get("percent") or 0), min(99, pct))
    elif total_devs > 0:
        pct = int(round((done_devs / total_devs) * 95))
        job["percent"] = max(int(job.get("percent") or 0), min(99, pct))


def _apply_progress_event(job: dict[str, Any], event: dict[str, Any]) -> None:
    etype = event.get("type")
    if etype == "plan_ready":
        job["total_groups"] = int(event.get("total_groups") or 0)
        job["skipped_all_applied"] = int(event.get("skipped_all_applied") or 0)
        job["total_devices"] = int(event.get("total_devices") or 0)
        job["total_operations"] = int(event.get("total_operations") or 0)
        job["device_progress"] = [dict(d) for d in (event.get("devices") or [])]
        job["current_step"] = event.get("current_step") or (
            f"Chuẩn bị đồng bộ {job['total_groups']} nhóm trên {job['total_devices']} thiết bị..."
        )
        job["percent"] = 5 if job["total_devices"] > 0 else 100
        _append_log(job, "info", None, job["current_step"])
    elif etype == "device_update":
        dev_id = event.get("device_id")
        for d in job.get("device_progress") or []:
            if d["device_id"] == dev_id:
                for k in (
                    "status", "total_users", "processed_users",
                    "updated", "unchanged_skipped", "revoked", "failed",
                    "elapsed_ms", "message",
                ):
                    if k in event:
                        d[k] = event[k]
                break
        if event.get("current_step"):
            job["current_step"] = event["current_step"]
        # Recompute aggregate counters from device_progress
        devs = job.get("device_progress") or []
        job["done_devices"] = sum(1 for d in devs if d["status"] in ("done", "failed", "cancelled"))
        job["processed_operations"] = sum(int(d.get("processed_users") or 0) for d in devs)
        job["updated_count"] = sum(int(d.get("updated") or 0) for d in devs)
        job["unchanged_skipped_count"] = sum(int(d.get("unchanged_skipped") or 0) for d in devs)
        job["revoked_count"] = sum(int(d.get("revoked") or 0) for d in devs)
        job["failed_count"] = sum(int(d.get("failed") or 0) for d in devs)
        if event.get("log_text"):
            _append_log(job, event.get("log_level", "info"), event.get("device_name"), event["log_text"])
        if event.get("error_detail"):
            _append_error_detail(job, event.get("error_detail"))
        for err_item in (event.get("error_details") or []):
            _append_error_detail(job, err_item)
        _recompute_percent(job)
    elif etype == "step":
        if event.get("current_step"):
            job["current_step"] = event["current_step"]
        if event.get("log_text"):
            _append_log(job, event.get("log_level", "info"), event.get("device_name"), event["log_text"])
        if event.get("error_detail"):
            _append_error_detail(job, event.get("error_detail"))
        for err_item in (event.get("error_details") or []):
            _append_error_detail(job, err_item)


async def start_apply_job(
    *,
    group_ids: list[int] | None = None,
    only_changes: bool = True,
    device_ids: list[int] | None = None,
    actor: str = "",
    client_ip: str | None = None,
    session_factory: Callable | None = None,
) -> dict[str, Any]:
    """Create and launch a background Apply job; returns initial snapshot immediately."""
    _prune_old_jobs()
    job_id = "apply_" + uuid.uuid4().hex[:12]
    cancel_event = asyncio.Event()
    job: dict[str, Any] = {
        "job_id": job_id,
        "status": "running",
        "only_changes": bool(only_changes),
        "group_ids": list(group_ids) if group_ids else None,
        "device_ids": list(device_ids) if device_ids else None,
        "actor": actor,
        "cancel_requested": False,
        "percent": 0,
        "started_at": _now_iso(),
        "finished_at": None,
        "_started_mono": time.perf_counter(),
        "_finished_mono": None,
        "total_groups": 0,
        "done_groups": 0,
        "skipped_all_applied": 0,
        "total_devices": 0,
        "done_devices": 0,
        "total_operations": 0,
        "processed_operations": 0,
        "updated_count": 0,
        "unchanged_skipped_count": 0,
        "revoked_count": 0,
        "failed_count": 0,
        "aborted_count": 0,
        "current_step": "Đang lập kế hoạch đồng bộ theo thiết bị...",
        "message": "",
        "device_progress": [],
        "recent_logs": [],
        "error_details": [],
        "result": None,
    }
    _append_log(job, "info", None, f"Khởi chạy {'Apply Changes (Smart Delta)' if only_changes else 'Apply All'}...")
    _JOBS[job_id] = job
    _JOB_CANCEL_EVENTS[job_id] = cancel_event

    sf = session_factory or async_session_factory

    async def _runner():
        try:
            async with sf() as db:
                res = await access_group_service.apply_groups_bulk(
                    db,
                    group_ids=group_ids,
                    only_changes=only_changes,
                    device_ids=device_ids,
                    actor=actor,
                    progress_cb=lambda ev: _apply_progress_event(job, ev),
                    cancel_event=cancel_event,
                )
                action_name = "GROUP_APPLY_CHANGES" if only_changes else "GROUP_APPLY_ALL"
                await audit_service.log(
                    db,
                    actor or "admin",
                    action_name,
                    "access_group",
                    ",".join(str(i) for i in (group_ids or [])[:20]) or None,
                    res.get("message", ""),
                    client_ip,
                )
                await db.commit()

            job["done_groups"] = int(res.get("total_candidates") or 0)
            job["skipped_all_applied"] = int(res.get("skipped_all_applied") or 0)
            job["updated_count"] = int(res.get("updated_count", job["updated_count"]))
            job["unchanged_skipped_count"] = int(res.get("unchanged_skipped_count", job["unchanged_skipped_count"]))
            job["revoked_count"] = int(res.get("revoked_count", job["revoked_count"]))
            job["failed_count"] = int(res.get("failed_count", job["failed_count"]))
            job["aborted_count"] = int(res.get("aborted_count", job.get("aborted_count", 0)))
            if not job["error_details"] and res.get("error_details"):
                for err_item in res["error_details"]:
                    _append_error_detail(job, err_item)
            job["message"] = res.get("message") or "Hoàn tất"
            job["result"] = {
                "ok": bool(res.get("ok")),
                "total_candidates": res.get("total_candidates", 0),
                "skipped_all_applied": res.get("skipped_all_applied", 0),
                "applied_ok": res.get("applied_ok", 0),
                "applied_partial": res.get("applied_partial", 0),
                "applied_failed": res.get("applied_failed", 0),
                "skipped_empty": res.get("skipped_empty", 0),
                "aborted_count": job["aborted_count"],
                "cancelled": bool(res.get("cancelled")),
            }
            if res.get("cancelled") or cancel_event.is_set():
                job["status"] = "cancelled"
                job["current_step"] = "Đã dừng theo yêu cầu người dùng."
                _append_log(job, "warning", None, job["message"])
            elif res.get("ok"):
                job["status"] = "completed"
                job["percent"] = 100
                job["current_step"] = "Hoàn tất đồng bộ xuống thiết bị."
                _append_log(job, "success", None, job["message"])
            elif int(res.get("applied_ok") or 0) > 0 or int(res.get("applied_partial") or 0) > 0 or job["updated_count"] > 0:
                job["status"] = "partial"
                job["percent"] = 100
                p_bits = []
                if job["failed_count"]:
                    p_bits.append(f"{job['failed_count']} lỗi")
                if job["aborted_count"]:
                    p_bits.append(f"{job['aborted_count']} chưa chạy hết")
                p_detail = " / ".join(p_bits) if p_bits else "có lỗi trên một số thiết bị"
                job["current_step"] = f"Hoàn tất một phần ({p_detail})."
                _append_log(job, "warning", None, job["message"])
            else:
                job["status"] = "failed"
                job["current_step"] = "Đồng bộ thất bại."
                _append_log(job, "danger", None, job["message"])
        except Exception as e:
            logger.exception("Background apply job %s failed", job_id)
            job["status"] = "failed"
            job["message"] = f"Lỗi hệ thống: {e}"
            job["current_step"] = job["message"]
            _append_log(job, "danger", None, job["message"])
        finally:
            job["finished_at"] = _now_iso()
            job["_finished_mono"] = time.perf_counter()

    task = asyncio.create_task(_runner())
    _JOB_TASKS[job_id] = task
    return _snapshot(job)


async def wait_for_job(job_id: str, timeout: float = 30.0) -> dict[str, Any] | None:
    """Await completion of a background apply job (helper for tests/scripts)."""
    task = _JOB_TASKS.get(job_id)
    if task is not None:
        await asyncio.wait_for(task, timeout=timeout)
    return get_job(job_id)

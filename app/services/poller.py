import asyncio
import logging
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.adapters.device_connection_manager import (
    PRIORITY_BACKGROUND,
    device_connection_manager,
)
from app.adapters.hikvision_adapter import HikvisionAdapter
from app.core.database import async_session_factory
from app.models.device import Device
from app.services import device_service, event_service
from app.services.device_service import check_all_devices

logger = logging.getLogger("hik-access")

# Event-driven polling intervals tuned for Hikvision DS-K2604T (uIP/0.9) where each AcsEvent
# flash scan takes ~4.5s of embedded MCU CPU time:
# - Regular loop tick (health + non-stream fallback + reconciliation check): 60s
# - AlertStream-connected devices: AcsEvent reconciliation only every 300s (5 min) + on startup/reconnect
# - slot_busy (deployExceedMax) devices shared with iVMS-4200: Fast-Poll every 20s (single owner, no overlap)
POLL_INTERVAL_SECONDS = 60
FAST_POLL_INTERVAL_SECONDS = 20
RECONCILE_POLL_INTERVAL_SECONDS = 300
STARTUP_BACKFILL_HOURS = 24
FAST_POLL_INITIAL_LOOKBACK_MINUTES = 15
POLL_LOOKBACK_MINUTES = 3
POLL_CONCURRENCY = 4
FAST_POLL_MAX_PAGES = 6
REGULAR_POLL_MAX_PAGES = 40
POLL_PAGE_PACING_SECONDS = 0.05

# Per-device Poller watermark in RAM, completely decoupled from AlertStream's MAX(timestamp).
# First poll after startup for any device not yet in this dict automatically backfills 24h.
_last_polled_at_by_device: dict[int, datetime] = {}
_last_poll_mono_by_device: dict[int, float] = {}
_backfill_failures_by_device: dict[int, int] = {}
_in_flight_device_ids: set[int] = set()
# Retry a bounded prefix when the controller exhausts the page budget.
_pending_ranges: dict[int, tuple[datetime, datetime]] = {}


def reset_poll_watermarks(device_id: int | None = None) -> None:
    """Clear in-memory poller watermark(s) so the next poll runs a 24h backfill."""
    if device_id is None:
        _pending_ranges.clear()
        _last_polled_at_by_device.clear()
        _last_poll_mono_by_device.clear()
        _backfill_failures_by_device.clear()
    else:
        _pending_ranges.pop(device_id, None)
        _last_polled_at_by_device.pop(device_id, None)
        _last_poll_mono_by_device.pop(device_id, None)
        _backfill_failures_by_device.pop(device_id, None)


def _compute_poll_window(
    device_id: int,
    lookback_minutes: int = POLL_LOOKBACK_MINUTES,
    backfill_hours: float = STARTUP_BACKFILL_HOURS,
    now: datetime | None = None,
) -> tuple[datetime, datetime, datetime, bool]:
    """Return (start, end, next_watermark, is_startup_backfill) for a device poll."""
    now_utc = now or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    end = now_utc + timedelta(minutes=5)
    next_watermark = end - timedelta(minutes=5)
    if device_id in _pending_ranges:
        start, stop = _pending_ranges[device_id]
        return start, stop, min(stop, now_utc), False
    last_polled = _last_polled_at_by_device.get(device_id)
    if last_polled is None:
        # Guard against an infinite 24h backfill death spiral on busy DS-K2604T controllers:
        # - Failures 0..1: full 24h backfill
        # - Failure 2: narrow to 2h
        # - Failure 3+: narrow to 15m so watermark advances and MCU recovers
        bf_fails = _backfill_failures_by_device.get(device_id, 0)
        eff_hours = float(backfill_hours)
        if eff_hours > 2.0 and bf_fails == 2:
            eff_hours = 2.0
        elif eff_hours > 0.25 and bf_fails >= 3:
            eff_hours = 0.25
        start = now_utc - timedelta(hours=eff_hours)
        return start, end, next_watermark, True
    if last_polled.tzinfo is None:
        last_polled = last_polled.replace(tzinfo=timezone.utc)
    start = last_polled - timedelta(minutes=lookback_minutes)
    return start, end, next_watermark, False


def _poll_error(adapter, device_id, start, end):
    if getattr(adapter, "events_truncated", False):
        start = start.replace(microsecond=0)
        seconds = int((end - start).total_seconds())
        if seconds < 1:
            return "AcsEvent exceeds page budget within one second"
        _pending_ranges[device_id] = (start, start + timedelta(seconds=seconds // 2))
        return "AcsEvent page budget reached, retrying a smaller window"
    return getattr(adapter, "last_error", None)


def _committed_window(device_id, item):
    # Only advance after SQLite commit. Catch up from the next inclusive second
    # without re-reading the same dense lookback on every tick.
    _last_polled_at_by_device[device_id] = item["next_watermark"]
    if device_id in _pending_ranges and item["end"] < datetime.now(timezone.utc):
        _pending_ranges[device_id] = (item["end"] + timedelta(seconds=1),
                                      datetime.now(timezone.utc) + timedelta(minutes=5))
        _last_poll_mono_by_device.pop(device_id, None)
    else:
        _pending_ranges.pop(device_id, None)
        _last_poll_mono_by_device[device_id] = time.monotonic()
    _backfill_failures_by_device.pop(device_id, None)


async def _fetch_events_safe(
    adapter,
    *,
    start_time: datetime,
    end_time: datetime,
    max_events: int | None = None,
    max_pages: int | None = None,
    page_pacing_delay: float = POLL_PAGE_PACING_SECONDS,
) -> list[dict]:
    """Invoke adapter.fetch_events_raw with safe page caps on HikvisionAdapter without breaking test fakes."""
    if isinstance(adapter, HikvisionAdapter):
        adapter.priority = PRIORITY_BACKGROUND
        kwargs: dict = {
            "start_time": start_time,
            "end_time": end_time,
            "max_pages": max_pages,
            "page_pacing_delay": page_pacing_delay,
        }
        if max_events is not None:
            kwargs["max_events"] = max_events
        return await adapter.fetch_events_raw(**kwargs)
    return await adapter.fetch_events_raw(start_time=start_time, end_time=end_time)


async def _sync_events_incremental(
    db,
    device: Device,
    lookback_minutes: int = POLL_LOOKBACK_MINUTES,
    log_when_empty: bool = True,
) -> dict:
    start, end, next_watermark, _ = _compute_poll_window(
        device.id,
        lookback_minutes=lookback_minutes,
    )
    res = await event_service.sync_device_events(
        db,
        device,
        start_time=start,
        end_time=end,
        log_when_empty=log_when_empty,
    )
    if not res.get("error"):
        _last_polled_at_by_device[device.id] = next_watermark
    return res


async def run_fast_poll_once(device_ids: list[int] | None = None) -> dict:
    """Fast-poll (5s) only devices whose single alertStream slot is held by another client (deployExceedMax).

    POST /ISAPI/AccessControl/AcsEvent?format=json is stateless and never hits deployExceedMax,
    so these shared DS-K2604T controllers continue delivering realtime events alongside iVMS-4200.
    """
    from app.services import access_group_service, alert_stream, backup_service, sql_server_service

    if backup_service.is_restore_in_progress():
        return {"polled": 0, "synced": 0, "device_ids": []}

    target_ids = (
        list(device_ids)
        if device_ids is not None
        else alert_stream.alert_stream_manager.get_slot_busy_device_ids()
    )
    if not target_ids:
        return {"polled": 0, "synced": 0, "device_ids": []}

    polled_ids: list[int] = []
    total_synced = 0
    async with async_session_factory() as db:
        try:
            devices = list((await db.execute(
                select(Device)
                .where(
                    Device.id.in_(target_ids),
                    Device.is_active.is_(True),
                    Device.is_online.is_(True),
                    Device.status != "auth_error",
                )
                .order_by(Device.name)
            )).scalars().all())
            eligible: list[Device] = []
            for device in devices:
                if access_group_service.is_device_busy_applying(device):
                    logger.debug("Fast-Poll yielding %s: bulk Apply in progress", device.name)
                    continue
                if device.id in _in_flight_device_ids:
                    logger.debug("Fast-Poll yielding %s: regular poll in progress", device.name)
                    continue
                eligible.append(device)

            if not eligible:
                return {"polled": 0, "synced": 0, "device_ids": []}

            sem = asyncio.Semaphore(POLL_CONCURRENCY)

            async def _fetch_fast(device: Device) -> dict:
                # Fast-Poll uses a bounded initial window (15m) so it never gets trapped
                # in a 24h backfill timeout loop on busy DS-K2604T controllers.
                start, end, next_watermark, _ = _compute_poll_window(
                    device.id,
                    lookback_minutes=POLL_LOOKBACK_MINUTES,
                    backfill_hours=FAST_POLL_INITIAL_LOOKBACK_MINUTES / 60.0,
                )
                _in_flight_device_ids.add(device.id)
                try:
                    async with sem:
                        if access_group_service.is_device_busy_applying(device):
                            return {"device": device, "skipped": True}
                        adapter = device_service.adapter_for_device(device)
                        raw_events = await asyncio.wait_for(
                            _fetch_events_safe(
                                adapter,
                                start_time=start,
                                end_time=end,
                                max_events=60,
                                max_pages=FAST_POLL_MAX_PAGES,
                                page_pacing_delay=POLL_PAGE_PACING_SECONDS,
                            ),
                            timeout=25.0,
                        )
                        err = _poll_error(adapter, device.id, start, end)
                        auth_failed = bool(getattr(adapter, "auth_failed", False))
                        if not err and not auth_failed:
                            device_connection_manager.record_success(
                                device.host, device.port, bool(getattr(device, "use_https", False))
                            )
                        return {
                            "device": device,
                            "skipped": False,
                            "start": start,
                            "end": end,
                            "next_watermark": next_watermark,
                            "raw_events": raw_events,
                            "auth_failed": auth_failed,
                            "raw_401_body": getattr(adapter, "last_401_body", ""),
                            "error": err,
                        }
                except Exception as e:
                    return {
                        "device": device,
                        "skipped": False,
                        "start": start,
                        "end": end,
                        "next_watermark": next_watermark,
                        "raw_events": [],
                        "auth_failed": False,
                        "raw_401_body": "",
                        "error": f"{type(e).__name__}: {e}" if str(e) else type(e).__name__,
                    }
                finally:
                    _in_flight_device_ids.discard(device.id)

            fetched_batch = await asyncio.gather(*(_fetch_fast(d) for d in eligible))

            async with event_service.get_event_write_lock():
                person_index = await event_service.load_person_lookup_index(db)
                for item in fetched_batch:
                    if item.get("skipped"):
                        continue
                    device = item["device"]
                    polled_ids.append(device.id)
                    try:
                        res = await event_service.sync_device_events(
                            db,
                            device,
                            start_time=item["start"],
                            end_time=item["end"],
                            log_when_empty=False,
                            prefetched_raw_events=item["raw_events"],
                            prefetched_error=item["error"],
                            prefetched_auth_failed=item["auth_failed"],
                            prefetched_raw_401_body=item.get("raw_401_body"),
                            person_index=person_index,
                        )
                        synced = int(res.get("synced") or 0)
                        err = res.get("error")
                        if synced > 0 or err or item.get("auth_failed"):
                            await db.commit()
                        if not err:
                            _committed_window(device.id, item)
                        total_synced += synced
                        alert_stream.alert_stream_manager.record_fast_poll_result(
                            device.id, synced=synced, error=err
                        )
                    except Exception as e:
                        await db.rollback()
                        alert_stream.alert_stream_manager.record_fast_poll_result(
                            device.id, synced=0, error=str(e)
                        )
                        logger.debug("Fast-Poll %s exception: %s", device.name, e)
            if total_synced > 0:
                try:
                    sql_server_service.notify_new_events()
                except Exception as e:
                    logger.debug("Fast-Poll SQL notify failed: %s", e)
        except Exception as e:
            await db.rollback()
            logger.debug("Fast-Poll cycle failed: %s", e)
    if total_synced:
        logger.info(
            "Fast-Poll (%ds) synced %d new event(s) from %d slot_busy device(s)",
            FAST_POLL_INTERVAL_SECONDS,
            total_synced,
            len(polled_ids),
        )
    return {"polled": len(polled_ids), "synced": total_synced, "device_ids": polled_ids}


async def fast_poll_loop(stop_event: asyncio.Event):
    """Background fast-poll loop for slot_busy (deployExceedMax) devices."""
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=FAST_POLL_INTERVAL_SECONDS)
        return
    except asyncio.TimeoutError:
        pass
    while not stop_event.is_set():
        try:
            await run_fast_poll_once()
        except Exception as e:
            logger.debug("Fast-Poll loop error: %s", e)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=FAST_POLL_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            pass


async def run_poll_once():
    from app.services import access_group_service, alert_stream, backup_service

    if backup_service.is_restore_in_progress():
        logger.info("Poll cycle skipped: database restore in progress")
        return []

    async with async_session_factory() as db:
        try:
            health = await check_all_devices(db, skip_busy_applying=True)
            await db.commit()
            # Re-query only active, online, non-auth_error devices (401 Circuit Breaker)
            devices = list((await db.execute(
                select(Device)
                .where(
                    Device.is_active.is_(True),
                    Device.is_online.is_(True),
                    Device.status != "auth_error",
                )
                .order_by(Device.name)
            )).scalars().all())

            slot_busy_ids = set(alert_stream.alert_stream_manager.get_slot_busy_device_ids())
            connected_stream_ids = alert_stream.alert_stream_manager.get_connected_device_ids()
            now_mono = time.monotonic()

            eligible_devices: list[Device] = []
            for device in devices:
                if access_group_service.is_device_busy_applying(device):
                    logger.debug("Event poll yielding %s: bulk Apply in progress", device.name)
                    continue
                if device.id in _in_flight_device_ids:
                    logger.debug("Event poll yielding %s: fast-poll in progress", device.name)
                    continue
                # Avoid double-polling slot_busy devices already owned by Fast-Poll
                if device.id in slot_busy_ids and device.id in _last_polled_at_by_device:
                    logger.debug("Event poll skipping %s: owned by Fast-Poll (%ds)", device.name, FAST_POLL_INTERVAL_SECONDS)
                    continue
                # Event-driven reconciliation: when AlertStream is connected and healthy, skip
                # redundant AcsEvent flash scans until RECONCILE_POLL_INTERVAL_SECONDS (5 min)
                # has elapsed (still polls immediately on startup backfill or after stream reconnect).
                if device.id in connected_stream_ids:
                    has_watermark = device.id in _last_polled_at_by_device
                    needs_reconcile = alert_stream.alert_stream_manager.consume_reconcile_request(device.id)
                    if has_watermark and not needs_reconcile:
                        last_mono = _last_poll_mono_by_device.get(device.id, 0.0)
                        if (now_mono - last_mono) < RECONCILE_POLL_INTERVAL_SECONDS:
                            logger.debug(
                                "Event poll skipping %s: AlertStream connected (next reconcile in %.0fs)",
                                device.name,
                                RECONCILE_POLL_INTERVAL_SECONDS - (now_mono - last_mono),
                            )
                            continue
                eligible_devices.append(device)

            sem = asyncio.Semaphore(POLL_CONCURRENCY)

            async def _fetch_device_events(device: Device) -> dict:
                start, end, next_watermark, is_backfill = _compute_poll_window(device.id)
                _in_flight_device_ids.add(device.id)
                try:
                    async with sem:
                        if access_group_service.is_device_busy_applying(device):
                            return {"device": device, "skipped": True}
                        adapter = device_service.adapter_for_device(device)
                        raw_events = await asyncio.wait_for(
                            _fetch_events_safe(
                                adapter,
                                start_time=start,
                                end_time=end,
                                max_pages=REGULAR_POLL_MAX_PAGES,
                                page_pacing_delay=POLL_PAGE_PACING_SECONDS,
                            ),
                            timeout=60.0 if is_backfill else 30.0,
                        )
                        err = _poll_error(adapter, device.id, start, end)
                        auth_failed = bool(getattr(adapter, "auth_failed", False))
                        if not err and not auth_failed:
                            device_connection_manager.record_success(
                                device.host, device.port, bool(getattr(device, "use_https", False))
                            )
                        return {
                            "device": device,
                            "skipped": False,
                            "start": start,
                            "end": end,
                            "next_watermark": next_watermark,
                            "is_backfill": is_backfill,
                            "raw_events": raw_events,
                            "auth_failed": auth_failed,
                            "raw_401_body": getattr(adapter, "last_401_body", ""),
                            "error": err,
                        }
                except Exception as e:
                    return {
                        "device": device,
                        "skipped": False,
                        "start": start,
                        "end": end,
                        "next_watermark": next_watermark,
                        "is_backfill": is_backfill,
                        "raw_events": [],
                        "auth_failed": False,
                        "raw_401_body": "",
                        "error": f"{type(e).__name__}: {e}" if str(e) else type(e).__name__,
                    }
                finally:
                    _in_flight_device_ids.discard(device.id)

            fetched_batch = await asyncio.gather(
                *(_fetch_device_events(d) for d in eligible_devices)
            )

            total_synced = 0
            async with event_service.get_event_write_lock():
                person_index = await event_service.load_person_lookup_index(db)
                for item in fetched_batch:
                    if item.get("skipped"):
                        continue
                    device = item["device"]
                    try:
                        res = await event_service.sync_device_events(
                            db,
                            device,
                            start_time=item["start"],
                            end_time=item["end"],
                            log_when_empty=bool(item.get("is_backfill")),
                            prefetched_raw_events=item["raw_events"],
                            prefetched_error=item["error"],
                            prefetched_auth_failed=item["auth_failed"],
                            prefetched_raw_401_body=item.get("raw_401_body"),
                            person_index=person_index,
                        )
                        await db.commit()
                        if not res.get("error"):
                            _committed_window(device.id, item)
                        elif item.get("is_backfill"):
                            _backfill_failures_by_device[device.id] = (
                                _backfill_failures_by_device.get(device.id, 0) + 1
                            )
                        total_synced += res.get("synced", 0)
                        if res.get("error"):
                            logger.warning("Event sync %s: %s", device.name, res["error"])
                    except Exception as e:
                        await db.rollback()
                        logger.warning("Event sync %s exception: %s", device.name, e)
            if total_synced:
                logger.info("Event polling synced %d new events", total_synced)
            try:
                from app.services import sql_server_service
                sql_res = await sql_server_service.sync_pending_events(db, limit=1000)
                await db.commit()
                if sql_res.get("synced"):
                    logger.info("SQL Server retry sync pushed %d events", sql_res["synced"])
            except Exception as e:
                await db.rollback()
                logger.warning("SQL Server retry sync failed: %s", e)
            try:
                from app.services import backup_service
                await backup_service.maybe_run_scheduled_backup(db)
                await db.commit()
            except Exception as e:
                await db.rollback()
                logger.warning("Scheduled backup check failed: %s", e)
            return health
        except Exception as e:
            await db.rollback()
            logger.warning("Poll cycle failed: %s", e)
            return []


async def poll_loop(stop_event: asyncio.Event):
    # Delay slightly so the web server becomes responsive first
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=2)
        return
    except asyncio.TimeoutError:
        pass
    while not stop_event.is_set():
        try:
            await run_poll_once()
        except Exception as e:
            logger.warning("Poll loop error: %s", e)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=POLL_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            pass

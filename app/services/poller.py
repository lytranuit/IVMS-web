import asyncio
import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.core.database import async_session_factory
from app.models.device import Device
from app.services import device_service, event_service
from app.services.device_service import check_all_devices

logger = logging.getLogger("hik-access")

POLL_INTERVAL_SECONDS = 20
FAST_POLL_INTERVAL_SECONDS = 5
STARTUP_BACKFILL_HOURS = 24
POLL_LOOKBACK_MINUTES = 3
POLL_CONCURRENCY = 6

# Per-device Poller watermark in RAM, completely decoupled from AlertStream's MAX(timestamp).
# First poll after startup for any device not yet in this dict automatically backfills 24h.
_last_polled_at_by_device: dict[int, datetime] = {}
_in_flight_device_ids: set[int] = set()


def reset_poll_watermarks(device_id: int | None = None) -> None:
    """Clear in-memory poller watermark(s) so the next poll runs a 24h backfill."""
    if device_id is None:
        _last_polled_at_by_device.clear()
    else:
        _last_polled_at_by_device.pop(device_id, None)


def _compute_poll_window(
    device_id: int,
    lookback_minutes: int = POLL_LOOKBACK_MINUTES,
    backfill_hours: int = STARTUP_BACKFILL_HOURS,
    now: datetime | None = None,
) -> tuple[datetime, datetime, datetime, bool]:
    """Return (start, end, next_watermark, is_startup_backfill) for a device poll."""
    now_utc = now or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    end = now_utc + timedelta(minutes=5)
    next_watermark = end - timedelta(minutes=5)
    last_polled = _last_polled_at_by_device.get(device_id)
    if last_polled is None:
        start = now_utc - timedelta(hours=backfill_hours)
        return start, end, next_watermark, True
    if last_polled.tzinfo is None:
        last_polled = last_polled.replace(tzinfo=timezone.utc)
    start = last_polled - timedelta(minutes=lookback_minutes)
    return start, end, next_watermark, False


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
            host_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

            async def _fetch_fast(device: Device) -> dict:
                start, end, next_watermark, _ = _compute_poll_window(
                    device.id, lookback_minutes=POLL_LOOKBACK_MINUTES,
                )
                _in_flight_device_ids.add(device.id)
                try:
                    async with host_locks[device.host]:
                        async with sem:
                            if access_group_service.is_device_busy_applying(device):
                                return {"device": device, "skipped": True}
                            adapter = device_service.adapter_for_device(device)
                            raw_events = await asyncio.wait_for(
                                adapter.fetch_events_raw(start_time=start, end_time=end),
                                timeout=20.0,
                            )
                            return {
                                "device": device,
                                "skipped": False,
                                "start": start,
                                "end": end,
                                "next_watermark": next_watermark,
                                "raw_events": raw_events,
                                "auth_failed": bool(getattr(adapter, "auth_failed", False)),
                                "error": getattr(adapter, "last_error", None),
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
                        "error": str(e),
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
                            person_index=person_index,
                        )
                        synced = int(res.get("synced") or 0)
                        err = res.get("error")
                        if not err:
                            _last_polled_at_by_device[device.id] = item["next_watermark"]
                        if synced > 0 or err or item.get("auth_failed"):
                            await db.commit()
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
        logger.info("Fast-Poll (5s) synced %d new event(s) from %d slot_busy device(s)", total_synced, len(polled_ids))
    return {"polled": len(polled_ids), "synced": total_synced, "device_ids": polled_ids}


async def fast_poll_loop(stop_event: asyncio.Event):
    """Background 5s fast-poll loop for slot_busy (deployExceedMax) devices."""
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
    from app.services import access_group_service, backup_service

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
            eligible_devices: list[Device] = []
            for device in devices:
                if access_group_service.is_device_busy_applying(device):
                    logger.debug("Event poll yielding %s: bulk Apply in progress", device.name)
                    continue
                if device.id in _in_flight_device_ids:
                    logger.debug("Event poll yielding %s: fast-poll in progress", device.name)
                    continue
                eligible_devices.append(device)

            sem = asyncio.Semaphore(POLL_CONCURRENCY)
            host_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

            async def _fetch_device_events(device: Device) -> dict:
                start, end, next_watermark, is_backfill = _compute_poll_window(device.id)
                _in_flight_device_ids.add(device.id)
                try:
                    async with host_locks[device.host]:
                        async with sem:
                            if access_group_service.is_device_busy_applying(device):
                                return {"device": device, "skipped": True}
                            adapter = device_service.adapter_for_device(device)
                            raw_events = await adapter.fetch_events_raw(
                                start_time=start,
                                end_time=end,
                            )
                            return {
                                "device": device,
                                "skipped": False,
                                "start": start,
                                "end": end,
                                "next_watermark": next_watermark,
                                "is_backfill": is_backfill,
                                "raw_events": raw_events,
                                "auth_failed": bool(getattr(adapter, "auth_failed", False)),
                                "error": getattr(adapter, "last_error", None),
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
                        "error": str(e),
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
                            person_index=person_index,
                        )
                        if not res.get("error"):
                            _last_polled_at_by_device[device.id] = item["next_watermark"]
                        await db.commit()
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

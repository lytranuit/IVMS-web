import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from app.core.database import async_session_factory
from app.models.access_event import AccessEvent
from app.models.device import Device
from app.services import event_service
from app.services.device_service import check_all_devices

logger = logging.getLogger("hik-access")

POLL_INTERVAL_SECONDS = 60
FAST_POLL_INTERVAL_SECONDS = 5


async def _sync_events_incremental(
    db,
    device: Device,
    lookback_minutes: int = 5,
    log_when_empty: bool = True,
) -> dict:
    last = (await db.execute(
        select(func.max(AccessEvent.timestamp)).where(AccessEvent.device_id == device.id)
    )).scalar()
    now = datetime.now(timezone.utc)
    if last is not None:
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        start = last - timedelta(minutes=lookback_minutes)
    else:
        start = now - timedelta(hours=1)
    end = now + timedelta(minutes=5)
    return await event_service.sync_device_events(
        db,
        device,
        start_time=start,
        end_time=end,
        log_when_empty=log_when_empty,
    )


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
            for device in devices:
                if access_group_service.is_device_busy_applying(device):
                    logger.debug("Fast-Poll yielding %s: bulk Apply in progress", device.name)
                    continue
                polled_ids.append(device.id)
                try:
                    res = await _sync_events_incremental(
                        db,
                        device,
                        lookback_minutes=3,
                        log_when_empty=False,
                    )
                    synced = int(res.get("synced") or 0)
                    err = res.get("error")
                    if synced > 0 or err:
                        await db.commit()
                    total_synced += synced
                    alert_stream.alert_stream_manager.record_fast_poll_result(
                        device.id, synced=synced, error=err
                    )
                    if synced > 0:
                        sql_server_service.notify_new_events()
                except Exception as e:
                    await db.rollback()
                    alert_stream.alert_stream_manager.record_fast_poll_result(
                        device.id, synced=0, error=str(e)
                    )
                    logger.debug("Fast-Poll %s exception: %s", device.name, e)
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
            total_synced = 0
            for device in devices:
                if access_group_service.is_device_busy_applying(device):
                    logger.debug("Event poll yielding %s: bulk Apply in progress", device.name)
                    continue
                try:
                    res = await _sync_events_incremental(db, device)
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

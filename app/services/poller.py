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


async def _sync_events_incremental(db, device: Device) -> dict:
    last = (await db.execute(
        select(func.max(AccessEvent.timestamp)).where(AccessEvent.device_id == device.id)
    )).scalar()
    now = datetime.now(timezone.utc)
    if last is not None:
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        start = last - timedelta(minutes=5)
    else:
        start = now - timedelta(hours=1)
    end = now + timedelta(minutes=5)
    return await event_service.sync_device_events(db, device, start_time=start, end_time=end)


async def run_poll_once():
    async with async_session_factory() as db:
        try:
            health = await check_all_devices(db)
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

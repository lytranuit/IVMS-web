from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.models.user import User
from app.services import audit_service, device_service

router = APIRouter(prefix="/api/v1/devices", tags=["Devices"])

ANY_ROLE = ("ADMIN", "HR", "VIEWER")


class DeviceIn(BaseModel):
    name: str | None = None
    host: str | None = None
    port: int | None = 80
    username: str | None = "admin"
    password: str | None = None
    use_https: bool | None = False
    serial: str | None = None
    model: str | None = None
    firmware: str | None = None
    device_type: str | None = None
    area_name: str | None = None
    door_labels: dict | str | None = None
    door_count: int | None = 0
    is_active: bool | None = True


class DoorControlIn(BaseModel):
    cmd: str = "open"


class DoorRenameIn(BaseModel):
    door_name: str
    door_code: str | None = None
    push_to_device: bool = False


class SyncEventsIn(BaseModel):
    hours: float = Field(default=24, ge=0.1, le=744, allow_inf_nan=False)


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("")
async def list_devices(
    area_name: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    devices = await device_service.get_devices(db, area_name=area_name)
    return [device_service.serialize_device(d) for d in devices]


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def create_device(
    body: DeviceIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    data = body.model_dump(exclude_none=True)
    if not data.get("name") or not data.get("host"):
        raise HTTPException(status_code=400, detail="Tên và IP thiết bị là bắt buộc")
    try:
        device = await device_service.create_device(db, data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(db, current_user.username, "DEVICE_CREATE", "device", str(device.id),
                            f"{device.name} ({device.host}:{device.port})", _ip(request))
    await db.commit()
    return device_service.serialize_device(device)


@router.post("/test-all", dependencies=[Depends(require_csrf)])
async def test_all_devices(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    results = await device_service.check_all_devices(db)
    await audit_service.log(db, current_user.username, "DEVICE_TEST_ALL", "device", None,
                            f"Tested {len(results)} devices", _ip(request))
    await db.commit()
    return {"results": results}


@router.get("/doors/status")
async def get_all_doors_status(
    area_name: str | None = None,
    force: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    """Read-only concurrent fetch of live door statuses across all active devices."""
    result = await device_service.get_all_doors_status(db, area_name=area_name, force=force)
    if result.pop("tripped_auth_error", False):
        await db.commit()
    return result


@router.get("/{device_id}")
async def get_device(
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return device_service.serialize_device(device)


@router.put("/{device_id}", dependencies=[Depends(require_csrf)])
async def update_device(
    device_id: int, body: DeviceIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    data = body.model_dump(exclude_unset=True)
    try:
        device = await device_service.update_device(db, device_id, data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    await audit_service.log(db, current_user.username, "DEVICE_UPDATE", "device", str(device.id),
                            f"{device.name} ({device.host}:{device.port})", _ip(request))
    await db.commit()
    return device_service.serialize_device(device)


@router.delete("/{device_id}", dependencies=[Depends(require_csrf)])
async def delete_device(
    device_id: int, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    name = device.name
    await device_service.delete_device(db, device_id)
    await audit_service.log(db, current_user.username, "DEVICE_DELETE", "device", str(device_id),
                            f"{name}", _ip(request))
    await db.commit()
    return {"status": "ok"}


@router.post("/{device_id}/test", dependencies=[Depends(require_csrf)])
async def test_device(
    device_id: int, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    result = await device_service.test_device_connection(device, update=True, db=db)
    await audit_service.log(db, current_user.username, "DEVICE_TEST", "device", str(device_id),
                            f"{device.name}: {'online' if result['online'] else 'offline'}",
                            _ip(request))
    await db.commit()
    return result


@router.post("/{device_id}/read-door-names", dependencies=[Depends(require_csrf)])
async def read_device_door_names(
    device_id: int, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    """Read-only ISAPI fetch of physical door names (Door 1..4) without writing to the device."""
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    result = await device_service.read_isapi_door_names(db, device)
    await audit_service.log(
        db,
        current_user.username,
        "DEVICE_READ_DOOR_NAMES",
        "device",
        str(device_id),
        f"{device.name}: ok={result.get('ok')} doors_read={result.get('doors_read', 0)}",
        _ip(request),
    )
    await db.commit()
    return result


@router.get("/{device_id}/capabilities")
async def device_capabilities(
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    adapter = device_service.adapter_for_device(device)
    info = await adapter.get_device_info()
    user_caps = await adapter.get_user_capabilities()
    card_caps = await adapter.get_card_capabilities()
    event_caps = await adapter.get_event_capabilities()
    door_caps = await adapter.get_remote_door_capabilities()
    face_caps = await adapter.get_fdlib_capabilities()
    plan_caps = await adapter.get_right_plan_capabilities()
    plan = await adapter.get_right_plan_template(1) if plan_caps.get("supported") else None
    return {
        "online": info.get("online", False),
        "info": info.get("info", {}),
        "user": user_caps, "card": card_caps, "event": event_caps,
        "door": door_caps, "face": face_caps, "right_plan": {**plan_caps, "template1": plan},
    }


@router.get("/{device_id}/users")
async def device_users(
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    adapter = device_service.adapter_for_device(device)
    users = await adapter.fetch_persons()
    cards = await adapter.fetch_cards()
    return {"device_id": device.id, "device_name": device.name,
            "users": users, "cards": cards,
            "user_count": len(users), "card_count": len(cards)}


@router.post("/{device_id}/import-users", dependencies=[Depends(require_csrf)])
async def import_device_users(
    device_id: int, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN", "HR")),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    result = await device_service_person_import(db, device, current_user.username)
    await audit_service.log(
        db, current_user.username, "DEVICE_IMPORT_USERS", "device", str(device_id),
        f"{device.name}: created={result.get('created')} updated={result.get('updated')} "
        f"cards={result.get('cards_added')} skipped={result.get('skipped')}",
        _ip(request),
    )
    await db.commit()
    return result


async def device_service_person_import(db, device, actor):
    from app.services import person_service
    return await person_service.import_persons_from_device(db, device, actor=actor)


@router.get("/{device_id}/doors/status")
async def get_device_doors_status(
    device_id: int,
    force: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    """Read-only fetch of live door statuses for a single device via AcsWorkStatus."""
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    result = await device_service.get_device_door_statuses(device, db=db, force=force)
    if result.pop("tripped_auth_error", False):
        await db.commit()
    return result


@router.put("/{device_id}/doors/{door_no}/name", dependencies=[Depends(require_csrf)])
@router.put("/{device_id}/doors/{door_no}", dependencies=[Depends(require_csrf)])
async def rename_door(
    device_id: int, door_no: int, body: DoorRenameIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        result = await device_service.rename_device_door(
            db,
            device,
            door_no=door_no,
            door_name=body.door_name,
            door_code=body.door_code,
            push_to_device=bool(body.push_to_device),
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    push_note = ""
    if body.push_to_device and isinstance(result.get("device_push"), dict):
        dp = result["device_push"]
        push_note = f" [ISAPI push={'ok' if dp.get('ok') else 'failed'}: {dp.get('message', '')}]"
    await audit_service.log(
        db,
        current_user.username,
        "DOOR_RENAME",
        "device",
        str(device_id),
        f"{device.name} Cửa {door_no}: '{result['old_display']}' -> '{result['new_display']}'{push_note}",
        _ip(request),
    )
    await db.commit()
    return result


@router.post("/{device_id}/doors/{door_no}/control", dependencies=[Depends(require_csrf)])
async def control_door(
    device_id: int, door_no: int, body: DoorControlIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    adapter = device_service.adapter_for_device(device)
    result = await adapter.remote_door_control(door_no, body.cmd)
    if result.get("ok"):
        device_service.invalidate_door_status_cache(device_id)
    await audit_service.log(
        db, current_user.username, "DOOR_CONTROL", "device", str(device_id),
        f"{device.name} door={door_no} cmd={body.cmd} ok={result.get('ok')} {result.get('message', '')}",
        _ip(request),
    )
    await db.commit()
    if not result.get("ok"):
        if not result.get("supported"):
            raise HTTPException(status_code=501, detail=result.get("message"))
        raise HTTPException(status_code=502, detail=result.get("message"))
    return result


@router.post("/{device_id}/sync-events", dependencies=[Depends(require_csrf)])
async def sync_device_events_api(
    device_id: int, body: SyncEventsIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    from app.services import event_service
    device = await device_service.get_device(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    hours = body.hours
    result = await event_service.sync_device_events(db, device, hours=hours)
    await audit_service.log(db, current_user.username, "DEVICE_SYNC_EVENTS", "device", str(device_id),
                            f"{device.name}: synced={result.get('synced')} skipped={result.get('skipped')}",
                            _ip(request))
    await db.commit()
    return result

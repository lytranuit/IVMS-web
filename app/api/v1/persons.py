import asyncio
import os
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.core.security import detect_image_extension
from app.models.device import Device
from app.models.person_folder import PersonFolder
from app.models.user import User
from app.services import audit_service, device_service, folder_service, person_service

router = APIRouter(prefix="/api/v1/persons", tags=["Persons"])

ANY_ROLE = ("ADMIN", "HR", "VIEWER")
WRITE_ROLES = ("ADMIN", "HR")


class FingerprintIn(BaseModel):
    finger_no: int | None = None
    finger_type: str | None = "normalFP"
    template_data: str
    quality: int | None = None
    source_device: str | None = None


class CaptureFingerprintIn(BaseModel):
    mode: str = "card_reader"
    device_id: int | None = None
    reader_no: int = 1
    finger_no: int = 1
    timeout: int = 20
    collect_times: int = 3


class CaptureLocalFingerprintIn(BaseModel):
    timeout: int = 20
    collect_times: int = 3


class PullFingerprintIn(BaseModel):
    device_id: int | None = None


class PersonIn(BaseModel):
    employee_no: str | None = None
    full_name: str | None = None
    gender: str | None = None
    folder_id: int | None = None
    phone: str | None = None
    email: str | None = None
    status: str | None = "active"
    validity_start: str | None = None
    validity_end: str | None = None
    pin: str | None = None
    clear_pin: bool | None = False
    note: str | None = None
    face_image_path: str | None = None
    card_numbers: list[str] | None = None
    fingerprints: list[FingerprintIn] | None = None
    group_ids: list[int] | None = None


class CardIn(BaseModel):
    card_no: str
    card_type: str | None = "normalCard"
    note: str | None = None


class SyncIn(BaseModel):
    device_ids: list[int] | None = None
    revoke_device_ids: list[int] | None = None


class ImportIn(BaseModel):
    device_id: int | None = None
    device_ids: list[int] | None = None
    folder_id: int | None = None
    include_persons: bool = True
    include_cards: bool = True
    include_fingerprints: bool = True
    hours: float | None = None


class BulkDeletePersonsIn(BaseModel):
    person_ids: list[int]
    delete_on_devices: bool = False


class BulkChangeFolderIn(BaseModel):
    person_ids: list[int]
    folder_id: int | None = None


class BulkAssignGroupsIn(BaseModel):
    person_ids: list[int]
    group_ids: list[int]
    replace: bool = False
    sync_to_devices: bool = False


class PersonGroupsIn(BaseModel):
    group_ids: list[int]
    replace: bool = True


class FaceBase64In(BaseModel):
    image_base64: str


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


async def _folder_map(db: AsyncSession) -> dict[int, str]:
    rows = (await db.execute(select(PersonFolder))).scalars().all()
    return {f.id: f.name for f in rows}


def _person_payload(person, folder_map, group_map) -> dict:
    return person_service.person_to_dict(
        person, folder_map.get(person.folder_id), group_map.get(person.id, [])
    )


@router.get("")
async def list_persons(
    folder_id: int | None = None,
    include_subfolders: bool = True,
    q: str | None = None,
    group_id: int | None = None,
    credential: str | None = None,
    validity: str | None = None,
    sort_by: str = "id",
    sort_dir: str = "desc",
    page: int = 1,
    per_page: int = 25,
    unassigned: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    if folder_id == 0:
        unassigned = True
        folder_id = None
    data = await person_service.list_persons(
        db,
        folder_id=folder_id,
        unassigned=unassigned,
        q=q,
        page=page,
        per_page=per_page,
        include_subfolders=include_subfolders,
        group_id=group_id,
        credential=credential,
        validity=validity,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    folder_map = await _folder_map(db)
    group_map = await person_service.get_person_group_map(db, [p.id for p in data["items"]])
    return {
        "items": [_person_payload(p, folder_map, group_map) for p in data["items"]],
        "total": data["total"], "page": data["page"], "per_page": data["per_page"],
        "pages": data["pages"],
    }


@router.get("/export.csv")
async def export_persons_csv(
    folder_id: int | None = None,
    include_subfolders: bool = True,
    unassigned: bool = False,
    q: str | None = None,
    group_id: int | None = None,
    credential: str | None = None,
    validity: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    if folder_id == 0:
        unassigned = True
        folder_id = None
    csv_text = await person_service.export_persons_csv(
        db,
        folder_id=folder_id,
        unassigned=unassigned,
        include_subfolders=include_subfolders,
        q=q,
        group_id=group_id,
        credential=credential,
        validity=validity,
    )
    return Response(
        content="\ufeff" + csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="persons_export.csv"'},
    )


@router.get("/import-template.csv")
async def download_import_template(
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    return Response(
        content="\ufeff" + person_service.sample_import_csv(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="persons_import_template.csv"'},
    )


@router.post("/import-csv", dependencies=[Depends(require_csrf)])
async def import_persons_csv_endpoint(
    request: Request,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    raw = await file.read()
    if len(raw) > 10 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File CSV quá lớn (tối đa 10MB)")
    try:
        csv_text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        csv_text = raw.decode("latin-1", errors="replace")
    try:
        res = await person_service.import_persons_csv(db, csv_text)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db, current_user.username, "PERSON_IMPORT_CSV", "person", None,
        f"rows={res['total_rows']} created={res['created']} updated={res['updated']} cards={res['cards_added']}",
        _ip(request),
    )
    await db.commit()
    return res


@router.get("/next-employee-no")
async def get_next_employee_no(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    return {"next_employee_no": await person_service.generate_next_employee_no(db)}


@router.get("/recent-card-swipes")
async def recent_card_swipes(
    limit: int = 15,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    items = await person_service.get_recent_card_swipes(db, limit=limit)
    return {"items": items}


@router.post("/bulk-delete", dependencies=[Depends(require_csrf)])
async def bulk_delete_persons(
    body: BulkDeletePersonsIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    delete_on_dev = bool(body.delete_on_devices)
    if delete_on_dev and current_user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Chỉ ADMIN mới được xóa nhân sự trên thiết bị AC")
    try:
        res = await person_service.bulk_delete_persons(db, body.person_ids, delete_on_devices=delete_on_dev)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db, current_user.username, "PERSON_BULK_DELETE", "person",
        ",".join(str(i) for i in res["deleted_ids"][:20]) or None,
        f"deleted={res['deleted']} delete_on_devices={delete_on_dev}",
        _ip(request),
    )
    await db.commit()
    return {"status": "ok", **res}


@router.post("/bulk-change-folder", dependencies=[Depends(require_csrf)])
async def bulk_change_folder(
    body: BulkChangeFolderIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    try:
        res = await person_service.bulk_change_folder(db, body.person_ids, body.folder_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db, current_user.username, "PERSON_BULK_CHANGE_FOLDER", "person", None,
        f"updated={res['updated']} folder={res['folder_name']}",
        _ip(request),
    )
    await db.commit()
    return {"status": "ok", **res}


@router.post("/bulk-assign-groups", dependencies=[Depends(require_csrf)])
async def bulk_assign_groups(
    body: BulkAssignGroupsIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    try:
        res = await person_service.bulk_assign_groups(
            db,
            body.person_ids,
            body.group_ids,
            replace=body.replace,
            sync_to_devices=body.sync_to_devices,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db, current_user.username, "PERSON_BULK_ASSIGN_GROUPS", "person", None,
        f"persons={res['updated_persons']} groups={len(body.group_ids)} sync={body.sync_to_devices}",
        _ip(request),
    )
    await db.commit()
    return res


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def create_person(
    body: PersonIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    data = body.model_dump()
    cards = data.pop("card_numbers", None) or []
    fps = data.pop("fingerprints", None) or []
    group_ids = data.pop("group_ids", None)
    data["validity_start"] = person_service.parse_datetime_input(data.get("validity_start"))
    data["validity_end"] = person_service.parse_datetime_input(data.get("validity_end"))
    try:
        person = await person_service.create_person(db, data, cards, fingerprints=fps)
        if group_ids is not None:
            await person_service.set_person_groups(db, person.id, group_ids, replace=True)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db, current_user.username, "PERSON_CREATE", "person", str(person.id),
        f"{person.employee_no} - {person.full_name} (cards={len(person.cards or [])}, fp={len(person.fingerprints or [])})",
        _ip(request),
    )
    await db.commit()
    folder_map = await _folder_map(db)
    group_map = await person_service.get_person_group_map(db, [person.id])
    return _person_payload(person, folder_map, group_map)


@router.get("/fingerprints/usb-status")
async def get_usb_fingerprint_status(
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    from app.core.config import settings
    from tools.dsk1f820_local_bridge import get_usb_status

    st = await asyncio.to_thread(get_usb_status)
    return {
        **st,
        "bridge_port": settings.usb_fp_bridge_port,
        "bridge_auto_start": settings.usb_fp_bridge_auto_start,
    }


@router.post("/fingerprints/capture", dependencies=[Depends(require_csrf)])
async def capture_fingerprint(
    body: CaptureFingerprintIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    if (body.mode or "").strip().lower() == "local":
        from tools.dsk1f820_local_bridge import capture_local_usb_fingerprint

        res = await asyncio.to_thread(
            capture_local_usb_fingerprint,
            None,
            body.timeout,
            body.collect_times,
        )
        await audit_service.log(
            db,
            current_user.username,
            "PERSON_FINGERPRINT_CAPTURE_LOCAL",
            "fingerprint",
            "DS_K1F820_F",
            f"finger={body.finger_no} ok={res.get('ok')} sdk={res.get('sdk_available')}",
            _ip(request),
        )
        await db.commit()
        return res

    if not body.device_id:
        raise HTTPException(status_code=400, detail="Thiếu device_id cho chế độ Card Reader")
    try:
        res = await person_service.capture_fingerprint_from_device(
            db,
            device_id=body.device_id,
            reader_no=body.reader_no,
            finger_no=body.finger_no,
            timeout=body.timeout,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db,
        current_user.username,
        "PERSON_FINGERPRINT_CAPTURE",
        "fingerprint",
        str(body.device_id),
        f"device={res.get('source_device')} finger={body.finger_no} ok={res.get('ok')}",
        _ip(request),
    )
    await db.commit()
    return res


@router.post("/fingerprints/capture-local", dependencies=[Depends(require_csrf)])
async def capture_fingerprint_local(
    body: CaptureLocalFingerprintIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    from tools.dsk1f820_local_bridge import capture_local_usb_fingerprint

    req = body or CaptureLocalFingerprintIn()
    res = await asyncio.to_thread(
        capture_local_usb_fingerprint,
        None,
        req.timeout,
        req.collect_times,
    )
    await audit_service.log(
        db,
        current_user.username,
        "PERSON_FINGERPRINT_CAPTURE_LOCAL",
        "fingerprint",
        "DS_K1F820_F",
        f"ok={res.get('ok')} sdk={res.get('sdk_available')}",
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/import", dependencies=[Depends(require_csrf)])
async def import_persons(
    body: ImportIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    device_ids: list[int] = []
    if body.device_ids:
        device_ids = list(body.device_ids)
    elif body.device_id:
        device_ids = [body.device_id]
    query = select(Device).order_by(Device.name)
    if device_ids:
        query = query.where(Device.id.in_(device_ids))
    else:
        query = query.where(Device.is_active.is_(True))
    devices = list((await db.execute(query)).scalars().all())
    if not devices:
        raise HTTPException(status_code=404, detail="Không có thiết bị để nhập")
    # Prioritize fingerprint terminals exposing numOfFP (DS-K1T*) first, then DS-K1A*, then controllers
    devices.sort(key=person_service.fingerprint_device_priority)

    results = []
    fp_synced_emps: dict[str, int] = {}
    for device in devices:
        res = await person_service.import_persons_from_device(
            db, device, actor=current_user.username,
            target_folder_id=body.folder_id,
            include_persons=body.include_persons,
            include_cards=body.include_cards,
            include_fingerprints=body.include_fingerprints,
            fp_synced_emps=fp_synced_emps,
        )
        results.append(res)
        # Release SQLite write lock between devices so concurrent event/backup tasks stay unblocked
        await db.commit()
    totals = {k: sum(int(r.get(k) or 0) for r in results)
              for k in ("created", "updated", "cards_added", "cards_skipped",
                        "fingerprints_added", "fingerprints_skipped",
                        "skipped", "total_users", "total_cards")}
    # Count distinct persons in DB who currently have fingerprints after sync
    from sqlalchemy import func as sa_func
    from app.models.person import PersonCard, PersonFingerprint
    totals["db_total_cards"] = (await db.execute(select(sa_func.count(PersonCard.id)))).scalar() or 0
    totals["db_total_fingerprints"] = (await db.execute(select(sa_func.count(PersonFingerprint.id)))).scalar() or 0
    totals["db_persons_with_fingerprints"] = (await db.execute(
        select(sa_func.count(sa_func.distinct(PersonFingerprint.person_id)))
    )).scalar() or 0
    await audit_service.log(
        db, current_user.username, "PERSON_IMPORT_DEVICE", "person", None,
        f"devices={len(devices)} created={totals['created']} updated={totals['updated']} "
        f"cards_added={totals['cards_added']} fp_added={totals['fingerprints_added']}", _ip(request),
    )
    await db.commit()
    return {"status": "ok", "devices": results, "totals": totals}


@router.get("/{person_id}")
async def get_person(
    person_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    person = await person_service.get_person(db, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    folder_map = await _folder_map(db)
    group_map = await person_service.get_person_group_map(db, [person.id])
    return _person_payload(person, folder_map, group_map)


@router.put("/{person_id}", dependencies=[Depends(require_csrf)])
async def update_person(
    person_id: int, body: PersonIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    data = body.model_dump(exclude_unset=True)
    data.pop("employee_no", None)
    data.pop("card_numbers", None)
    data.pop("fingerprints", None)
    group_ids = data.pop("group_ids", None)
    if "validity_start" in data:
        data["validity_start"] = person_service.parse_datetime_input(data.get("validity_start"))
    if "validity_end" in data:
        data["validity_end"] = person_service.parse_datetime_input(data.get("validity_end"))
    try:
        person = await person_service.update_person(db, person_id, data)
        if person is not None and group_ids is not None:
            await person_service.set_person_groups(db, person.id, group_ids, replace=True)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    await audit_service.log(db, current_user.username, "PERSON_UPDATE", "person", str(person.id),
                            f"{person.employee_no} - {person.full_name}", _ip(request))
    await db.commit()
    folder_map = await _folder_map(db)
    group_map = await person_service.get_person_group_map(db, [person.id])
    return _person_payload(person, folder_map, group_map)


@router.get("/{person_id}/access-summary")
async def person_access_summary(
    person_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    summary = await person_service.get_person_access_summary(db, person_id)
    if summary is None:
        raise HTTPException(status_code=404, detail="Person not found")
    return summary


@router.put("/{person_id}/groups", dependencies=[Depends(require_csrf)])
async def update_person_groups(
    person_id: int,
    body: PersonGroupsIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    try:
        res = await person_service.set_person_groups(db, person_id, body.group_ids, replace=body.replace)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db, current_user.username, "PERSON_GROUPS_UPDATE", "person", str(person_id),
        f"added={res['added']} removed={res['removed']} total={len(res['group_ids'])}",
        _ip(request),
    )
    await db.commit()
    return {"status": "ok", **res}


@router.delete("/{person_id}", dependencies=[Depends(require_csrf)])
async def delete_person(
    person_id: int, request: Request, delete_on_devices: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    person = await person_service.get_person(db, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    emp_no = person.employee_no
    await person_service.delete_person(db, person_id, delete_on_devices=delete_on_devices)
    await audit_service.log(db, current_user.username, "PERSON_DELETE", "person", str(person_id),
                            f"{emp_no} delete_on_devices={delete_on_devices}", _ip(request))
    await db.commit()
    return {"status": "ok"}


@router.post("/{person_id}/cards", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def add_card(
    person_id: int, body: CardIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    try:
        card = await person_service.add_card(db, person_id, body.card_no, body.card_type or "normalCard", body.note)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(db, current_user.username, "PERSON_CARD_ADD", "person", str(person_id),
                            f"card={card.card_no}", _ip(request))
    await db.commit()
    return {"id": card.id, "person_id": card.person_id, "card_no": card.card_no,
            "card_type": card.card_type, "note": card.note}


@router.delete("/{person_id}/cards/{card_id}", dependencies=[Depends(require_csrf)])
async def remove_card(
    person_id: int, card_id: int, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    ok = await person_service.remove_card(db, person_id, card_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Card not found")
    await audit_service.log(db, current_user.username, "PERSON_CARD_DELETE", "person", str(person_id),
                            f"card_id={card_id}", _ip(request))
    await db.commit()
    return {"status": "ok"}


@router.get("/{person_id}/fingerprints")
async def list_person_fingerprints(
    person_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    person = await person_service.get_person(db, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    fps = await person_service.list_fingerprints(db, person_id)
    return [person_service.fingerprint_to_dict(f) for f in fps]


@router.post("/{person_id}/fingerprints", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def add_person_fingerprint(
    person_id: int,
    body: FingerprintIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    try:
        fp = await person_service.add_fingerprint(db, person_id, body.model_dump())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db,
        current_user.username,
        "PERSON_FINGERPRINT_ADD",
        "person",
        str(person_id),
        f"finger_no={fp.finger_no} type={fp.finger_type} source={fp.source_device or ''}",
        _ip(request),
    )
    await db.commit()
    return person_service.fingerprint_to_dict(fp)


@router.delete("/{person_id}/fingerprints/{fp_id}", dependencies=[Depends(require_csrf)])
async def delete_person_fingerprint(
    person_id: int,
    fp_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    ok = await person_service.remove_fingerprint(db, person_id, fp_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Fingerprint not found")
    await audit_service.log(
        db,
        current_user.username,
        "PERSON_FINGERPRINT_DELETE",
        "person",
        str(person_id),
        f"fp_id={fp_id}",
        _ip(request),
    )
    await db.commit()
    return {"status": "ok"}


@router.post("/{person_id}/fingerprints/pull-from-device", dependencies=[Depends(require_csrf)])
async def pull_person_fingerprints(
    person_id: int,
    body: PullFingerprintIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    req = body or PullFingerprintIn()
    try:
        res = await person_service.pull_fingerprints_from_devices(db, person_id, device_id=req.device_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if res is None:
        raise HTTPException(status_code=404, detail="Person not found")
    await audit_service.log(
        db,
        current_user.username,
        "PERSON_FINGERPRINT_PULL",
        "person",
        str(person_id),
        f"fetched={res['fetched']} added={res['added']} updated={res['updated']} sources={','.join(res['source_devices'])}",
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/{person_id}/sync", dependencies=[Depends(require_csrf)])
@router.post("/{person_id}/sync-devices", dependencies=[Depends(require_csrf)])
async def sync_person(
    person_id: int, body: SyncIn | None = None, request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    req = body or SyncIn()
    result = await person_service.sync_person_to_devices(
        db, person_id, device_ids=req.device_ids, revoke_device_ids=req.revoke_device_ids,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Person not found")
    await audit_service.log(db, current_user.username, "PERSON_SYNC", "person", str(person_id),
                            f"{result.get('employee_no')}: {result.get('message')}", _ip(request) if request else None)
    await db.commit()
    return result


@router.get("/{person_id}/sync-logs")
async def person_sync_logs(
    person_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    logs = await person_service.get_sync_logs(db, limit=100, employee_no=None)
    person = await person_service.get_person(db, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    rows = [l for l in logs if l.person_id == person_id or l.employee_no == person.employee_no]
    return [{"id": l.id, "device_name": l.device_name, "action": l.action, "status": l.status,
             "message": l.message, "created_at": l.created_at.isoformat() if l.created_at else None}
            for l in rows]


@router.post("/{person_id}/face", dependencies=[Depends(require_csrf)])
async def upload_face_file(
    person_id: int, request: Request, file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    person = await person_service.get_person(db, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="File ảnh rỗng")
    if len(content) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Ảnh quá lớn (tối đa 5MB)")
    ext = detect_image_extension(content)
    if ext is None:
        raise HTTPException(status_code=400, detail="Định dạng ảnh không hợp lệ (chỉ hỗ trợ JPEG, PNG, WEBP thật)")
    dest_dir = os.path.join("app", "static", "uploads", "faces")
    os.makedirs(dest_dir, exist_ok=True)
    filename = f"face_{uuid.uuid4().hex}{ext}"
    with open(os.path.join(dest_dir, filename), "wb") as f:
        f.write(content)
    person.face_image_path = f"uploads/faces/{filename}"
    db.add(person)
    await db.flush()
    await audit_service.log(db, current_user.username, "PERSON_FACE_UPLOAD", "person", str(person_id),
                            filename, _ip(request))
    await db.commit()
    return {"status": "ok", "face_image_path": person.face_image_path}


@router.post("/{person_id}/face-base64", dependencies=[Depends(require_csrf)])
async def upload_face_base64(
    person_id: int,
    body: FaceBase64In,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    person = await person_service.get_person(db, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    try:
        rel_path = await person_service.save_face_base64(db, person, body.image_base64)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(db, current_user.username, "PERSON_FACE_WEBCAM", "person", str(person_id),
                            rel_path, _ip(request))
    await db.commit()
    return {"status": "ok", "face_image_path": rel_path}


@router.delete("/{person_id}/face", dependencies=[Depends(require_csrf)])
async def delete_face(
    person_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*WRITE_ROLES)),
):
    person = await person_service.get_person(db, person_id)
    if person is None:
        raise HTTPException(status_code=404, detail="Person not found")
    await person_service.delete_face_image(db, person)
    await audit_service.log(db, current_user.username, "PERSON_FACE_DELETE", "person", str(person_id),
                            person.employee_no, _ip(request))
    await db.commit()
    return {"status": "ok"}

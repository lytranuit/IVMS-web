from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.models.user import User
from app.services import (
    access_group_service,
    apply_job_service,
    audit_service,
    device_import_service,
    folder_service,
    person_service,
)

router = APIRouter(prefix="/api/v1/access-groups", tags=["Access Groups"])

ANY_ROLE = ("ADMIN", "HR", "VIEWER")


class GroupIn(BaseModel):
    name: str | None = None
    description: str | None = None
    is_active: bool | None = True
    plan_template_no: str | None = "1"
    member_match_mode: str | None = None
    doors: list[dict] | None = None
    member_ids: list[int] | None = None


class ApplyIn(BaseModel):
    device_ids: list[int] | None = None
    only_changes: bool = True


class BulkDeleteIn(BaseModel):
    group_ids: list[int]


class BulkApplyIn(BaseModel):
    group_ids: list[int] | None = None


class ApplyJobStartIn(BaseModel):
    group_ids: list[int] | None = None
    only_changes: bool = True
    device_ids: list[int] | None = None


class MembersIn(BaseModel):
    person_ids: list[int] | None = None
    folder_id: int | None = None
    include_subfolders: bool = True


class DeviceImportPreviewIn(BaseModel):
    device_ids: list[int] | None = None
    include_ta_devices: bool = True


class RescanDoorsIn(BaseModel):
    device_ids: list[int] | None = None


class DeviceImportCommitIn(BaseModel):
    persons: list[dict[str, Any]] = []
    access_groups: list[dict[str, Any]] = []
    existing_group_assignments: list[dict[str, Any]] = []
    import_persons: bool = True
    assign_existing_groups: bool = True
    import_groups: bool = False
    update_existing_groups: bool = False


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _group_detail_payload(details: dict, folder_map: dict[int, str] | None = None) -> dict:
    from app.services.factory_catalog import parse_door_labels

    group = details["group"]
    dev_map = {d.id: d for d in details["devices"]}
    labels_cache = {did: parse_door_labels(getattr(dev, "door_labels", None)) for did, dev in dev_map.items()}
    st = access_group_service.resolve_sync_status(group)
    fmap = folder_map or {}
    doors_out = []
    for d in details["doors"]:
        dev = dev_map.get(d.device_id)
        entry = (labels_cache.get(d.device_id) or {}).get(str(d.door_no)) or {}
        code = (entry.get("code") or "").strip() or (f"{dev.name}:C{d.door_no}" if dev else f"#{d.device_id}:C{d.door_no}")
        label = (entry.get("label") or entry.get("name") or "").strip()
        doors_out.append({
            "device_id": d.device_id,
            "device_name": dev.name if dev else f"#{d.device_id}",
            "device_host": dev.host if dev else "",
            "device_online": bool(dev.is_online) if dev else False,
            "area_name": (dev.area_name or "") if dev else "",
            "door_no": d.door_no,
            "door_code": code,
            "door_label": label,
            "isapi_door_name": (entry.get("isapi_door_name") or "").strip(),
        })
    return {
        "id": group.id, "name": group.name, "description": group.description,
        "is_active": group.is_active, "plan_template_no": group.plan_template_no,
        "member_match_mode": access_group_service.resolve_member_match_mode(group),
        "schedule_template": access_group_service.format_schedule_template(group.plan_template_no),
        "sync_status": st,
        "sync_status_label": access_group_service.sync_status_label(st),
        "last_applied_at": group.last_applied_at.isoformat() if group.last_applied_at else None,
        "last_apply_status": group.last_apply_status,
        "last_apply_message": group.last_apply_message,
        "doors": doors_out,
        "members": [{
            "id": p.id,
            "employee_no": p.employee_no,
            "full_name": p.full_name,
            "status": p.status,
            "folder_id": p.folder_id,
            "folder_name": fmap.get(p.folder_id, ""),
            "card_count": len(p.cards or []),
            "fingerprint_count": len(p.fingerprints or []),
            "face_image_path": p.face_image_path,
        } for p in details["members"]],
    }


@router.get("")
async def list_groups(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    rows = await access_group_service.list_groups(db)
    return [{
        "id": r["group"].id, "name": r["group"].name, "description": r["group"].description,
        "is_active": r["group"].is_active, "plan_template_no": r["group"].plan_template_no,
        "member_match_mode": r["member_match_mode"],
        "schedule_template": r["schedule_template"],
        "door_count": r["door_count"], "door_codes": r["door_codes"],
        "member_count": r["member_count"],
        "sync_status": r["sync_status"],
        "sync_status_label": r["sync_status_label"],
        "last_applied_at": r["group"].last_applied_at.isoformat() if r["group"].last_applied_at else None,
        "last_apply_status": r["group"].last_apply_status,
        "last_apply_message": r["group"].last_apply_message,
    } for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
async def create_group(
    body: GroupIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        group = await access_group_service.create_group(db, body.model_dump(exclude_none=True))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(db, current_user.username, "GROUP_CREATE", "access_group", str(group.id),
                            group.name, _ip(request))
    await db.commit()
    details = await access_group_service.get_group_details(db, group.id)
    return _group_detail_payload(details)


@router.post("/bulk-delete", dependencies=[Depends(require_csrf)])
async def bulk_delete_groups(
    body: BulkDeleteIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        res = await access_group_service.delete_groups_bulk(db, body.group_ids)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(
        db,
        current_user.username,
        "GROUP_BULK_DELETE",
        "access_group",
        ",".join(str(i) for i in res["deleted_ids"][:20]) or None,
        f"deleted={res['deleted']} names={', '.join(res['deleted_names'][:10])}",
        _ip(request),
    )
    await db.commit()
    return {"status": "ok", **res}


@router.post("/apply-all", dependencies=[Depends(require_csrf)])
async def apply_all_groups(
    body: BulkApplyIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    req = body or BulkApplyIn()
    res = await access_group_service.apply_groups_bulk(
        db,
        group_ids=req.group_ids,
        only_changes=False,
        actor=current_user.username,
    )
    await audit_service.log(
        db,
        current_user.username,
        "GROUP_APPLY_ALL",
        "access_group",
        ",".join(str(i) for i in (req.group_ids or [])[:20]) or None,
        res.get("message", ""),
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/apply-changes", dependencies=[Depends(require_csrf)])
async def apply_changed_groups(
    body: BulkApplyIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    req = body or BulkApplyIn()
    res = await access_group_service.apply_groups_bulk(
        db,
        group_ids=req.group_ids,
        only_changes=True,
        actor=current_user.username,
    )
    await audit_service.log(
        db,
        current_user.username,
        "GROUP_APPLY_CHANGES",
        "access_group",
        ",".join(str(i) for i in (req.group_ids or [])[:20]) or None,
        res.get("message", ""),
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/apply-jobs", dependencies=[Depends(require_csrf)])
async def start_apply_job(
    body: ApplyJobStartIn | None = None,
    request: Request = None,
    current_user: User = Depends(require_role("ADMIN")),
):
    req = body or ApplyJobStartIn()
    job = await apply_job_service.start_apply_job(
        group_ids=req.group_ids,
        only_changes=bool(req.only_changes),
        device_ids=req.device_ids,
        actor=current_user.username,
        client_ip=_ip(request) if request else None,
    )
    return job


@router.get("/apply-jobs/active")
async def get_active_apply_job(
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    return {"job": apply_job_service.get_active_job()}


@router.get("/apply-jobs/{job_id}")
async def get_apply_job_status(
    job_id: str,
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    job = apply_job_service.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Apply job not found")
    return job


@router.post("/apply-jobs/{job_id}/cancel", dependencies=[Depends(require_csrf)])
async def cancel_apply_job(
    job_id: str,
    current_user: User = Depends(require_role("ADMIN")),
):
    job = apply_job_service.cancel_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Apply job not found")
    return job


@router.get("/applying-status")
async def applying_status(
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    return await access_group_service.get_applying_status(db, limit=limit)


@router.post("/rescan-doors", dependencies=[Depends(require_csrf)])
async def rescan_doors_and_reconcile(
    body: RescanDoorsIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    """Read-only ISAPI scan of all controllers' door names + reconcile doors into the 54 Access Groups."""
    req = body or RescanDoorsIn()
    res = await access_group_service.rescan_doors_and_reconcile_groups(db, device_ids=req.device_ids)
    await audit_service.log(
        db,
        current_user.username,
        "ACCESS_GROUPS_RESCAN_DOORS",
        "access_group",
        None,
        (
            f"devices={res['devices_ok']}/{res['devices_scanned']} doors_read={res['doors_read']} "
            f"matched={res['channels_matched_isapi']} groups_updated={res['groups_updated']} "
            f"total_doors={res['total_doors_linked']}"
        ),
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/sync-members-from-devices", dependencies=[Depends(require_csrf)])
async def sync_members_from_devices(
    body: DeviceImportPreviewIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    """Read-only ISAPI scan of UserInfo/CardInfo/doorRight to upsert persons and assign members into existing Access Groups."""
    req = body or DeviceImportPreviewIn()
    try:
        res = await device_import_service.sync_members_from_devices(
            db,
            device_ids=req.device_ids,
            include_ta_devices=req.include_ta_devices,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    summary = res.get("summary") or {}
    await audit_service.log(
        db,
        current_user.username,
        "ACCESS_GROUPS_SYNC_MEMBERS",
        "access_group",
        None,
        (
            f"devices={summary.get('devices_ok', 0)}/{summary.get('devices_scanned', 0)} "
            f"persons_new={res['persons_created']} cards={res['cards_added']} "
            f"members_new={res['members_assigned']} total_matched={summary.get('member_assignments_total', 0)} "
            f"groups={summary.get('existing_groups_matched', 0)}/{summary.get('total_existing_groups', 0)} "
            f"partial={summary.get('partial_matches_count', 0)}"
        ),
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/import-from-devices/preview", dependencies=[Depends(require_csrf)])
async def preview_import_from_devices(
    body: DeviceImportPreviewIn | None = None,
    request: Request = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    req = body or DeviceImportPreviewIn()
    try:
        res = await device_import_service.preview_import_from_devices(
            db,
            device_ids=req.device_ids,
            include_ta_devices=req.include_ta_devices,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    s = res["summary"]
    await audit_service.log(
        db,
        current_user.username,
        "DEVICE_IMPORT_PREVIEW",
        "access_group",
        None,
        (
            f"devices={s['devices_ok']}/{s['devices_scanned']} persons={s['total_persons_discovered']} "
            f"existing_matches={s['member_assignments_total']}({s['existing_groups_matched']}g) "
            f"partial={s['partial_matches_count']} proposed={s['proposed_groups_count']}"
        ),
        _ip(request) if request else None,
    )
    await db.commit()
    return res


@router.post("/import-from-devices/commit", dependencies=[Depends(require_csrf)])
async def commit_import_from_devices(
    body: DeviceImportCommitIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    res = await device_import_service.commit_device_import(db, body.model_dump())
    await audit_service.log(
        db,
        current_user.username,
        "DEVICE_IMPORT_COMMIT",
        "access_group",
        None,
        (
            f"persons_new={res['persons_created']} persons_upd={res['persons_updated']} "
            f"cards={res['cards_added']} members_assigned={res['members_assigned']} "
            f"groups_touched={res['existing_groups_touched']} "
            f"groups_new={res['groups_created']} groups_upd={res['groups_updated']}"
        ),
        _ip(request),
    )
    await db.commit()
    return res


@router.get("/{group_id}")
async def get_group(
    group_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*ANY_ROLE)),
):
    from sqlalchemy import select
    from app.models.person_folder import PersonFolder

    details = await access_group_service.get_group_details(db, group_id)
    if details is None:
        raise HTTPException(status_code=404, detail="Access group not found")
    fmap = {f.id: f.name for f in (await db.execute(select(PersonFolder))).scalars().all()}
    return _group_detail_payload(details, fmap)


@router.put("/{group_id}", dependencies=[Depends(require_csrf)])
async def update_group(
    group_id: int, body: GroupIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    try:
        group = await access_group_service.update_group(db, group_id, body.model_dump(exclude_unset=True))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if group is None:
        raise HTTPException(status_code=404, detail="Access group not found")
    await audit_service.log(db, current_user.username, "GROUP_UPDATE", "access_group", str(group.id),
                            group.name, _ip(request))
    await db.commit()
    details = await access_group_service.get_group_details(db, group.id)
    return _group_detail_payload(details)


@router.delete("/{group_id}", dependencies=[Depends(require_csrf)])
async def delete_group(
    group_id: int, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    details = await access_group_service.get_group_details(db, group_id)
    if details is None:
        raise HTTPException(status_code=404, detail="Access group not found")
    name = details["group"].name
    await access_group_service.delete_group(db, group_id)
    await audit_service.log(db, current_user.username, "GROUP_DELETE", "access_group", str(group_id),
                            name, _ip(request))
    await db.commit()
    return {"status": "ok"}


@router.post("/{group_id}/members", dependencies=[Depends(require_csrf)])
async def add_members(
    group_id: int, body: MembersIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    person_ids = list(body.person_ids or [])
    if body.folder_id is not None:
        await folder_service.ensure_default_folder(db)
        if body.include_subfolders:
            ids = await folder_service._collect_descendants(db, body.folder_id)
        else:
            ids = [body.folder_id]
        from sqlalchemy import select
        from app.models.person import Person
        rows = (await db.execute(select(Person.id).where(Person.folder_id.in_(ids)))).scalars().all()
        person_ids.extend(rows)
    try:
        added = await access_group_service.add_members(db, group_id, person_ids)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    await audit_service.log(db, current_user.username, "GROUP_ADD_MEMBERS", "access_group", str(group_id),
                            f"added={added}", _ip(request))
    await db.commit()
    return {"status": "ok", "added": added}


@router.post("/{group_id}/members/remove-bulk", dependencies=[Depends(require_csrf)])
async def remove_members_bulk(
    group_id: int,
    body: MembersIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    removed = await access_group_service.remove_members_bulk(db, group_id, body.person_ids or [])
    await audit_service.log(
        db, current_user.username, "GROUP_REMOVE_MEMBERS_BULK", "access_group", str(group_id),
        f"removed={removed}", _ip(request),
    )
    await db.commit()
    return {"status": "ok", "removed": removed}


@router.delete("/{group_id}/members/{person_id}", dependencies=[Depends(require_csrf)])
async def remove_member(
    group_id: int, person_id: int, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    ok = await access_group_service.remove_member(db, group_id, person_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Member not found")
    await audit_service.log(db, current_user.username, "GROUP_REMOVE_MEMBER", "access_group", str(group_id),
                            f"person_id={person_id}", _ip(request))
    await db.commit()
    return {"status": "ok"}


@router.post("/{group_id}/apply", dependencies=[Depends(require_csrf)])
async def apply_group(
    group_id: int, body: ApplyIn, request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    result = await access_group_service.apply_group(
        db, group_id, actor=current_user.username,
        device_ids=body.device_ids, only_changes=bool(body.only_changes),
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Access group not found")
    await audit_service.log(db, current_user.username, "GROUP_APPLY", "access_group", str(group_id),
                            result.get("message", ""), _ip(request))
    await db.commit()
    return result

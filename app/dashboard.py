import os
from datetime import date, datetime
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, File, Form, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.csrf import require_cookie_csrf, require_csrf
from starlette.concurrency import run_in_threadpool
from app.core.database import get_db
from app.core.deps import get_current_user, get_current_user_from_cookie
from app.core.security import (
    verify_password,
    detect_image_extension,
    login_rate_limiter,
)
from app.models.access_group import AccessGroup
from app.models.person import Person
from app.models.user import User
from app.services import (
    access_group_service,
    audit_service,
    auth_service,
    device_service,
    event_service,
    folder_service,
    person_service,
)
from app.services.audit_service import get_logs

templates = Jinja2Templates(directory="app/templates")
templates.env.globals["version"] = "v2.0.0"
router = APIRouter()


def _require_admin_page(current_user: User) -> None:
    if current_user.role != "ADMIN":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")


def _require_writer_page(current_user: User) -> None:
    if current_user.role not in ("ADMIN", "HR"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str = None):
    return templates.TemplateResponse(request, "auth/login.html", {"error": error})


@router.post("/login")
async def login_submit(request: Request, db: AsyncSession = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    limited, retry_after = login_rate_limiter.is_limited(client_ip)
    if limited:
        return templates.TemplateResponse(
            request,
            "auth/login.html",
            {"error": f"Quá nhiều lần đăng nhập sai. Vui lòng thử lại sau {retry_after} giây."},
            status_code=429,
            headers={"Retry-After": str(retry_after)},
        )
    form = await request.form()
    username = form.get("username", "")
    password = form.get("password", "")
    auth_result = await auth_service.authenticate(db, username, password)
    if auth_result is None:
        login_rate_limiter.record_failure(client_ip)
        await audit_service.log(db, str(username), "LOGIN_FAILED", "auth", None, "Invalid credentials (web)", ip_address=client_ip)
        await db.commit()
        return templates.TemplateResponse(request, "auth/login.html", {"error": "Invalid credentials"}, status_code=401)
    login_rate_limiter.reset_key(client_ip)
    await audit_service.log(db, str(username), "LOGIN_SUCCESS", "auth", None, "web", ip_address=client_ip)
    await db.commit()
    resp = RedirectResponse(url="/dashboard", status_code=303)
    is_https = (request.headers.get("x-forwarded-proto") or request.url.scheme) == "https"
    resp.set_cookie(
        key="access_token",
        value=auth_result["access_token"],
        httponly=True,
        max_age=settings.access_token_expire_minutes * 60,
        samesite="lax",
        secure=bool(settings.cookie_secure or is_https),
    )
    return resp


@router.get("/account/password", response_class=HTMLResponse)
async def password_page(request: Request, user: User = Depends(get_current_user_from_cookie)):
    _require_admin_page(user)
    return templates.TemplateResponse(
        request, "auth/password.html", {"user_role": user.role, "username": user.username},
        headers={"Cache-Control": "no-store"},
    )


@router.post("/account/password", dependencies=[Depends(require_cookie_csrf)])
async def change_password(
    request: Request, user: User = Depends(get_current_user_from_cookie),
    db: AsyncSession = Depends(get_db),
):
    _require_admin_page(user)
    form = await request.form()
    current, new, confirm = (form.get(k) for k in ("current_password", "new_password", "confirm_password"))
    if not all(isinstance(v, str) and v for v in (current, new, confirm)):
        raise HTTPException(400, "Vui lòng nhập đủ ba trường mật khẩu.")
    if new != confirm:
        raise HTTPException(400, "Xác nhận mật khẩu mới không khớp.")
    if not 10 <= len(new) <= 128 or new.isspace() or "\x00" in new:
        raise HTTPException(400, "Dùng từ 10 đến 128 ký tự, không chỉ gồm khoảng trắng.")
    ip = request.client.host if request.client else "unknown"
    key = f"password:{user.id}:{ip}"
    limited, delay = login_rate_limiter.is_limited(key)
    if limited:
        raise HTTPException(429, f"Thử lại sau {delay} giây.")
    if len(current) > 4096 or "\x00" in current or not await run_in_threadpool(
        verify_password, current, user.password_hash
    ):
        login_rate_limiter.record_failure(key)
        raise HTTPException(400, "Mật khẩu hiện tại không đúng.")
    if new == current or await run_in_threadpool(verify_password, new, user.password_hash):
        raise HTTPException(400, "Mật khẩu mới phải khác mật khẩu hiện tại.")
    if not await auth_service.change_password(db, user, new):
        raise HTTPException(409, "Tài khoản đã thay đổi. Vui lòng đăng nhập lại.")
    await audit_service.log(db, user.username, "PASSWORD_CHANGED", "auth", str(user.id), ip_address=ip)
    await db.commit()
    login_rate_limiter.reset_key(key)
    response = HTMLResponse(status_code=204)
    response.delete_cookie("access_token")
    response.delete_cookie("csrf_token")
    return response


@router.get("/logout")
async def logout():
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie("access_token")
    return resp


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    devices = await device_service.get_devices(db)
    device_stats = await device_service.get_device_count(db)
    person_total = (await db.execute(select(func.count(Person.id)))).scalar() or 0
    group_total = (await db.execute(select(func.count(AccessGroup.id)))).scalar() or 0
    events_today = await event_service.get_today_event_count(db)
    recent_rows = await event_service.get_recent_events(db, limit=8)
    enriched_recent = await event_service.enrich_events_with_persons(db, recent_rows)
    recent_events = [
        event_service.event_to_dict(
            e,
            employee_no=enriched_recent.get(e.id, (None, None))[0],
            person_name=enriched_recent.get(e.id, (None, None))[1],
        )
        for e in recent_rows
    ]
    return templates.TemplateResponse(request, "dashboard/index.html", {
        "user_role": current_user.role,
        "stats": {
            "total_devices": device_stats["total"],
            "online_devices": device_stats["online"],
            "offline_devices": device_stats["offline"],
            "total_persons": person_total,
            "total_groups": group_total,
            "events_today": events_today,
        },
        "devices": [device_service.serialize_device(d) for d in devices],
        "recent_events": recent_events,
        "today": date.today().isoformat(),
    })


@router.get("/persons", response_class=HTMLResponse)
async def persons_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    await folder_service.ensure_default_folder(db)
    tree_data = await folder_service.get_tree(db)
    devices = await device_service.get_devices(db)
    groups = await access_group_service.list_groups(db)
    return templates.TemplateResponse(request, "persons/list.html", {
        "user_role": current_user.role,
        "folder_tree": tree_data["tree"],
        "flat_folders": folder_service.flatten_tree(tree_data["tree"]),
        "unclassified_count": tree_data["unclassified_count"],
        "total_persons": tree_data["total_count"],
        "device_count": len(devices),
        "devices": [device_service.serialize_device(d) for d in devices],
        "groups": [
            {
                "id": r["group"].id,
                "name": r["group"].name,
                "door_count": r["door_count"],
                "door_codes_text": r["door_codes_text"],
            }
            for r in groups
        ],
    })


@router.get("/persons/new", response_class=HTMLResponse)
async def person_new_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_writer_page(current_user)
    await folder_service.ensure_default_folder(db)
    folders = await folder_service.list_flat(db)
    groups = await access_group_service.list_groups(db)
    devices = await device_service.get_devices(db)
    next_employee_no = await person_service.generate_next_employee_no(db)
    return templates.TemplateResponse(request, "persons/form.html", {
        "user_role": current_user.role,
        "person": None,
        "next_employee_no": next_employee_no,
        "folders": folders,
        "groups": [
            {
                "id": r["group"].id,
                "name": r["group"].name,
                "door_count": r["door_count"],
                "door_codes_text": r["door_codes_text"],
            }
            for r in groups
        ],
        "devices": [device_service.serialize_device(d) for d in devices],
        "form_mode": "new",
    })


@router.get("/persons/{person_id}/edit", response_class=HTMLResponse)
async def person_edit_page(
    request: Request,
    person_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    person = await person_service.get_person(db, person_id)
    if person is None:
        return RedirectResponse(url="/persons", status_code=303)
    await folder_service.ensure_default_folder(db)
    folders = await folder_service.list_flat(db)
    groups = await access_group_service.list_groups(db)
    group_map = await person_service.get_person_group_map(db, [person.id])
    devices = await device_service.get_devices(db)
    folder_map = {f["id"]: f["name"] for f in folders}
    return templates.TemplateResponse(request, "persons/form.html", {
        "user_role": current_user.role,
        "person": person_service.person_to_dict(person, folder_map.get(person.folder_id), group_map.get(person.id, [])),
        "folders": folders,
        "groups": [
            {
                "id": r["group"].id,
                "name": r["group"].name,
                "door_count": r["door_count"],
                "door_codes_text": r["door_codes_text"],
            }
            for r in groups
        ],
        "devices": [device_service.serialize_device(d) for d in devices],
        "form_mode": "edit",
    })


@router.post("/persons/{person_id}/remove", dependencies=[Depends(require_csrf)])
async def person_remove_page(
    request: Request,
    person_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_writer_page(current_user)
    person = await person_service.get_person(db, person_id)
    if person is None:
        return RedirectResponse(url="/persons", status_code=303)
    emp_no = person.employee_no
    await person_service.delete_person(db, person_id, delete_on_devices=False)
    await audit_service.log(
        db, current_user.username, "PERSON_DELETE", "person", str(person_id),
        f"{emp_no} (web)", request.client.host if request.client else None,
    )
    await db.commit()
    return RedirectResponse(url="/persons", status_code=303)


@router.post("/persons/{person_id}/face", dependencies=[Depends(require_csrf)])
async def person_face_page(
    request: Request,
    person_id: int,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_writer_page(current_user)
    person = await person_service.get_person(db, person_id)
    if person is None:
        return RedirectResponse(url="/persons", status_code=303)
    content = await file.read()
    if not content or len(content) > 5 * 1024 * 1024:
        return RedirectResponse(url=f"/persons/{person_id}/edit?error=image", status_code=303)
    ext = detect_image_extension(content)
    if ext is None:
        return RedirectResponse(url=f"/persons/{person_id}/edit?error=image", status_code=303)
    dest_dir = os.path.join("app", "static", "uploads", "faces")
    os.makedirs(dest_dir, exist_ok=True)
    filename = f"face_{uuid4().hex}{ext}"
    with open(os.path.join(dest_dir, filename), "wb") as f:
        f.write(content)
    person.face_image_path = f"uploads/faces/{filename}"
    db.add(person)
    await db.flush()
    await audit_service.log(
        db, current_user.username, "PERSON_FACE_UPLOAD", "person", str(person_id),
        filename, request.client.host if request.client else None,
    )
    await db.commit()
    return RedirectResponse(url=f"/persons/{person_id}/edit", status_code=303)


@router.get("/access-groups", response_class=HTMLResponse)
async def access_groups_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    rows = await access_group_service.list_groups(db)
    devices = await device_service.get_devices(db)
    return templates.TemplateResponse(request, "access_groups/list.html", {
        "user_role": current_user.role,
        "groups": rows,
        "devices": [device_service.serialize_device(d) for d in devices],
    })


def _group_devices_by_area(serialized_devices: list[dict]) -> tuple[list[str], list[dict]]:
    from app.services.factory_catalog import AREA_NAMES

    buckets: dict[str, list[dict]] = {}
    for d in serialized_devices:
        area = (d.get("area_name") or "").strip() or "Chưa phân khu vực"
        buckets.setdefault(area, []).append(d)
    order = [a for a in AREA_NAMES if a in buckets]
    for a in sorted(buckets.keys()):
        if a not in order:
            order.append(a)
    grouped = [{"area_name": a, "devices": buckets[a]} for a in order]
    return order, grouped


@router.get("/access-groups/new", response_class=HTMLResponse)
async def access_group_new_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_admin_page(current_user)
    devices = await device_service.get_devices(db)
    serialized = [device_service.serialize_device(d) for d in devices]
    areas, devices_by_area = _group_devices_by_area(serialized)
    await folder_service.ensure_default_folder(db)
    folders = folder_service.flatten_tree((await folder_service.get_tree(db))["tree"])
    folder_map = {f["id"]: f["name"] for f in folders}
    persons = await person_service.list_persons(db, page=1, per_page=2000, sort_by="employee_no", sort_dir="asc")
    serialized_persons = [
        {
            "id": p.id,
            "employee_no": p.employee_no,
            "full_name": p.full_name,
            "folder_id": p.folder_id,
            "folder_name": folder_map.get(p.folder_id, ""),
            "status": p.status,
            "card_count": len(p.cards or []),
        }
        for p in persons["items"]
    ]
    return templates.TemplateResponse(request, "access_groups/form.html", {
        "user_role": current_user.role,
        "group": None,
        "devices": serialized,
        "areas": areas,
        "devices_by_area": devices_by_area,
        "folders": folders,
        "persons": serialized_persons,
        "form_mode": "new",
    })


@router.get("/access-groups/{group_id}/edit", response_class=HTMLResponse)
async def access_group_edit_page(
    request: Request,
    group_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_admin_page(current_user)
    details = await access_group_service.get_group_details(db, group_id)
    if details is None:
        return RedirectResponse(url="/access-groups", status_code=303)
    group = details["group"]
    devices = await device_service.get_devices(db)
    serialized = [device_service.serialize_device(d) for d in devices]
    areas, devices_by_area = _group_devices_by_area(serialized)
    await folder_service.ensure_default_folder(db)
    folders = folder_service.flatten_tree((await folder_service.get_tree(db))["tree"])
    folder_map = {f["id"]: f["name"] for f in folders}
    all_persons = await person_service.list_persons(db, page=1, per_page=2000, sort_by="employee_no", sort_dir="asc")
    serialized_persons = [
        {
            "id": p.id,
            "employee_no": p.employee_no,
            "full_name": p.full_name,
            "folder_id": p.folder_id,
            "folder_name": folder_map.get(p.folder_id, ""),
            "status": p.status,
            "card_count": len(p.cards or []),
        }
        for p in all_persons["items"]
    ]
    member_ids = {p.id for p in details["members"]}
    payload = {
        "id": group.id,
        "name": group.name,
        "description": group.description,
        "is_active": group.is_active,
        "plan_template_no": group.plan_template_no,
        "member_match_mode": access_group_service.resolve_member_match_mode(group),
        "last_applied_at": group.last_applied_at.isoformat() if group.last_applied_at else None,
        "last_apply_status": group.last_apply_status,
        "last_apply_message": group.last_apply_message,
        "doors": [{"device_id": d.device_id, "door_no": d.door_no} for d in details["doors"]],
        "members": [{"id": p.id, "employee_no": p.employee_no, "full_name": p.full_name} for p in details["members"]],
        "member_ids": sorted(member_ids),
    }
    return templates.TemplateResponse(request, "access_groups/form.html", {
        "user_role": current_user.role,
        "group": payload,
        "devices": serialized,
        "areas": areas,
        "devices_by_area": devices_by_area,
        "folders": folders,
        "persons": serialized_persons,
        "form_mode": "edit",
    })


@router.post("/access-groups/{group_id}/remove", dependencies=[Depends(require_csrf)])
async def access_group_remove_page(
    request: Request,
    group_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_admin_page(current_user)
    details = await access_group_service.get_group_details(db, group_id)
    if details is not None:
        name = details["group"].name
        await access_group_service.delete_group(db, group_id)
        await audit_service.log(
            db, current_user.username, "GROUP_DELETE", "access_group", str(group_id),
            name, request.client.host if request.client else None,
        )
        await db.commit()
    return RedirectResponse(url="/access-groups", status_code=303)


@router.get("/devices", response_class=HTMLResponse)
async def devices_page(
    request: Request,
    area: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    devices = await device_service.get_devices(db)
    serialized = [device_service.serialize_device(d) for d in devices]
    areas, devices_by_area = _group_devices_by_area(serialized)
    selected_area = (area or "").strip()
    if selected_area:
        devices_by_area = [g for g in devices_by_area if g["area_name"] == selected_area]
    stats = await device_service.get_device_count(db)
    return templates.TemplateResponse(request, "devices/list.html", {
        "user_role": current_user.role,
        "devices": serialized,
        "areas": areas,
        "selected_area": selected_area,
        "devices_by_area": devices_by_area,
        "stats": stats,
    })


@router.get("/devices/new", response_class=HTMLResponse)
async def device_new_page(
    request: Request,
    current_user: User = Depends(get_current_user_from_cookie),
):
    from app.services.factory_catalog import AREA_NAMES

    _require_admin_page(current_user)
    return templates.TemplateResponse(request, "devices/form.html", {
        "user_role": current_user.role,
        "device": None,
        "area_options": AREA_NAMES,
        "form_mode": "new",
    })


@router.get("/devices/{device_id}/edit", response_class=HTMLResponse)
async def device_edit_page(
    request: Request,
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    from app.services.factory_catalog import AREA_NAMES

    _require_admin_page(current_user)
    device = await device_service.get_device(db, device_id)
    if device is None:
        return RedirectResponse(url="/devices", status_code=303)
    return templates.TemplateResponse(request, "devices/form.html", {
        "user_role": current_user.role,
        "device": device_service.serialize_device(device),
        "area_options": AREA_NAMES,
        "form_mode": "edit",
    })


@router.get("/devices/{device_id}/users", response_class=HTMLResponse)
async def device_users_page(
    request: Request,
    device_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    device = await device_service.get_device(db, device_id)
    if device is None:
        return RedirectResponse(url="/devices", status_code=303)
    return templates.TemplateResponse(request, "devices/users.html", {
        "user_role": current_user.role,
        "device": device_service.serialize_device(device),
        "can_write": current_user.role in ("ADMIN", "HR"),
    })


@router.get("/events", response_class=HTMLResponse)
async def events_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    devices = await device_service.get_devices(db)
    return templates.TemplateResponse(request, "events/index.html", {
        "user_role": current_user.role,
        "devices": [device_service.serialize_device(d) for d in devices],
    })


@router.get("/doors", response_class=HTMLResponse)
async def doors_page(
    request: Request,
    area: str | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    devices = await device_service.get_devices(db)
    serialized = [device_service.serialize_device(d) for d in devices]
    areas, devices_by_area = _group_devices_by_area(serialized)
    selected_area = (area or "").strip()
    if selected_area:
        devices_by_area = [g for g in devices_by_area if g["area_name"] == selected_area]
    return templates.TemplateResponse(request, "doors/index.html", {
        "user_role": current_user.role,
        "devices": serialized,
        "areas": areas,
        "selected_area": selected_area,
        "devices_by_area": devices_by_area,
    })


@router.get("/backup", response_class=HTMLResponse)
async def backup_page(
    request: Request,
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_admin_page(current_user)
    return templates.TemplateResponse(request, "backup/index.html", {
        "user_role": current_user.role,
    })


@router.get("/api-integration", response_class=HTMLResponse)
async def api_integration_page(
    request: Request,
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_admin_page(current_user)
    from app.api.v1.integrations import detect_lan_ips

    lan_ips = detect_lan_ips()
    primary_ip = lan_ips[0] if lan_ips else "127.0.0.1"
    port = request.url.port or 8000
    return templates.TemplateResponse(request, "integrations/index.html", {
        "user_role": current_user.role,
        "primary_lan_ip": primary_ip,
        "lan_ips": lan_ips,
        "port": port,
        "lan_url": f"http://{primary_ip}:{port}",
    })


@router.get("/audit-logs", response_class=HTMLResponse)
async def audit_logs_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    _require_admin_page(current_user)
    logs = await get_logs(db)
    return templates.TemplateResponse(request, "audit_logs/list.html", {"user_role": current_user.role, "logs": logs})


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, current_user: User = Depends(get_current_user_from_cookie)):
    return templates.TemplateResponse(request, "settings/index.html", {"user_role": current_user.role})


@router.get("/sql-server", response_class=HTMLResponse)
async def sql_server_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    from app.services import sql_server_service

    stats = await device_service.get_device_count(db)
    device_count = stats.get("active") or stats.get("total") or 0
    cfg = await sql_server_service.get_or_create_config(db)
    await db.commit()
    sch = cfg.schema_name or "dbo"
    tbl = cfg.table_name or settings.sql_server_default_table or "access_events_log"
    full_tbl = f"{cfg.database}.{sch}.{tbl}" if cfg.database else f"{sch}.{tbl}"
    target_label = f"{cfg.host} / {full_tbl}" if cfg.host else full_tbl
    return templates.TemplateResponse(request, "sql_server/index.html", {
        "user_role": current_user.role,
        "device_count": device_count,
        "sql_target_label": target_label,
        "default_table_name": tbl,
        "default_schema_table": f"{sch}.{tbl}",
        "default_full_table": full_tbl,
    })


@router.get("/health", response_class=HTMLResponse)
async def health_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user_from_cookie),
):
    devices = await device_service.get_devices(db)
    stats = await device_service.get_device_count(db)
    return templates.TemplateResponse(request, "health/index.html", {
        "user_role": current_user.role,
        "devices": [device_service.serialize_device(d) for d in devices],
        "stats": stats,
    })

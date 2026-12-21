from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.deps import require_role
from app.models.user import User
from app.services import device_service
from app.services.settings_service import (
    export_settings,
    get_all_category_defs,
    get_settings,
    import_settings,
    test_database_connection,
    update_settings,
)

router = APIRouter(prefix="/api/v1/settings", tags=["Settings"])


@router.get("/categories")
async def list_categories(
    current_user: User = Depends(require_role("ADMIN")),
):
    defs = get_all_category_defs()
    return [
        {"key": k, "label": v["label"], "fields": list(v["fields"].keys())}
        for k, v in defs.items()
    ]


@router.get("/definitions")
async def get_field_definitions(
    current_user: User = Depends(require_role("ADMIN")),
):
    return get_all_category_defs()


@router.get("/{category}")
async def read_settings(
    category: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    cat_def = get_all_category_defs().get(category)
    if cat_def is None:
        raise HTTPException(status_code=404, detail=f"Unknown settings category: {category}")
    values = await get_settings(db, category)
    if values is None:
        raise HTTPException(status_code=404, detail="Settings not found")
    return {"category": category, "settings": values}


@router.put("/{category}", dependencies=[Depends(require_csrf)])
async def write_settings(
    category: str,
    body: dict,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    cat_def = get_all_category_defs().get(category)
    if cat_def is None:
        raise HTTPException(status_code=404, detail=f"Unknown settings category: {category}")
    try:
        result = await update_settings(db, category, body)
        return {"status": "ok", "category": category, "settings": result}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/export", dependencies=[Depends(require_csrf)])
async def export_settings_json(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    raw = await export_settings(db)
    return {"settings": raw}


@router.post("/import", dependencies=[Depends(require_csrf)])
async def import_settings_json(
    body: dict,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    raw = body.get("settings", "")
    if not raw:
        raise HTTPException(status_code=400, detail="No settings data provided")
    try:
        count = await import_settings(db, raw)
        return {"status": "ok", "categories_updated": count}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/test/database", dependencies=[Depends(require_csrf)])
async def test_database(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    return await test_database_connection(db)


@router.get("/health/all")
async def system_health(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("ADMIN")),
):
    db_result = await test_database_connection(db)
    dev_stats = await device_service.get_device_count(db)
    return {
        "database": db_result,
        "devices": {
            "status": "ok" if dev_stats["total"] == 0 or dev_stats["online"] > 0 else "warning",
            **dev_stats,
        },
        "dashboard": {"status": "ok", "message": "Dashboard operational"},
    }

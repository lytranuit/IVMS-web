import json

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.system_settings import SystemSettings

_CATEGORIES = {
    "system": {
        "label": "Network",
        "fields": {
            "deployment_mode": {"type": "select", "label": "Deployment Mode", "options": ["localhost", "lan", "custom_domain"], "default": "localhost"},
            "server_host": {"type": "text", "label": "Server Host", "default": "0.0.0.0"},
            "server_port": {"type": "number", "label": "Server Port", "default": 8000},
            "custom_domain": {"type": "text", "label": "Custom Domain", "default": ""},
            "setup_completed": {"type": "bool", "label": "Setup Completed", "default": False},
            "secret_key": {"type": "password", "label": "Secret Key", "default": "", "sensitive": True},
        },
    },
    "device": {
        "label": "Polling",
        "fields": {
            "polling_interval": {"type": "number", "label": "Polling Interval (seconds)", "default": 60},
            "heartbeat_interval": {"type": "number", "label": "Heartbeat Interval (seconds)", "default": 60},
        },
    },
}

_SENSITIVE_KEYS = {"secret_key"}
_MASK = "********"


def get_category_def(category: str) -> dict | None:
    return _CATEGORIES.get(category)


def get_all_category_defs() -> dict:
    return _CATEGORIES


def _strip_sensitive(settings_dict: dict, category: str) -> dict:
    cat_def = _CATEGORIES.get(category, {})
    result = dict(settings_dict)
    for key, field in cat_def.get("fields", {}).items():
        if field.get("sensitive") and key in result:
            result[key] = _MASK if result[key] else ""
    return result


def _merge_defaults(category: str, overrides: dict) -> dict:
    cat_def = _CATEGORIES.get(category, {})
    result = {}
    for key, field in cat_def.get("fields", {}).items():
        default = field.get("default")
        is_sensitive = field.get("sensitive", False)
        value = overrides.get(key, default)
        if is_sensitive and not value:
            result[key] = ""
        else:
            result[key] = value
    return result


async def get_settings(db: AsyncSession, category: str, strip_sensitive: bool = True) -> dict | None:
    cat_def = _CATEGORIES.get(category)
    if cat_def is None:
        return None

    result = await db.execute(
        select(SystemSettings).where(SystemSettings.category == category)
    )
    row = result.scalar_one_or_none()
    if row is None:
        values = {k: f["default"] for k, f in cat_def["fields"].items()}
    else:
        values = _merge_defaults(category, dict(row.settings))

    if strip_sensitive:
        return _strip_sensitive(values, category)
    return values


async def get_all_settings(db: AsyncSession) -> dict:
    result = await db.execute(select(SystemSettings))
    rows = result.scalars().all()
    stored = {r.category: r.settings for r in rows}
    output = {}
    for cat in _CATEGORIES:
        if cat in stored:
            output[cat] = _merge_defaults(cat, stored[cat])
        else:
            cat_def = _CATEGORIES[cat]
            output[cat] = {k: f["default"] for k, f in cat_def["fields"].items()}
        output[cat] = _strip_sensitive(output[cat], cat)
    return output


async def update_settings(db: AsyncSession, category: str, data: dict) -> dict:
    cat_def = _CATEGORIES.get(category)
    if cat_def is None:
        raise ValueError(f"Unknown category: {category}")

    field_defs = cat_def.get("fields", {})
    for key in data:
        if key not in field_defs:
            raise ValueError(f"Unknown setting: {key}")

    result = await db.execute(
        select(SystemSettings).where(SystemSettings.category == category)
    )
    row = result.scalar_one_or_none()

    if row is None:
        merged = _merge_defaults(category, data)
        row = SystemSettings(category=category, settings=merged)
        db.add(row)
    else:
        current = _merge_defaults(category, dict(row.settings))
        for key, value in data.items():
            field_def = field_defs.get(key, {})
            if field_def.get("sensitive") and not value:
                continue
            current[key] = value
        row.settings = current

    await db.commit()
    await db.refresh(row)
    return _strip_sensitive(row.settings, category)


async def export_settings(db: AsyncSession) -> str:
    all_settings = await get_all_settings(db)
    safe = {}
    for cat, values in all_settings.items():
        safe[cat] = {}
        field_defs = _CATEGORIES.get(cat, {}).get("fields", {})
        for key, value in values.items():
            if key.startswith("_"):
                continue
            if key in _SENSITIVE_KEYS or (key in field_defs and field_defs[key].get("sensitive")):
                safe[cat][key] = ""
            else:
                safe[cat][key] = value
    return json.dumps(safe, indent=2, ensure_ascii=False, default=str)


async def import_settings(db: AsyncSession, raw: str) -> int:
    data = json.loads(raw)
    count = 0
    for cat, values in data.items():
        if cat not in _CATEGORIES or not isinstance(values, dict):
            continue
        safe_values = {}
        field_defs = _CATEGORIES[cat].get("fields", {})
        for key, value in values.items():
            if key in field_defs and not key.startswith("_"):
                safe_values[key] = value
        if safe_values:
            await update_settings(db, cat, safe_values)
            count += 1
    await db.commit()
    return count


async def test_database_connection(db: AsyncSession) -> dict:
    try:
        await db.execute(text("SELECT 1"))
        return {"status": "ok", "message": "Database connection successful"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

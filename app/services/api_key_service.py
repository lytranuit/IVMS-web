import hashlib
import secrets
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_key import ApiKey

API_KEY_PREFIX = "hik_"
ALLOWED_ROLES = ("ADMIN", "HR", "VIEWER")


def generate_raw_key() -> str:
    return f"{API_KEY_PREFIX}{secrets.token_urlsafe(32)}"


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def serialize_api_key(key: ApiKey) -> dict:
    return {
        "id": key.id,
        "name": key.name,
        "key_prefix": key.key_prefix,
        "role": key.role,
        "is_active": key.is_active,
        "last_used_at": key.last_used_at.isoformat() if key.last_used_at else None,
        "created_at": key.created_at.isoformat() if key.created_at else None,
    }


async def list_api_keys(db: AsyncSession) -> list[ApiKey]:
    result = await db.execute(select(ApiKey).order_by(ApiKey.id.desc()))
    return list(result.scalars().all())


async def create_api_key(db: AsyncSession, name: str, role: str = "ADMIN") -> tuple[ApiKey, str]:
    clean_name = (name or "").strip()[:120]
    if not clean_name:
        raise ValueError("Tên API Key là bắt buộc")
    clean_role = (role or "ADMIN").strip().upper()
    if clean_role not in ALLOWED_ROLES:
        raise ValueError(f"Role không hợp lệ. Chọn một trong: {', '.join(ALLOWED_ROLES)}")

    raw_key = generate_raw_key()
    key_obj = ApiKey(
        name=clean_name,
        key_prefix=raw_key[:14] + "...",
        key_hash=hash_api_key(raw_key),
        role=clean_role,
        is_active=True,
    )
    db.add(key_obj)
    await db.flush()
    await db.refresh(key_obj)
    return key_obj, raw_key


async def verify_api_key(db: AsyncSession, raw_key: str) -> ApiKey | None:
    clean = (raw_key or "").strip()
    if not clean:
        return None
    digest = hash_api_key(clean)
    result = await db.execute(select(ApiKey).where(ApiKey.key_hash == digest))
    key_obj = result.scalar_one_or_none()
    if key_obj is None or not key_obj.is_active:
        return None
    key_obj.last_used_at = datetime.now(timezone.utc)
    await db.flush()
    return key_obj


async def toggle_api_key(db: AsyncSession, key_id: int) -> ApiKey | None:
    key_obj = await db.get(ApiKey, key_id)
    if key_obj is None:
        return None
    key_obj.is_active = not bool(key_obj.is_active)
    await db.flush()
    await db.refresh(key_obj)
    return key_obj


async def delete_api_key(db: AsyncSession, key_id: int) -> bool:
    key_obj = await db.get(ApiKey, key_id)
    if key_obj is None:
        return False
    await db.delete(key_obj)
    await db.flush()
    return True

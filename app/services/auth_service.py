from sqlalchemy import select, update
from starlette.concurrency import run_in_threadpool
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import create_access_token, hash_password, password_version, pwd_context, verify_password
from app.models.user import User


async def authenticate(db: AsyncSession, username: str, password: str) -> dict | None:
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if user is None or not verify_password(password, user.password_hash):
        return None
    if not user.is_active:
        return None
    token = create_access_token({
        "sub": user.username, "role": user.role, "pwd": password_version(user.password_hash),
    })
    return {"access_token": token, "token_type": "bearer", "role": user.role}


async def change_password(db: AsyncSession, user: User, new: str) -> bool:
    # Pre-hashing avoids bcrypt's 72-byte truncation for Unicode passphrases.
    hashed = await run_in_threadpool(pwd_context.handler("bcrypt_sha256").hash, new)
    result = await db.execute(
        update(User).where(
            User.id == user.id, User.role == "ADMIN", User.is_active.is_(True),
            User.password_hash == user.password_hash,
        ).values(password_hash=hashed)
    )
    return result.rowcount == 1


async def bootstrap_admin(db: AsyncSession) -> User | None:
    if not settings.bootstrap_admin_password:
        return None
    result = await db.execute(select(User).where(User.username == "admin"))
    if result.scalar_one_or_none() is not None:
        return None
    admin = User(
        username="admin",
        password_hash=hash_password(settings.bootstrap_admin_password),
        role="ADMIN",
        is_active=True,
    )
    db.add(admin)
    await db.flush()
    await db.refresh(admin)
    await db.commit()
    return admin

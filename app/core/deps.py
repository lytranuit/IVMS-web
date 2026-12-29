from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import decode_access_token, password_version, pwd_context
from app.models.user import User
from app.services import api_key_service


def extract_api_key(request: Request) -> str | None:
    """Return raw API key from X-API-Key header or Authorization: Bearer hik_..."""
    header_key = request.headers.get("X-API-Key") or request.headers.get("x-api-key")
    if header_key and header_key.strip():
        return header_key.strip()
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:].strip()
        if token.startswith(api_key_service.API_KEY_PREFIX):
            return token
    return None


async def _resolve_user(token: str | None, db: AsyncSession) -> User:
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    payload = decode_access_token(token)
    if payload is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    username = payload.get("sub")
    if username is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token payload")
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    # Pre-upgrade JWTs are valid only until the first password change.
    version = payload.get("pwd")
    if version != password_version(user.password_hash) and not (
        version is None and pwd_context.identify(user.password_hash) == "bcrypt"
    ):
        raise HTTPException(status_code=401, detail="Phiên đã hết hạn. Vui lòng đăng nhập lại.")
    return user


async def get_current_user(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> User:
    raw_api_key = extract_api_key(request)
    if raw_api_key is not None:
        key_obj = await api_key_service.verify_api_key(db, raw_api_key)
        if key_obj is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API key",
            )
        request.state.api_key = key_obj
        return User(
            id=0,
            username=f"apikey:{key_obj.name}",
            password_hash="",
            role=key_obj.role,
            is_active=True,
        )
    auth = request.headers.get("Authorization", "")
    token = None
    if auth.startswith("Bearer "):
        token = auth[7:]
    if not token:
        token = request.cookies.get("access_token")
    return await _resolve_user(token, db)


async def get_current_user_from_cookie(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> User:
    token = request.cookies.get("access_token")
    return await _resolve_user(token, db)


def require_role(*roles: str):
    async def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return current_user
    return role_checker

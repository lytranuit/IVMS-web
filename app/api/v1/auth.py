from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import login_rate_limiter
from app.schemas.auth import LoginRequest, TokenResponse
from app.services import auth_service, audit_service

router = APIRouter(prefix="/api/v1/auth", tags=["Auth"])


@router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    limited, retry_after = login_rate_limiter.is_limited(client_ip)
    if limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    result = await auth_service.authenticate(db, body.username, body.password)
    if result is None:
        login_rate_limiter.record_failure(client_ip)
        await audit_service.log(
            db, body.username, "LOGIN_FAILED", "auth", None,
            "Invalid credentials", ip_address=client_ip,
        )
        await db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    login_rate_limiter.reset_key(client_ip)
    await audit_service.log(
        db, body.username, "LOGIN_SUCCESS", "auth", None, ip_address=client_ip,
    )
    await db.commit()
    return result

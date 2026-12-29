import hmac
import secrets
import logging

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse, Response

from app.core.config import settings

logger = logging.getLogger("hik-access")


def generate_csrf_token() -> str:
    return secrets.token_hex(32)


def set_csrf_cookie(response: Response, token: str, secure: bool = False):
    response.set_cookie(
        key="csrf_token",
        value=token,
        httponly=False,
        samesite="lax",
        secure=secure,
        max_age=28800,
    )


async def csrf_middleware(request: Request, call_next):
    response = await call_next(request)
    if request.method == "GET" and not request.url.path.startswith("/api/"):
        if not request.cookies.get("csrf_token"):
            token = generate_csrf_token()
            is_https = (request.headers.get("x-forwarded-proto") or request.url.scheme) == "https"
            set_csrf_cookie(response, token, secure=bool(settings.cookie_secure or is_https))
    return response


async def require_csrf(request: Request) -> None:
    """Enforce double-submit CSRF token for cookie-authenticated state-changing requests.

    Stateless Bearer-token and X-API-Key requests are exempt; browser cookie sessions must send
    X-CSRF-Token matching the csrf_token cookie.
    """
    if request.headers.get("X-API-Key") or request.headers.get("x-api-key"):
        return
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return
    if not request.cookies.get("access_token"):
        return
    require_cookie_csrf(request)


def require_cookie_csrf(request: Request) -> None:
    cookie_token = request.cookies.get("csrf_token") or ""
    header_token = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token") or ""
    if not cookie_token or not hmac.compare_digest(cookie_token.encode(), header_token.encode()):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token",
        )

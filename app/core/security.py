import base64
import hashlib
import hmac
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet, InvalidToken
from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings

pwd_context = CryptContext(schemes=["bcrypt", "bcrypt_sha256"], deprecated="auto")

ENC_PREFIX = "enc:"


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)


def password_version(hashed: str) -> str:
    return hmac.new(settings.secret_key.encode(), b"session:" + hashed.encode(), hashlib.sha256).hexdigest()


def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.access_token_expire_minutes
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
    except JWTError:
        return None


def _build_fernet(key_material: str) -> Fernet:
    raw = (key_material or "").strip()
    if raw:
        try:
            # Accept a pre-generated valid Fernet key directly
            return Fernet(raw.encode("ascii"))
        except Exception:
            pass
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _get_primary_fernet() -> Fernet:
    material = (settings.encryption_key or "").strip() or settings.secret_key
    return _build_fernet(material)


def _get_fallback_fernet() -> Fernet | None:
    if (settings.encryption_key or "").strip():
        return _build_fernet(settings.secret_key)
    return None


def is_encrypted_secret(value: str | None) -> bool:
    return bool(value and isinstance(value, str) and value.startswith(ENC_PREFIX))


def encrypt_secret(plain: str | None) -> str:
    """Encrypt a plaintext secret at rest with Fernet and mark it with the `enc:` prefix."""
    if not plain:
        return ""
    if plain.startswith(ENC_PREFIX):
        # Already encrypted with our prefix; avoid double-encryption
        return plain
    token = _get_primary_fernet().encrypt(plain.encode("utf-8")).decode("ascii")
    return f"{ENC_PREFIX}{token}"


def decrypt_secret(value: str | None) -> str:
    """Decrypt a secret stored with `enc:` prefix, legacy raw Fernet token, or legacy plaintext.

    - `enc:<fernet>`: decrypts using primary (or fallback SECRET_KEY) Fernet key.
    - `gAAAAA...` (legacy unprefixed Fernet token): attempts Fernet decryption; returns empty on failure.
    - Plaintext (legacy unmigrated device passwords): returned as-is so live connections keep working
      before startup migration completes.
    """
    if not value:
        return ""
    if value.startswith(ENC_PREFIX):
        token = value[len(ENC_PREFIX):].encode("ascii")
        try:
            return _get_primary_fernet().decrypt(token).decode("utf-8")
        except (InvalidToken, Exception):
            fb = _get_fallback_fernet()
            if fb is not None:
                try:
                    return fb.decrypt(token).decode("utf-8")
                except (InvalidToken, Exception):
                    pass
            return ""
    if value.startswith("gAAAAA") and len(value) >= 60:
        token = value.encode("ascii")
        try:
            return _get_primary_fernet().decrypt(token).decode("utf-8")
        except (InvalidToken, Exception):
            fb = _get_fallback_fernet()
            if fb is not None:
                try:
                    return fb.decrypt(token).decode("utf-8")
                except (InvalidToken, Exception):
                    pass
            return ""
    # Legacy plaintext value
    return value


def verify_webhook_signature(payload: bytes, signature_header: str | None) -> bool:
    if not settings.device_secret:
        return True
    if not signature_header:
        # Device uses httpAuthenticationMethod=none — skip HMAC check
        return True
    expected = hmac.new(settings.device_secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def detect_image_extension(content: bytes) -> str | None:
    """Inspect magic bytes and return a safe image extension (`.jpg`, `.png`, `.webp`) or None."""
    if not content or len(content) < 12:
        return None
    if content.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if content[:4] == b"RIFF" and content[8:12] == b"WEBP":
        return ".webp"
    return None


class LoginRateLimiter:
    """In-memory sliding-window brute-force limiter keyed by client IP."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._attempts: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, bucket: deque[float], now: float, window: float) -> None:
        cutoff = now - window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def is_limited(self, key: str) -> tuple[bool, int]:
        max_attempts = max(1, int(getattr(settings, "login_rate_limit_max_attempts", 10) or 10))
        window = max(1, int(getattr(settings, "login_rate_limit_window_seconds", 300) or 300))
        now = time.monotonic()
        with self._lock:
            bucket = self._attempts[key]
            self._prune(bucket, now, window)
            if len(bucket) >= max_attempts:
                retry_after = max(1, int(window - (now - bucket[0])))
                return True, retry_after
            return False, 0

    def record_failure(self, key: str) -> None:
        window = max(1, int(getattr(settings, "login_rate_limit_window_seconds", 300) or 300))
        now = time.monotonic()
        with self._lock:
            bucket = self._attempts[key]
            self._prune(bucket, now, window)
            bucket.append(now)

    def reset_key(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._attempts.clear()


login_rate_limiter = LoginRateLimiter()

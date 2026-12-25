"""Centralized per-device HTTP Keep-Alive pool, shared runtime cache, and priority concurrency gate.

Designed specifically for embedded Hikvision Access Controllers (DS-K2604T / DS-K2600 series
running uIP/0.9 with a tiny static TCP socket table and slow blocking flash scans):
- Reuses a single persistent HTTP/1.1 Keep-Alive connection per (scheme, host, port), eliminating
  TIME_WAIT exhaustion and TCP SYN floods.
- Shares DigestAuth nonce state and endpoint capability caches across adapter instances so normal
  polls require 1 HTTP round-trip on an existing TCP socket instead of 4 HTTP calls & 3 TCP handshakes.
- Serializes all non-stream ISAPI calls per (host, port) with 2-level priority so interactive user
  operations and Apply jobs preempt background polling and never contend with each other.
- Tracks per-device liveness (last successful response / AlertStream activity) and consecutive
  failure counts to eliminate false Online/Offline flapping.
"""

from __future__ import annotations

import asyncio
import hashlib
import heapq
import logging
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger("hik-access")

# Pool limits tuned for Hikvision uIP/0.9 embedded HTTP server (typically 4-8 concurrent sockets max)
DEVICE_MAX_CONNECTIONS = 2
DEVICE_MAX_KEEPALIVE_CONNECTIONS = 1
DEVICE_KEEPALIVE_EXPIRY_SECONDS = 45.0

# Max idle lifetime (seconds) for cached DigestAuth on non-uIP/0.9 devices so a 300s-idle
# reconcile poll never sends a preemptive expired Authorization: Digest header.
DIGEST_AUTH_IDLE_MAX_SECONDS = 50.0

# Hardware families (e.g. DS-K1A802AMF-B running GoAhead `Server: webs` V1.4.0) that evict
# older Digest nonces quickly and IMMEDIATELY trigger 30-minute hardware lockout
# (`lockStatus=lock, unlockTime=1800, retryLoginTime=0`) on a SINGLE preemptive stale nonce.
# For these devices we NEVER reuse cached DigestAuth / Authorization headers across requests;
# every request performs a clean RFC 2617 unauthenticated challenge -> fresh Digest -> 200 OK
# on the pooled Keep-Alive TCP socket.
NO_PREEMPTIVE_DIGEST_MODEL_PREFIXES: tuple[str, ...] = ("DS-K1A802",)

# Safe cooldown schedule (seconds) for credentials that previously authenticated HTTP 200 OK.
# Only 1 single read-only probe is permitted per cooldown window (6m -> 10m -> 15m), so it can
# NEVER hit Hikvision's 5-consecutive-failures 30-minute lockout while still self-healing after
# transient GoAhead webs session/nonce glitches or external hardware unlocks.
VERIFIED_AUTH_COOLDOWN_SCHEDULE: tuple[float, ...] = (360.0, 600.0, 900.0)
MAX_AUTH_COOLDOWN_SECONDS = 2100.0
MIN_HARDWARE_UNLOCK_COOLDOWN_SECONDS = 60.0

# Shared capability cache TTL (30 minutes)
CAPS_CACHE_TTL_SECONDS = 1800.0

# Priority levels for the per-device request gate (lower value = higher priority)
PRIORITY_INTERACTIVE = 0
PRIORITY_BACKGROUND = 1


def is_no_preemptive_digest_model(model: str | None) -> bool:
    """Return True for Hikvision models (e.g. DS-K1A802AMF-B) that lock on stale preemptive nonces."""
    m = (model or "").strip().upper()
    return bool(m and any(m.startswith(prefix) for prefix in NO_PREEMPTIVE_DIGEST_MODEL_PREFIXES))


def is_goahead_webs_server(server_header: str | None) -> bool:
    """Return True when HTTP response identifies GoAhead `Server: webs`."""
    return (server_header or "").strip().lower() == "webs"


def endpoint_key(host: str, port: int = 80, use_https: bool = False) -> tuple[str, str, int]:
    scheme = "https" if use_https else "http"
    return (scheme, (host or "").strip(), int(port or 80))


def host_port_key(host: str, port: int = 80) -> tuple[str, int]:
    return ((host or "").strip(), int(port or 80))


def credential_fingerprint(username: str, password: str) -> str:
    raw = f"{username or ''}\x00{password or ''}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:20]


@dataclass
class DeviceRuntimeState:
    """Shared in-memory runtime state for a single Hikvision endpoint."""

    cred_fp: str = ""
    verified_cred_fp: str = ""
    persisted_lock_recovery_fp: str = ""
    digest_auth: httpx.DigestAuth | None = None
    digest_auth_last_used_mono: float | None = None
    cached_challenge: dict[str, str] | None = None
    digest_nc: int = 0
    has_authenticated_ok: bool = False
    no_preemptive_digest: bool = False
    server_header: str = ""
    prefer_single_write: bool = False
    caps_cache: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    preferred_event_major: int | None = None
    acs_work_status_xml_only: bool = False
    last_success_mono: float | None = None
    last_failure_mono: float | None = None
    consecutive_failures: int = 0
    auth_cooldown_until_mono: float | None = None
    auth_cooldown_attempts: int = 0

    def ensure_credentials(self, username: str, password: str) -> None:
        fp = credential_fingerprint(username, password)
        if fp != self.cred_fp:
            self.cred_fp = fp
            self.verified_cred_fp = ""
            self.persisted_lock_recovery_fp = ""
            self.digest_auth = None
            self.digest_auth_last_used_mono = None
            self.cached_challenge = None
            self.digest_nc = 0
            self.has_authenticated_ok = False
            self.auth_cooldown_until_mono = None
            self.auth_cooldown_attempts = 0
            self.caps_cache.clear()
            self.preferred_event_major = None
            self.acs_work_status_xml_only = False

    def mark_server_fingerprint(
        self,
        *,
        model: str | None = None,
        server_header: str | None = None,
    ) -> bool:
        """Record detected model / HTTP Server header and disable preemptive Digest if GoAhead webs."""
        if server_header:
            self.server_header = server_header.strip()
        if is_no_preemptive_digest_model(model) or is_goahead_webs_server(server_header):
            self.no_preemptive_digest = True
            self.clear_auth_cache()
            return True
        return self.no_preemptive_digest

    def get_or_create_digest_auth(
        self,
        username: str,
        password: str,
        *,
        allow_cached: bool = True,
    ) -> httpx.DigestAuth:
        self.ensure_credentials(username, password)
        if not allow_cached or self.no_preemptive_digest:
            self.digest_auth = None
            self.digest_auth_last_used_mono = None
            self.cached_challenge = None
            self.digest_nc = 0
            return httpx.DigestAuth(username, password)
        now = time.monotonic()
        if (
            self.digest_auth is not None
            and self.digest_auth_last_used_mono is not None
            and (now - self.digest_auth_last_used_mono) > DIGEST_AUTH_IDLE_MAX_SECONDS
            and self.server_header.strip().lower() != "uip/0.9"
        ):
            self.digest_auth = None
            self.digest_auth_last_used_mono = None
        if self.digest_auth is None:
            self.digest_auth = httpx.DigestAuth(username, password)
        self.digest_auth_last_used_mono = now
        return self.digest_auth

    def clear_auth_cache(self) -> None:
        self.digest_auth = None
        self.digest_auth_last_used_mono = None
        self.cached_challenge = None
        self.digest_nc = 0

    def get_cached_cap(self, key: str, ttl_seconds: float = CAPS_CACHE_TTL_SECONDS) -> dict[str, Any] | None:
        entry = self.caps_cache.get(key)
        if entry is None:
            return None
        ts, payload = entry
        if (time.monotonic() - ts) > ttl_seconds:
            self.caps_cache.pop(key, None)
            return None
        return payload

    def set_cached_cap(self, key: str, payload: dict[str, Any]) -> None:
        self.caps_cache[key] = (time.monotonic(), payload)


class _PriorityDeviceGate:
    """Single-slot asyncio mutex per device with priority queueing (interactive > background)."""

    def __init__(self) -> None:
        self._locked: bool = False
        self._waiters: list[tuple[int, int, asyncio.Future[None]]] = []
        self._seq: int = 0
        self.in_flight: int = 0
        self.max_observed_concurrency: int = 0

    @property
    def locked(self) -> bool:
        return self._locked

    async def acquire(self, priority: int = PRIORITY_INTERACTIVE) -> None:
        if not self._locked and not self._waiters:
            self._locked = True
            self.in_flight += 1
            if self.in_flight > self.max_observed_concurrency:
                self.max_observed_concurrency = self.in_flight
            return

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[None] = loop.create_future()
        self._seq += 1
        heapq.heappush(self._waiters, (int(priority), self._seq, fut))
        try:
            await fut
        except BaseException:
            if fut.done() and not fut.cancelled():
                # Ownership was handed to us right before cancellation -> pass it along!
                self._handoff_or_unlock()
            raise
        self.in_flight += 1
        if self.in_flight > self.max_observed_concurrency:
            self.max_observed_concurrency = self.in_flight

    def release(self) -> None:
        self.in_flight = max(0, self.in_flight - 1)
        self._handoff_or_unlock()

    def _handoff_or_unlock(self) -> None:
        while self._waiters:
            _, _, fut = heapq.heappop(self._waiters)
            if not fut.done():
                fut.set_result(None)
                return
        self._locked = False


class DeviceConnectionManager:
    """Process-wide manager for persistent Hikvision HTTP clients, runtime caches, and gates."""

    def __init__(self) -> None:
        # Keyed by (id(loop), scheme, host, port) -> (loop_ref, AsyncClient)
        self._clients: dict[tuple[int, str, str, int], tuple[asyncio.AbstractEventLoop, httpx.AsyncClient]] = {}
        # Keyed by (scheme, host, port) -> DeviceRuntimeState
        self._states: dict[tuple[str, str, int], DeviceRuntimeState] = {}
        # Keyed by (id(loop), host, port) -> (loop_ref, _PriorityDeviceGate)
        self._gates: dict[tuple[int, str, int], tuple[asyncio.AbstractEventLoop, _PriorityDeviceGate]] = {}

    def _prune_closed_loops(self) -> None:
        for key in list(self._clients.keys()):
            loop, client = self._clients[key]
            if loop.is_closed() or client.is_closed:
                self._clients.pop(key, None)
        for key in list(self._gates.keys()):
            loop, _ = self._gates[key]
            if loop.is_closed():
                self._gates.pop(key, None)

    def get_state(self, host: str, port: int = 80, use_https: bool = False) -> DeviceRuntimeState:
        ek = endpoint_key(host, port, use_https)
        st = self._states.get(ek)
        if st is None:
            st = DeviceRuntimeState()
            self._states[ek] = st
        return st

    def get_http_client(
        self,
        host: str,
        port: int = 80,
        use_https: bool = False,
        default_timeout: float = 8.0,
    ) -> httpx.AsyncClient:
        """Return a persistent HTTP/1.1 Keep-Alive AsyncClient bound to the current event loop."""
        self._prune_closed_loops()
        loop = asyncio.get_running_loop()
        ek = endpoint_key(host, port, use_https)
        ck = (id(loop), ek[0], ek[1], ek[2])
        existing = self._clients.get(ck)
        if existing is not None:
            saved_loop, client = existing
            if saved_loop is loop and not client.is_closed:
                return client
            self._clients.pop(ck, None)

        limits = httpx.Limits(
            max_connections=DEVICE_MAX_CONNECTIONS,
            max_keepalive_connections=DEVICE_MAX_KEEPALIVE_CONNECTIONS,
            keepalive_expiry=DEVICE_KEEPALIVE_EXPIRY_SECONDS,
        )
        timeout = httpx.Timeout(
            connect=min(5.0, max(2.0, float(default_timeout))),
            read=max(8.0, float(default_timeout)),
            write=max(6.0, float(default_timeout)),
            pool=max(6.0, float(default_timeout)),
        )
        client = httpx.AsyncClient(
            verify=False,
            limits=limits,
            timeout=timeout,
            headers={"Connection": "keep-alive"},
        )
        self._clients[ck] = (loop, client)
        return client

    def get_active_client_count(self) -> int:
        self._prune_closed_loops()
        return sum(1 for _, (_, c) in self._clients.items() if not c.is_closed)

    async def close_endpoint_client(self, host: str, port: int = 80, use_https: bool = False) -> None:
        ek = endpoint_key(host, port, use_https)
        to_close: list[httpx.AsyncClient] = []
        for ck in list(self._clients.keys()):
            if ck[1:] == ek:
                loop, client = self._clients.pop(ck)
                if not loop.is_closed() and not client.is_closed:
                    to_close.append(client)
        if to_close:
            await asyncio.gather(*(c.aclose() for c in to_close), return_exceptions=True)

    async def close_all_clients(self) -> int:
        """Gracefully close all pooled AsyncClients (sending TCP FIN to every controller)."""
        current_loop: asyncio.AbstractEventLoop | None = None
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        to_close: list[httpx.AsyncClient] = []
        for ck in list(self._clients.keys()):
            loop, client = self._clients.pop(ck)
            if not client.is_closed and (current_loop is None or loop is current_loop) and not loop.is_closed():
                to_close.append(client)
        if to_close:
            try:
                await asyncio.wait_for(
                    asyncio.gather(*(c.aclose() for c in to_close), return_exceptions=True),
                    timeout=5.0,
                )
            except asyncio.TimeoutError:
                logger.warning("Timed out closing %d pooled Hikvision HTTP client(s)", len(to_close))
        return len(to_close)

    def _get_gate(self, host: str, port: int = 80) -> _PriorityDeviceGate:
        self._prune_closed_loops()
        loop = asyncio.get_running_loop()
        hp = host_port_key(host, port)
        gk = (id(loop), hp[0], hp[1])
        existing = self._gates.get(gk)
        if existing is not None and existing[0] is loop:
            return existing[1]
        gate = _PriorityDeviceGate()
        self._gates[gk] = (loop, gate)
        return gate

    @asynccontextmanager
    async def acquire_device_slot(
        self,
        host: str,
        port: int = 80,
        priority: int = PRIORITY_INTERACTIVE,
    ):
        """Serialize non-stream ISAPI calls to a single (host, port) with priority ordering."""
        if not (host or "").strip():
            yield
            return
        gate = self._get_gate(host, port)
        await gate.acquire(priority=priority)
        try:
            yield
        finally:
            gate.release()

    def is_device_slot_busy(self, host: str, port: int = 80) -> bool:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        hp = host_port_key(host, port)
        entry = self._gates.get((id(loop), hp[0], hp[1]))
        return bool(entry is not None and entry[0] is loop and entry[1].locked)

    def record_success(self, host: str, port: int = 80, use_https: bool = False) -> None:
        if not (host or "").strip():
            return
        st = self.get_state(host, port, use_https)
        st.last_success_mono = time.monotonic()
        st.consecutive_failures = 0

    def clear_auth_cache(self, host: str, port: int = 80, use_https: bool = False) -> None:
        """Purge cached DigestAuth nonce state for an endpoint (e.g. after AlertStream handshake)."""
        if not (host or "").strip():
            return
        ek = endpoint_key(host, port, use_https)
        st = self._states.get(ek)
        if st is not None:
            st.clear_auth_cache()

    def mark_authenticated(
        self,
        host: str,
        port: int = 80,
        use_https: bool = False,
        *,
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        """Record that the current credentials for this endpoint authenticated successfully."""
        if not (host or "").strip():
            return
        st = self.get_state(host, port, use_https)
        if username is not None or password is not None:
            st.ensure_credentials(username or "", password or "")
        st.has_authenticated_ok = True
        if st.cred_fp:
            st.verified_cred_fp = st.cred_fp
            st.persisted_lock_recovery_fp = ""
        st.auth_cooldown_until_mono = None
        st.auth_cooldown_attempts = 0

    def is_credentials_verified(
        self,
        host: str,
        port: int = 80,
        username: str = "",
        password: str = "",
        use_https: bool = False,
    ) -> bool:
        """Return True iff this exact (username, password) previously authenticated HTTP 200 OK."""
        if not (host or "").strip():
            return False
        ek = endpoint_key(host, port, use_https)
        st = self._states.get(ek)
        if st is None or not st.verified_cred_fp:
            return False
        return st.verified_cred_fp == credential_fingerprint(username, password)

    def record_auth_failure(
        self,
        host: str,
        port: int = 80,
        username: str = "",
        password: str = "",
        use_https: bool = False,
        *,
        unlock_seconds: int | None = None,
        allow_persisted_lock_recovery: bool = False,
    ) -> tuple[bool, float | None]:
        """Record a 401 failure and arm a long safe cooldown ONLY if credentials were verified OK before
        (or hardware explicitly reported lockStatus=lock on a previously-online device after restart).

        Returns (can_auto_recover, cooldown_seconds_or_None).
        Unverified/new wrong passwords NEVER arm auto-recovery cooldown (strict hard Circuit Breaker).
        """
        if not (host or "").strip():
            return False, None
        st = self.get_state(host, port, use_https)
        st.ensure_credentials(username, password)
        st.clear_auth_cache()
        st.has_authenticated_ok = False
        is_verified = bool(st.verified_cred_fp and st.verified_cred_fp == st.cred_fp)
        can_recover = is_verified or bool(allow_persisted_lock_recovery and unlock_seconds is not None and unlock_seconds > 0)
        if not can_recover:
            st.auth_cooldown_until_mono = None
            st.auth_cooldown_attempts = 0
            return False, None

        if not is_verified and allow_persisted_lock_recovery:
            st.persisted_lock_recovery_fp = st.cred_fp

        now = time.monotonic()
        # Avoid double-advancing cooldown if both AlertStream and Poller report the same 401 simultaneously
        if st.auth_cooldown_until_mono is not None and st.auth_cooldown_until_mono > now:
            return True, max(1.0, st.auth_cooldown_until_mono - now)

        if unlock_seconds is not None and unlock_seconds > 0:
            # Trust explicit hardware unlockTime (+15s safety margin, >=60s floor) so recovery
            # fires right after hardware unlock without waiting an unnecessary extra 10-15 minutes.
            cooldown = max(
                MIN_HARDWARE_UNLOCK_COOLDOWN_SECONDS,
                min(float(unlock_seconds) + 15.0, MAX_AUTH_COOLDOWN_SECONDS),
            )
        else:
            idx = min(st.auth_cooldown_attempts, len(VERIFIED_AUTH_COOLDOWN_SCHEDULE) - 1)
            cooldown = float(VERIFIED_AUTH_COOLDOWN_SCHEDULE[idx])
        st.auth_cooldown_until_mono = now + cooldown
        st.auth_cooldown_attempts += 1
        return True, cooldown

    def is_auth_cooldown_ready(
        self,
        host: str,
        port: int = 80,
        username: str = "",
        password: str = "",
        use_https: bool = False,
    ) -> bool:
        """Return True ONLY when verified (or persisted-lockout) credentials have waited out their safe cooldown."""
        if not (host or "").strip():
            return False
        ek = endpoint_key(host, port, use_https)
        st = self._states.get(ek)
        if st is None or st.auth_cooldown_until_mono is None:
            return False
        fp = credential_fingerprint(username, password)
        if fp != st.verified_cred_fp and fp != st.persisted_lock_recovery_fp:
            return False
        return time.monotonic() >= st.auth_cooldown_until_mono

    def clear_auth_cooldown(self, host: str, port: int = 80, use_https: bool = False) -> None:
        ek = endpoint_key(host, port, use_https)
        st = self._states.get(ek)
        if st is not None:
            st.auth_cooldown_until_mono = None
            st.auth_cooldown_attempts = 0

    def record_failure(self, host: str, port: int = 80, use_https: bool = False) -> int:
        if not (host or "").strip():
            return 1
        st = self.get_state(host, port, use_https)
        st.last_failure_mono = time.monotonic()
        st.consecutive_failures += 1
        return st.consecutive_failures

    def get_consecutive_failures(self, host: str, port: int = 80, use_https: bool = False) -> int:
        ek = endpoint_key(host, port, use_https)
        st = self._states.get(ek)
        return st.consecutive_failures if st is not None else 0

    def get_last_success_age(self, host: str, port: int = 80, use_https: bool = False) -> float | None:
        ek = endpoint_key(host, port, use_https)
        st = self._states.get(ek)
        if st is None or st.last_success_mono is None:
            return None
        return max(0.0, time.monotonic() - st.last_success_mono)

    def has_recent_activity(
        self,
        host: str,
        port: int = 80,
        max_age_seconds: float = 55.0,
        use_https: bool = False,
    ) -> bool:
        age = self.get_last_success_age(host, port, use_https=use_https)
        return age is not None and age <= float(max_age_seconds)

    def invalidate_device(self, host: str, port: int = 80, use_https: bool | None = None) -> None:
        clean_host = (host or "").strip()
        port_i = int(port or 80)
        schemes = ("https",) if use_https is True else (("http",) if use_https is False else ("http", "https"))
        for sch in schemes:
            self._states.pop((sch, clean_host, port_i), None)

    def reset_all(self) -> None:
        """Clear runtime states and gates (intended for tests)."""
        self._states.clear()
        self._gates.clear()


device_connection_manager = DeviceConnectionManager()


async def close_all_http_clients() -> int:
    return await device_connection_manager.close_all_clients()

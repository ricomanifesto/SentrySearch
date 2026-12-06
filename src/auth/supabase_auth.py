"""
Supabase Authentication Integration for FastAPI

Handles Bearer header parsing, JWT expiration guards, bounded token caching,
in-flight request coalescing, and user metadata extraction.
"""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
import logging
import math
import os
import threading
import time
from typing import Any, Dict, Optional
import weakref
from weakref import WeakKeyDictionary

from dotenv import load_dotenv
from fastapi import Header, HTTPException
from starlette.concurrency import run_in_threadpool
from supabase import Client, create_client

load_dotenv()

logger = logging.getLogger(__name__)

# Supabase client setup
supabase_url = os.getenv("NEXT_PUBLIC_SUPABASE_URL")
service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY")

supabase: Optional[Client]
if not supabase_url or not service_key:
    logger.warning(
        "Supabase authentication is disabled because required configuration is missing "
        "(url_configured=%s, service_key_configured=%s)",
        bool(supabase_url),
        bool(service_key),
    )
    supabase = None
else:
    supabase = create_client(supabase_url, service_key)

MAX_VERIFIED_TOKEN_CACHE_SIZE = 256
VERIFIED_TOKEN_TTL_SECONDS = 30.0

_TokenCacheKey = tuple[int, int, int, int, bytes]


class AuthHeaderState(StrEnum):
    """Explicit parse states for an incoming Authorization header."""

    SERVICE_UNAVAILABLE = "service_unavailable"
    MISSING_OR_MALFORMED = "missing_or_malformed"
    EMPTY_TOKEN = "empty_token"
    EXTRACTED = "extracted"


class TokenVerificationOutcome(StrEnum):
    """Explicit lifecycle outcomes for Bearer token verification."""

    CACHE_HIT = "cache_hit"
    VERIFIED_REMOTE = "verified_remote"
    EXPIRED_TOKEN = "expired_token"
    REJECTED_REMOTE = "rejected_remote"


@dataclass(frozen=True, slots=True)
class BearerAuthorizationParse:
    """Result of pure Authorization header parsing."""

    state: AuthHeaderState
    token: str | None = None


def parse_bearer_authorization(
    authorization: Optional[str],
    *,
    service_configured: bool = True,
) -> BearerAuthorizationParse:
    """Parse an Authorization header into an explicit state without side effects."""

    if not service_configured:
        return BearerAuthorizationParse(state=AuthHeaderState.SERVICE_UNAVAILABLE, token=None)
    if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
        return BearerAuthorizationParse(state=AuthHeaderState.MISSING_OR_MALFORMED, token=None)
    raw_token = authorization[len("Bearer ") :]
    if not raw_token.strip():
        return BearerAuthorizationParse(state=AuthHeaderState.EMPTY_TOKEN, token=None)
    if any(ch.isspace() for ch in raw_token):
        return BearerAuthorizationParse(state=AuthHeaderState.MISSING_OR_MALFORMED, token=None)
    return BearerAuthorizationParse(state=AuthHeaderState.EXTRACTED, token=raw_token)


def auth_http_error(state: AuthHeaderState | TokenVerificationOutcome) -> HTTPException:
    """Map non-success auth states and verification outcomes to deterministic HTTP errors."""

    if state is AuthHeaderState.SERVICE_UNAVAILABLE:
        return HTTPException(status_code=503, detail="Authentication service not configured")
    if state in (AuthHeaderState.MISSING_OR_MALFORMED, AuthHeaderState.EMPTY_TOKEN):
        return HTTPException(status_code=401, detail="Invalid authorization header format")
    if state in (
        TokenVerificationOutcome.EXPIRED_TOKEN,
        TokenVerificationOutcome.REJECTED_REMOTE,
    ):
        return HTTPException(status_code=401, detail="Invalid or expired token")
    raise ValueError(f"State {state!r} does not represent an authentication error")


def _extract_unverified_jwt_exp(token: str) -> float | None:
    """Extract numeric ``exp`` from a 3-part JWT payload without trusting identity claims."""

    parts = token.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        return None
    payload_segment = parts[1]
    try:
        padded = payload_segment + "=" * (-len(payload_segment) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        payload = json.loads(decoded.decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if isinstance(exp, (int, float)) and not isinstance(exp, bool) and math.isfinite(exp):
        return float(exp)
    return None


def _safe_weakref(obj: Any) -> weakref.ReferenceType[Any] | None:
    if obj is None:
        return None
    try:
        return weakref.ref(obj)
    except TypeError:
        return None


def _consume_future_exception(future: asyncio.Future[Any]) -> None:
    if not future.cancelled():
        future.exception()


class AuthenticatedUser:
    """Represents an authenticated user from Supabase."""

    def __init__(self, user_id: str, email: str, metadata: Optional[Dict[str, Any]] = None):
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("Authenticated user ID is required")
        self.id = user_id
        self.email = email
        self.metadata = metadata or {}


@dataclass(frozen=True, slots=True)
class _CachedVerifiedUser:
    user_id: str
    email: str
    metadata: Dict[str, Any]
    expires_at: float
    jwt_exp: float | None
    client_ref: weakref.ReferenceType[Any] | None
    auth_ref: weakref.ReferenceType[Any] | None
    get_user_ref: weakref.ReferenceType[Any] | None

    def matches_client(self, client: Any, auth_obj: Any, get_user_target: Any) -> bool:
        if self.client_ref is not None and self.client_ref() is not client:
            return False
        if self.auth_ref is not None and self.auth_ref() is not auth_obj:
            return False
        if self.get_user_ref is not None and self.get_user_ref() is not get_user_target:
            return False
        return True

    def is_fresh(self, *, mono_now: float, wall_now: float) -> bool:
        if mono_now >= self.expires_at:
            return False
        if self.jwt_exp is not None and wall_now >= self.jwt_exp:
            return False
        return True

    def to_authenticated_user(self) -> AuthenticatedUser:
        return AuthenticatedUser(
            user_id=self.user_id,
            email=self.email,
            metadata=deepcopy(self.metadata),
        )


_cache_lock = threading.Lock()
_verified_token_cache: OrderedDict[_TokenCacheKey, _CachedVerifiedUser] = OrderedDict()
_inflight_by_loop: WeakKeyDictionary[
    asyncio.AbstractEventLoop,
    dict[_TokenCacheKey, asyncio.Future[_CachedVerifiedUser]],
] = WeakKeyDictionary()


def clear_verified_token_cache() -> None:
    """Clear all cached verified tokens and in-flight coalescing tables."""

    with _cache_lock:
        _verified_token_cache.clear()
        _inflight_by_loop.clear()


def _build_cache_key(client: Any, token: str) -> tuple[_TokenCacheKey, Any, Any, Any]:
    auth_obj = getattr(client, "auth", None)
    get_user_fn = getattr(auth_obj, "get_user", None)
    get_user_target = getattr(get_user_fn, "__func__", get_user_fn)
    get_user_self = getattr(get_user_fn, "__self__", None)
    token_digest = hashlib.sha256(token.encode("utf-8")).digest()
    cache_key: _TokenCacheKey = (
        id(client),
        id(auth_obj),
        id(get_user_target),
        id(get_user_self),
        token_digest,
    )
    return cache_key, auth_obj, get_user_target, get_user_fn


def _store_verified_entry(
    cache_key: _TokenCacheKey,
    entry: _CachedVerifiedUser,
    *,
    mono_now: float,
    wall_now: float,
) -> None:
    if not entry.is_fresh(mono_now=mono_now, wall_now=wall_now):
        return
    with _cache_lock:
        _verified_token_cache.pop(cache_key, None)
        if len(_verified_token_cache) >= MAX_VERIFIED_TOKEN_CACHE_SIZE:
            expired_keys = [
                key
                for key, existing in _verified_token_cache.items()
                if not existing.is_fresh(mono_now=mono_now, wall_now=wall_now)
            ]
            for key in expired_keys:
                _verified_token_cache.pop(key, None)
        while len(_verified_token_cache) >= MAX_VERIFIED_TOKEN_CACHE_SIZE:
            _verified_token_cache.popitem(last=False)
        _verified_token_cache[cache_key] = entry


async def verify_jwt_token_with_outcome(
    authorization: Optional[str],
) -> tuple[AuthenticatedUser, TokenVerificationOutcome]:
    """Verify a Bearer token and return both the user and cache/remote lifecycle outcome."""

    client = supabase
    parsed = parse_bearer_authorization(authorization, service_configured=client is not None)
    if parsed.state is not AuthHeaderState.EXTRACTED or parsed.token is None:
        raise auth_http_error(parsed.state)

    token = parsed.token
    jwt_exp = _extract_unverified_jwt_exp(token)
    wall_now = time.time()
    if jwt_exp is not None and jwt_exp <= wall_now:
        raise auth_http_error(TokenVerificationOutcome.EXPIRED_TOKEN)

    cache_key, auth_obj, get_user_target, get_user_fn = _build_cache_key(client, token)
    loop = asyncio.get_running_loop()

    with _cache_lock:
        mono_now = time.monotonic()
        cached_entry = _verified_token_cache.get(cache_key)
        if cached_entry is not None:
            if cached_entry.is_fresh(mono_now=mono_now, wall_now=wall_now) and (
                cached_entry.matches_client(client, auth_obj, get_user_target)
            ):
                _verified_token_cache.move_to_end(cache_key)
                return cached_entry.to_authenticated_user(), TokenVerificationOutcome.CACHE_HIT
            _verified_token_cache.pop(cache_key, None)

        loop_inflight = _inflight_by_loop.get(loop)
        if loop_inflight is None:
            loop_inflight = {}
            _inflight_by_loop[loop] = loop_inflight

        existing_future = loop_inflight.get(cache_key)
        if existing_future is not None:
            future = existing_future
            is_leader = False
        else:
            future = loop.create_future()
            future.add_done_callback(_consume_future_exception)
            loop_inflight[cache_key] = future
            is_leader = True

    if not is_leader:
        coalesced_entry = await asyncio.shield(future)
        if coalesced_entry.jwt_exp is not None and time.time() >= coalesced_entry.jwt_exp:
            raise auth_http_error(TokenVerificationOutcome.EXPIRED_TOKEN)
        return coalesced_entry.to_authenticated_user(), TokenVerificationOutcome.CACHE_HIT

    try:
        if not callable(get_user_fn):
            raise auth_http_error(TokenVerificationOutcome.REJECTED_REMOTE)

        response = await run_in_threadpool(get_user_fn, token)
        user = getattr(response, "user", None) if response else None
        if user is None:
            raise auth_http_error(TokenVerificationOutcome.REJECTED_REMOTE)
        raw_metadata = getattr(user, "app_metadata", None)
        metadata_copy = deepcopy(raw_metadata) if isinstance(raw_metadata, dict) else {}
        verified_user = AuthenticatedUser(
            user_id=user.id,
            email=user.email or "",
            metadata=metadata_copy,
        )

        post_wall = time.time()
        post_mono = time.monotonic()
        if jwt_exp is not None:
            remaining = jwt_exp - post_wall
            if remaining <= 0:
                raise auth_http_error(TokenVerificationOutcome.EXPIRED_TOKEN)
            ttl = min(VERIFIED_TOKEN_TTL_SECONDS, remaining)
        else:
            ttl = VERIFIED_TOKEN_TTL_SECONDS

        entry = _CachedVerifiedUser(
            user_id=verified_user.id,
            email=verified_user.email,
            metadata=deepcopy(verified_user.metadata),
            expires_at=post_mono + ttl,
            jwt_exp=jwt_exp,
            client_ref=_safe_weakref(client),
            auth_ref=_safe_weakref(auth_obj),
            get_user_ref=_safe_weakref(get_user_target),
        )
        _store_verified_entry(cache_key, entry, mono_now=post_mono, wall_now=post_wall)
        if not future.done():
            future.set_result(entry)
        return entry.to_authenticated_user(), TokenVerificationOutcome.VERIFIED_REMOTE

    except HTTPException as exc:
        if not future.done():
            future.set_exception(exc)
        raise
    except Exception as exc:
        logger.warning(
            "Token verification failed during Supabase auth check: %s",
            type(exc).__name__,
        )
        http_err = auth_http_error(TokenVerificationOutcome.REJECTED_REMOTE)
        if not future.done():
            future.set_exception(http_err)
        raise http_err from None
    except BaseException:
        if not future.done():
            future.cancel()
        raise
    finally:
        with _cache_lock:
            current_inflight = _inflight_by_loop.get(loop)
            if current_inflight is not None and current_inflight.get(cache_key) is future:
                current_inflight.pop(cache_key, None)


async def verify_jwt_token(authorization: Optional[str] = Header(None)) -> AuthenticatedUser:
    """
    Verify Supabase JWT token and return authenticated user.

    Args:
        authorization: Bearer token from Authorization header

    Returns:
        AuthenticatedUser: Verified user information

    Raises:
        HTTPException: If token is invalid, expired, missing, or service is unconfigured
    """
    user, _outcome = await verify_jwt_token_with_outcome(authorization)
    return user


# Optional dependency for routes that don't require authentication
async def get_optional_user(
    authorization: Optional[str] = Header(None, alias="Authorization")
) -> Optional[AuthenticatedUser]:
    """
    Optional authentication dependency for routes that work with or without auth.

    Args:
        authorization: Optional Bearer token

    Returns:
        AuthenticatedUser or None: User if authenticated, None if not
    """
    if not authorization:
        return None

    try:
        return await verify_jwt_token(authorization)
    except HTTPException:
        # Return None instead of raising exception for optional auth
        return None

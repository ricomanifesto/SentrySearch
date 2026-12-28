"""One bounded retry policy for transient model-provider failures."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import logging
import math
import random
import time
from typing import Any, TypeVar

from src.core.openrouter_client import ModelRetryableError

logger = logging.getLogger(__name__)

Result = TypeVar("Result")


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Transient-provider retry bounds used by every model-backed pipeline."""

    max_attempts: int = 3
    base_delay_seconds: float = 5
    max_delay_seconds: float = 120

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be at least one")
        if self.base_delay_seconds < 0 or self.max_delay_seconds < 0:
            raise ValueError("retry delays cannot be negative")


DEFAULT_RETRY_POLICY = RetryPolicy()


def call_with_model_retry(
    request: Callable[[], Result],
    *,
    operation: str,
    policy: RetryPolicy = DEFAULT_RETRY_POLICY,
    sleep: Callable[[float], None] = time.sleep,
    jitter: Callable[[float, float], float] = random.uniform,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    on_retryable_error: Callable[[ModelRetryableError, float], None] | None = None,
) -> Result:
    """Run a request, retrying only explicitly transient provider failures."""

    for attempt in range(policy.max_attempts):
        try:
            return request()
        except ModelRetryableError as error:
            retry_after = _retry_after_seconds(error)
            if retry_after is not None:
                delay = min(retry_after + jitter(1, 3), policy.max_delay_seconds)
            else:
                delay = min(
                    policy.base_delay_seconds * (2**attempt) + jitter(1, 5),
                    policy.max_delay_seconds,
                )

            if on_retryable_error is not None:
                on_retryable_error(error, retry_after if retry_after is not None else delay)

            if attempt + 1 == policy.max_attempts:
                raise

            if deadline is not None:
                remaining = deadline - clock()
                if remaining <= 0 or remaining <= delay:
                    raise

            logger.warning(
                "%s hit a retryable provider error; retrying in %.1f seconds (%d/%d)",
                operation,
                delay,
                attempt + 2,
                policy.max_attempts,
            )
            sleep(delay)

    raise AssertionError("retry loop exited without a result")


def _retry_after_seconds(
    error: ModelRetryableError,
    *,
    now: datetime | None = None,
) -> float | None:
    response = getattr(error, "response", None)
    headers = getattr(response, "headers", {}) if response else {}
    value = headers.get("retry-after")
    if value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        numeric = float(raw)
        if not math.isfinite(numeric):
            return None
        return max(0.0, numeric)
    except (TypeError, ValueError):
        pass
    try:
        parsed = parsedate_to_datetime(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    reference = now if now is not None else datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    else:
        reference = reference.astimezone(timezone.utc)
    return max(0.0, (parsed - reference).total_seconds())


class RetryingModelRequests:
    """Mixin for components that expose a model client as ``self.client``."""

    client: Any

    def _request_model(
        self,
        *,
        retry_policy: RetryPolicy = DEFAULT_RETRY_POLICY,
        **kwargs: Any,
    ) -> Any:
        # The client owns the complete two-attempt budget on opted-in routes.
        if kwargs.get("free_fallback_model") or kwargs.get("paid_fallback_model"):
            return self.client.messages.create(**kwargs)
        return call_with_model_retry(
            lambda: self.client.messages.create(**kwargs),
            operation=type(self).__name__,
            policy=retry_policy,
        )

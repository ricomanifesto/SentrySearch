"""Direct OpenRouter Chat Completions client for threat generation.

The generators depend on a deliberately small compatibility surface:
``create_model_client``, ``resolve_model_name``, and ``client.messages.create``.
This module owns OpenRouter's native HTTP contract, Pydantic validation, source
telemetry, and safe provider-error mapping without an intermediary model SDK.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import os
import re
from threading import Event, Lock
import time
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from pydantic import ValidationError

from src.core.tls import default_verify_context
from src.domain.model_calls import ModelCall, route_provenance
from src.domain.model_routes import (
    ModelRouteAttemptOutcome,
    ModelRouteProvenance,
    ModelRoutePurpose,
)
from src.domain.reports import GenerationErrorCode

EMPTY_RESPONSE_RETRIES = 3
EMPTY_RESPONSE_RETRY_DELAY = 1.5
MAX_COMPLETION_TOKENS = 65_536
HIGH_REASONING_COMPLETION_TOKENS = 16_384

DEFAULT_MODEL = "google/gemini-3.5-flash-lite"
DEFAULT_GENERATION_PROVIDER = "google-ai-studio"
MODEL_ENV_VAR = "SENTRYSEARCH_MODEL"
DEFAULT_SYNTHESIS_MODEL = "google/gemini-3.5-flash-lite"
DEFAULT_SYNTHESIS_PROVIDER = "google-ai-studio"
SYNTHESIS_MODEL_ENV_VAR = "SENTRYSEARCH_SYNTHESIS_MODEL"
DEFAULT_EVALUATION_MODEL = "google/gemma-4-31b-it:free"
DEFAULT_EVALUATION_FALLBACK_MODEL = "google/gemma-4-31b-it"
DEFAULT_EVALUATION_PROVIDER = "google-ai-studio"
EVALUATION_MODEL_ENV_VAR = "SENTRYSEARCH_EVALUATION_MODEL"
OPENROUTER_API_KEY_ENV_VAR = "OPENROUTER_API_KEY"
OPENROUTER_BASE_URL_ENV_VAR = "OPENROUTER_BASE_URL"
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
OPENROUTER_SITE_URL = "https://sentry-search.vercel.app"
OPENROUTER_APP_TITLE = "SentrySearch"

DEFAULT_WEB_SEARCH_PARAMETERS = {
    "engine": "exa",
    "max_results": 5,
    "max_total_results": 15,
    "search_context_size": "medium",
}
RETRYABLE_ERROR_TYPES = {
    "provider_overloaded",
    "provider_unavailable",
    "rate_limit_exceeded",
    "server",
    "timeout",
}


class ModelClientError(RuntimeError):
    """Raised when OpenRouter cannot return usable model output."""

    generation_error_code = GenerationErrorCode.UNKNOWN
    retryable = False


class ModelRetryableError(ModelClientError):
    """Raised when a transient OpenRouter failure can be retried safely."""

    generation_error_code = GenerationErrorCode.PROVIDER_UNAVAILABLE
    retryable = True

    def __init__(self, message: str, response: Any | None = None) -> None:
        super().__init__(message)
        self.response = response


class ModelRateLimitError(ModelRetryableError):
    """Raised when OpenRouter reports a rate limit response."""

    generation_error_code = GenerationErrorCode.PROVIDER_RATE_LIMITED


class ModelUnavailableError(ModelClientError):
    """Raised when the requested model route cannot serve the request."""

    generation_error_code = GenerationErrorCode.PROVIDER_UNAVAILABLE
    retryable = True


class ModelTimeoutError(ModelRetryableError):
    """Raised when a provider route exceeds the application request deadline."""

    generation_error_code = GenerationErrorCode.PROVIDER_TIMEOUT


class ModelOutputError(ModelRetryableError):
    """Raised when a provider responds without contract-valid model output."""

    generation_error_code = GenerationErrorCode.MODEL_OUTPUT_INVALID


class ModelRequestRejectedError(ModelClientError):
    """Raised when a provider rejects the request contract before inference."""

    generation_error_code = GenerationErrorCode.MODEL_REQUEST_REJECTED


class ModelAccessDeniedError(ModelRequestRejectedError):
    """Access refusals cannot be retried or routed to another model."""

    def __init__(self) -> None:
        super().__init__("OpenRouter access denied")


@dataclass(slots=True)
class ModelAttemptState:
    """Explicit per-candidate attempt budget and token-limit state."""

    requested_model: str
    selected_model: str
    max_tokens: int
    attempt: int = 0


def resolve_model_name(model_name: str | None = None) -> str:
    """Return the configured OpenRouter model ID."""
    return (model_name or os.getenv(MODEL_ENV_VAR, DEFAULT_MODEL)).strip()


def _generation_request_options(
    purpose: ModelRoutePurpose,
    model: str,
    default_model: str,
    default_provider: str,
) -> dict[str, Any]:
    """Opt in independently for each default route. Custom models own their routing."""

    options: dict[str, Any] = {"model": model, "route_purpose": purpose.value}
    if model != default_model:
        return options
    options["provider"] = {"only": [default_provider], "allow_fallbacks": False}
    variable = f"SENTRYSEARCH_{purpose.value.upper()}_FALLBACK_MODEL"
    alternate = os.getenv(variable, "").strip()
    if alternate:
        if alternate.lower().startswith("openrouter/") or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9_.-]*/[a-zA-Z0-9][a-zA-Z0-9_.-]*:free", alternate
        ):
            raise ModelRequestRejectedError(f"{variable} requires one explicit :free model")
        options["free_fallback_model"] = alternate
    return options


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A second value must never hide a denial or change the reported route."""

    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ModelRequestRejectedError("Ambiguous OpenRouter response")
    return fields


def _validate_completion_entry(entry: dict[str, Any]) -> None:
    """Check every layer before extracting text, including provider-native signals."""

    if (
        entry.get("refusal") is not None
        or entry.get("error") is not None
        or entry.get("blocked")
        or entry.get("status") in ("blocked", "refused", "denied")
        or str(entry.get("type")).lower() in {"refusal", "error", "blocked"}
    ):
        raise ModelAccessDeniedError()
    for field in ("finish_reason", "native_finish_reason"):
        reason = entry.get(field)
        if reason is None or reason in ("stop", "STOP"):
            continue
        if str(reason).lower() in {
            "content_filter",
            "safety",
            "blocked",
            "prohibited_content",
            "refusal",
        }:
            raise ModelAccessDeniedError()
        raise ModelOutputError("Incomplete OpenRouter completion")
    if entry.get("status") not in (None, "completed", "success"):
        raise ModelOutputError("Unexpected OpenRouter completion status")
    if entry.get("tool_calls") or entry.get("function_call"):
        raise ModelOutputError("Unexpected pending OpenRouter tool call")


def _validate_authoring_response(body: dict[str, Any], selected_model: str, alternate: str) -> None:
    _validate_completion_entry(body)
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ModelOutputError("Missing OpenRouter completion")
    for choice in choices:
        message = choice.get("message") if isinstance(choice, dict) else None
        if not isinstance(message, dict):
            raise ModelOutputError("Invalid OpenRouter completion")
        _validate_completion_entry(choice)
        _validate_completion_entry(message)
        if message.get("role", "assistant") != "assistant":
            raise ModelOutputError("Unexpected OpenRouter response role")
        content = message.get("content")
        if isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    raise ModelOutputError("Invalid OpenRouter content part")
                _validate_completion_entry(part)
                if part.get("type") not in ("text", "output_text") or not isinstance(
                    part.get("text"), str
                ):
                    raise ModelOutputError("Unexpected OpenRouter content part")
        if choice.get("finish_reason") != "stop":
            raise ModelOutputError("Incomplete OpenRouter completion")
    if len(choices) != 1:
        raise ModelOutputError("Ambiguous OpenRouter completion")
    if body.get("model") != selected_model:
        raise ModelRequestRejectedError("Unexpected OpenRouter response model")
    if selected_model == alternate:
        usage = body.get("usage", {})
        cost = usage.get("cost", 0) if isinstance(usage, dict) else None
        if isinstance(cost, bool) or cost != 0:
            raise ModelRequestRejectedError("Unexpected OpenRouter alternate cost")


def _explicit_rejection(error: ModelClientError, selected_model: str) -> bool:
    """Only replay a rejected request, never an ambiguous or partial completion."""

    response = getattr(error, "response", None)
    if not isinstance(response, httpx.Response) or response.status_code not in (429, 503):
        return False
    try:
        body = response.json()
    except (ValueError, RecursionError):
        return False
    if not isinstance(body, dict) or body.get("model", selected_model) != selected_model:
        return False
    if body.keys() - {"error", "model", "user_id", "provider"} or not all(
        isinstance(body.get(key, ""), str) for key in ("user_id", "provider")
    ):
        return False
    signals = {"code", "type", "error_type", "status", "status_code"}
    rejection = body.get("error")
    if (
        not isinstance(rejection, dict)
        or rejection.keys() - signals - {"message", "metadata"}
        or not isinstance(rejection.get("message", ""), str)
        or type(rejection.get("code")) is not int
        or rejection["code"] != response.status_code
    ):
        return False
    metadata = rejection.get("metadata", {})
    if (
        not isinstance(metadata, dict)
        or metadata.keys() - signals - {"provider_name"}
        or not isinstance(metadata.get("provider_name", ""), str)
    ):
        return False
    expected = (
        {"rate_limit_exceeded"}
        if response.status_code == 429
        else {"provider_unavailable", "provider_overloaded"}
    )
    for details in (rejection, metadata):
        if any(
            str(details[key]) != str(response.status_code)
            for key in ("code", "status", "status_code")
            if key in details
        ):
            return False
        if any(
            str(details[key]) not in expected for key in ("type", "error_type") if key in details
        ):
            return False
    return True


def research_request_options(model_name: str | None = None) -> dict[str, Any]:
    """Return research routing and bounded room for reasoning plus evidence."""

    options = _generation_request_options(
        ModelRoutePurpose.RESEARCH,
        resolve_model_name(model_name),
        DEFAULT_MODEL,
        DEFAULT_GENERATION_PROVIDER,
    )
    if options["model"] == DEFAULT_MODEL:
        options["reasoning"] = {"effort": "high"}
        options["max_tokens"] = HIGH_REASONING_COMPLETION_TOKENS
    else:
        options["reasoning"] = {"max_tokens": 1024}
        options["max_tokens"] = 4096
    return options


def resolve_synthesis_model_name(model_name: str | None = None) -> str:
    """Return the independently configurable structured-authoring model ID."""

    return (model_name or os.getenv(SYNTHESIS_MODEL_ENV_VAR, DEFAULT_SYNTHESIS_MODEL)).strip()


def synthesis_request_options(
    model_name: str | None = None, *, max_tokens: int | None = None
) -> dict[str, Any]:
    """Return deterministic routing for report-authoring and enhancement calls."""

    resolved_model = resolve_synthesis_model_name(model_name)
    options = _generation_request_options(
        ModelRoutePurpose.SYNTHESIS,
        resolved_model,
        DEFAULT_SYNTHESIS_MODEL,
        DEFAULT_SYNTHESIS_PROVIDER,
    )
    if resolved_model == DEFAULT_SYNTHESIS_MODEL:
        options["reasoning"] = {"effort": "high"}
        if max_tokens is not None:
            max_tokens = max(max_tokens, HIGH_REASONING_COMPLETION_TOKENS)
    if max_tokens is not None:
        options["max_tokens"] = max_tokens
    return options


def resolve_evaluation_model_name(model_name: str | None = None) -> str:
    """Return the independently configurable OpenRouter judge model ID."""

    return (model_name or os.getenv(EVALUATION_MODEL_ENV_VAR, DEFAULT_EVALUATION_MODEL)).strip()


def evaluation_request_options(model_name: str | None = None) -> dict[str, Any]:
    """Return evaluator routing that preserves custom-model overrides."""

    resolved_model = resolve_evaluation_model_name(model_name)
    options: dict[str, Any] = {
        "model": resolved_model,
        "route_purpose": ModelRoutePurpose.EVALUATION.value,
    }
    if resolved_model == DEFAULT_EVALUATION_MODEL:
        options["fallback_models"] = [DEFAULT_EVALUATION_FALLBACK_MODEL]
        options["provider"] = {
            "only": [DEFAULT_EVALUATION_PROVIDER],
            "allow_fallbacks": False,
        }
    return options


def create_model_client() -> "ModelClient":
    """Create the direct OpenRouter HTTP client."""
    return ModelClient()


class ModelClient:
    """Native OpenRouter adapter with the message surface used by the app."""

    def __init__(
        self,
        base_url: str | None = None,
        timeout: float = 180.0,
        api_key: str | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        key = (api_key or os.getenv(OPENROUTER_API_KEY_ENV_VAR, "")).strip()
        if not key:
            raise ModelClientError(
                f"{OPENROUTER_API_KEY_ENV_VAR} environment variable is required "
                "for model generation"
            )

        self.base_url = (
            base_url or os.getenv(OPENROUTER_BASE_URL_ENV_VAR, DEFAULT_OPENROUTER_BASE_URL)
        ).rstrip("/")
        self.timeout = timeout
        self.transport = transport
        self._api_key = key
        self._http_client_lock = Lock()
        self._http_client: httpx.Client | None = None
        # The run that owns this client binds its own log; appends are atomic,
        # so the concurrent research requests need no lock.
        self.call_log: list[ModelCall] = []
        self.messages = _Messages(self)

    def _get_http_client(self) -> httpx.Client:
        """Lazily initialize and reuse one thread-safe pooled httpx.Client."""
        client = self._http_client
        if client is not None and not getattr(client, "is_closed", False):
            return client
        with self._http_client_lock:
            client = self._http_client
            if client is None or getattr(client, "is_closed", False):
                client = httpx.Client(
                    base_url=self.base_url,
                    timeout=self.timeout,
                    transport=self.transport,
                    verify=default_verify_context(),
                )
                self._http_client = client
            return client

    def close(self) -> None:
        """Close the pooled HTTP client if it has been created."""
        with self._http_client_lock:
            client = self._http_client
            self._http_client = None
        if client is not None:
            client.close()

    def __enter__(self) -> "ModelClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def bind_call_log(self, calls: list[ModelCall]) -> list[ModelCall]:
        """Record every following request attempt into ``calls`` and return it."""

        self.call_log = calls
        return calls

    def spending_limit_exhausted(self) -> bool | None:
        """Check the active key once. Unknown metadata must not disable scoring."""
        try:
            response = self._get_http_client().get(
                "/key", headers=self._headers(), timeout=min(self.timeout, 2.0)
            )
            if response.status_code != 200:
                return None
            body = response.json()
        except (httpx.RequestError, ValueError, RecursionError):
            return None

        data = body.get("data") if isinstance(body, dict) and not body.get("error") else None
        if not isinstance(data, dict):
            return None
        # Lifetime usage is unrelated to remaining credit in a reset window.
        # An enforced workspace budget can also block an unlimited key.
        effective = data.get("effective_budget")
        remaining = [data.get("limit_remaining")]
        if isinstance(effective, dict):
            remaining.append(effective.get("remaining_usd"))
        known = "limit_remaining" in data and effective is None and remaining[0] is None
        for value in remaining:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            if isinstance(value, float) and not math.isfinite(value):
                continue
            if value <= 0:
                return True
            known = True
        return False if known else None

    def _request_payload(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        tools = self._normalize_tools(kwargs.get("tools"))
        response_format = kwargs.get("response_format")
        strict_response_schema = bool(kwargs.get("strict_response_schema", True))
        if tools and response_format is not None:
            raise ModelClientError(
                "Tool use and structured output must use separate OpenRouter requests"
            )
        request: dict[str, Any] = {
            "model": resolve_model_name(kwargs.get("model")),
            "messages": self._build_messages(kwargs),
            "max_tokens": int(kwargs.get("max_tokens") or 16_384),
            "stream": False,
        }
        for optional_key in (
            "temperature",
            "parallel_tool_calls",
            "tool_choice",
            "stop_server_tools_when",
            "session_id",
            "reasoning",
        ):
            if kwargs.get(optional_key) is not None:
                request[optional_key] = kwargs[optional_key]
        if tools:
            request["tools"] = tools
        if response_format is not None:
            request["response_format"] = self._structured_output_config(
                response_format,
                strict_schema=strict_response_schema,
            )
        provider = dict(kwargs.get("provider") or {})
        if tools or response_format is not None:
            provider["require_parameters"] = True
            provider.setdefault("sort", "throughput")
        if provider:
            request["provider"] = provider
        return request

    def create_message(
        self, *, access_denied: Event | None = None, **kwargs: Any
    ) -> SimpleNamespace:
        """Generate a message through OpenRouter's Chat Completions API."""
        route_purpose = (
            ModelRoutePurpose(kwargs["route_purpose"])
            if kwargs.get("route_purpose") is not None
            else None
        )
        fallback_models = [
            str(model).strip()
            for model in kwargs.get("fallback_models") or []
            if str(model).strip()
        ]
        free_fallback = kwargs.get("free_fallback_model")
        if "free_fallback_model" in kwargs:
            if (
                not free_fallback
                or fallback_models
                or route_purpose
                not in (
                    ModelRoutePurpose.RESEARCH,
                    ModelRoutePurpose.SYNTHESIS,
                )
            ):
                raise ModelRequestRejectedError("Conflicting model routes")
            expected = (
                research_request_options()
                if route_purpose == ModelRoutePurpose.RESEARCH
                else synthesis_request_options()
            )
            if any(
                kwargs.get(key) != expected.get(key)
                for key in ("model", "free_fallback_model", "provider")
            ):
                raise ModelRequestRejectedError("Unconfigured model route")
            fallback_models = [free_fallback]
        attempt_limit = 1 if free_fallback else EMPTY_RESPONSE_RETRIES
        response_format = kwargs.get("response_format")
        strict_response_schema = bool(kwargs.get("strict_response_schema", True))
        request = self._request_payload(kwargs)
        provider = request.get("provider", {})
        requested_providers = tuple(
            str(provider_name)
            for provider_name in (provider.get("only") or [])
            if str(provider_name).strip()
        )

        primary_model = str(request["model"])
        candidates = list(dict.fromkeys([primary_model, *fallback_models]))
        last_error: ModelClientError | None = None

        for selected_model in candidates:
            candidate_request = self._candidate_request(
                request,
                primary_model=primary_model,
                selected_model=selected_model,
                free_fallback=bool(free_fallback),
            )
            state = ModelAttemptState(
                requested_model=primary_model,
                selected_model=selected_model,
                max_tokens=int(request["max_tokens"]),
            )
            while state.attempt < attempt_limit:
                # Another section can be refused while a fallback or retry is pending.
                # A suppressed request must not appear in the provider call log.
                if access_denied is not None and access_denied.is_set():
                    raise ModelAccessDeniedError()
                attempt_request = dict(candidate_request)
                attempt_request["max_tokens"] = state.max_tokens
                if state.attempt > 0 and not attempt_request.get("session_id"):
                    attempt_request["session_id"] = f"sentrysearch-empty-retry-{uuid4().hex}"
                started_at = time.time()
                body: dict[str, Any] = {}
                try:
                    response = self._post(attempt_request, reject_duplicates=bool(free_fallback))
                    body = self._response_body(response, reject_duplicates=bool(free_fallback))
                    self._raise_payload_error(body, response)

                    if free_fallback:
                        _validate_authoring_response(body, selected_model, free_fallback)
                    choice = self._first_choice(body)
                    finish_reason = str(choice.get("finish_reason") or "")
                    if finish_reason in {"cancelled", "error"}:
                        raise ModelOutputError(
                            f"OpenRouter response was incomplete: {finish_reason or 'unknown'}",
                            response=response,
                        )
                    if finish_reason == "length":
                        length_error = ModelOutputError(
                            f"OpenRouter response was incomplete: {finish_reason or 'unknown'}"
                        )
                        next_max_tokens = min(state.max_tokens * 2, MAX_COMPLETION_TOKENS)
                        if state.attempt + 1 < attempt_limit and next_max_tokens > state.max_tokens:
                            self._record_failed_attempt(
                                route_purpose,
                                requested_model=state.requested_model,
                                selected_model=state.selected_model,
                                provider=attempt_request.get("provider"),
                                error=length_error,
                                started_at=started_at,
                            )
                            state.max_tokens = next_max_tokens
                            state.attempt += 1
                            time.sleep(EMPTY_RESPONSE_RETRY_DELAY * state.attempt)
                            continue
                        raise length_error

                    text = self._extract_text(choice)
                    if not text:
                        empty_error = ModelOutputError(
                            "OpenRouter response did not include text output"
                        )
                        if state.attempt + 1 < attempt_limit:
                            self._record_failed_attempt(
                                route_purpose,
                                requested_model=state.requested_model,
                                selected_model=state.selected_model,
                                provider=attempt_request.get("provider"),
                                error=empty_error,
                                started_at=started_at,
                            )
                            state.attempt += 1
                            time.sleep(EMPTY_RESPONSE_RETRY_DELAY * state.attempt)
                            continue
                        raise empty_error

                    # JSON mode deliberately leaves domain validation to the caller.
                    # Large Gemini schemas use this path so the generator can give one
                    # near-valid response a bounded, evidence-preserving correction pass.
                    parsed = (
                        None
                        if response_format is not None and not strict_response_schema
                        else self._parse_structured_output(text, response_format)
                    )
                except ModelClientError as error:
                    if access_denied is not None and isinstance(error, ModelAccessDeniedError):
                        access_denied.set()
                    self._record_failed_attempt(
                        route_purpose,
                        requested_model=state.requested_model,
                        selected_model=state.selected_model,
                        provider=attempt_request.get("provider"),
                        error=error,
                        started_at=started_at,
                        actual_model=str(body.get("model") or "") if free_fallback else "",
                        actual_provider=str(body.get("provider") or "") if free_fallback else "",
                    )
                    if not isinstance(error, (ModelRetryableError, ModelUnavailableError)):
                        raise
                    if free_fallback and not _explicit_rejection(error, selected_model):
                        raise
                    last_error = error
                    break

                web_search_sources, tool_events, web_search_calls = self._extract_tool_telemetry(
                    body, choice
                )
                usage = self._usage(body, web_search_calls)
                content: list[SimpleNamespace] = []
                if web_search_sources:
                    content.append(
                        SimpleNamespace(
                            type="web_search_tool_result",
                            content=[
                                SimpleNamespace(type="web_search_result", **source)
                                for source in web_search_sources
                            ],
                        )
                    )
                content.append(SimpleNamespace(type="text", text=text))

                actual_model = str(body.get("model") or state.selected_model)
                provider_name = str(body.get("provider") or "")
                model_call = ModelCall(
                    purpose=route_purpose,
                    requested_model=state.requested_model,
                    selected_model=state.selected_model,
                    outcome=ModelRouteAttemptOutcome.SUCCEEDED,
                    started_at=started_at,
                    ended_at=time.time(),
                    actual_model=actual_model,
                    provider=provider_name,
                    requested_providers=requested_providers,
                    input_tokens=int(getattr(usage, "input_tokens", 0) or 0),
                    output_tokens=int(getattr(usage, "output_tokens", 0) or 0),
                    cached_tokens=int(getattr(usage, "cached_tokens", 0) or 0),
                    cache_write_tokens=int(getattr(usage, "cache_write_tokens", 0) or 0),
                    reasoning_tokens=int(getattr(usage, "reasoning_tokens", 0) or 0),
                    web_search_calls=int(getattr(usage, "web_search_calls", 0) or 0),
                    total_tokens=int(getattr(usage, "total_tokens", 0) or 0),
                )
                self.call_log.append(model_call)

                return SimpleNamespace(
                    content=content,
                    parsed=parsed,
                    web_search_sources=web_search_sources,
                    tool_events=tool_events,
                    response_id=str(body.get("id") or ""),
                    model=actual_model,
                    provider=provider_name,
                    requested_model=state.requested_model,
                    selected_model=state.selected_model,
                    used_fallback=state.selected_model != state.requested_model,
                    router_metadata=(
                        dict(body["openrouter_metadata"])
                        if isinstance(body.get("openrouter_metadata"), dict)
                        else {}
                    ),
                    usage=usage,
                    model_call=model_call,
                )

        if last_error is not None:
            raise last_error
        raise AssertionError("model candidate loop exited without a request")

    @staticmethod
    def _candidate_request(
        request: dict[str, Any],
        *,
        primary_model: str,
        selected_model: str,
        free_fallback: bool,
    ) -> dict[str, Any]:
        """Build the request payload for one candidate model in the fallback sequence."""

        candidate_request = dict(request)
        candidate_request["model"] = selected_model
        if selected_model != primary_model:
            fallback_provider = dict(request.get("provider", {}))
            fallback_provider.pop("only", None)
            fallback_provider.pop("allow_fallbacks", None)
            if free_fallback:
                fallback_provider["allow_fallbacks"] = False
                fallback_provider["max_price"] = {
                    "prompt": 0,
                    "completion": 0,
                    "request": 0,
                    "image": 0,
                }
            if fallback_provider:
                candidate_request["provider"] = fallback_provider
            else:
                candidate_request.pop("provider", None)
        return candidate_request

    def _record_failed_attempt(
        self,
        purpose: ModelRoutePurpose | None,
        *,
        requested_model: str,
        selected_model: str,
        provider: object,
        error: ModelClientError,
        started_at: float,
        actual_model: str = "",
        actual_provider: str = "",
    ) -> None:
        if purpose is None:
            return
        provider_values = provider.get("only") if isinstance(provider, dict) else ()
        if not isinstance(provider_values, (list, tuple)):
            provider_values = ()
        provider_name = ", ".join(str(value) for value in provider_values)
        self.call_log.append(
            ModelCall(
                purpose=purpose,
                requested_model=requested_model,
                selected_model=selected_model,
                outcome=ModelRouteAttemptOutcome.FAILED,
                actual_model=actual_model,
                started_at=started_at,
                ended_at=time.time(),
                provider=actual_provider or provider_name,
                error_code=str(error.generation_error_code),
                retryable=bool(error.retryable),
            )
        )

    def route_provenance(
        self,
        purpose: ModelRoutePurpose | str,
        *,
        requested_model: str,
        requested_providers: tuple[str, ...] = (),
    ) -> ModelRouteProvenance:
        """Summarize one report pipeline role from the bound call log."""

        return route_provenance(
            tuple(self.call_log),
            purpose,
            requested_model=requested_model,
            requested_providers=requested_providers,
        )

    def _post(self, request: dict[str, Any], *, reject_duplicates: bool) -> httpx.Response:
        try:
            response = self._get_http_client().post(
                "/chat/completions",
                json=request,
                headers=self._headers(),
            )
        except httpx.TimeoutException as error:
            raise ModelTimeoutError("OpenRouter request timed out") from error
        except httpx.RequestError as error:
            raise ModelRetryableError("OpenRouter API unavailable") from error

        if response.is_success:
            return response
        if response.status_code in (401, 403):
            raise ModelAccessDeniedError()
        error_type = self._response_error_type(response, reject_duplicates=reject_duplicates)
        if response.status_code == 429 or error_type == "rate_limit_exceeded":
            raise ModelRateLimitError("OpenRouter rate limit exceeded", response=response)
        if response.status_code in {500, 502, 503, 504, 529} or error_type in RETRYABLE_ERROR_TYPES:
            detail = error_type or f"HTTP {response.status_code}"
            raise ModelRetryableError(
                f"OpenRouter retryable provider error: {detail}", response=response
            )
        if response.status_code == 404 or error_type == "not_found":
            raise ModelUnavailableError("OpenRouter model route unavailable")
        raise ModelRequestRejectedError(f"OpenRouter request failed: HTTP {response.status_code}")

    @staticmethod
    def _response_body(response: httpx.Response, *, reject_duplicates: bool) -> dict[str, Any]:
        try:
            body = response.json(object_pairs_hook=_unique_fields if reject_duplicates else None)
        except (ValueError, RecursionError) as error:
            raise ModelOutputError("OpenRouter returned invalid JSON") from error
        if not isinstance(body, dict):
            raise ModelOutputError("OpenRouter returned an invalid response envelope")
        return body

    @staticmethod
    def _payload_errors(body: dict[str, Any]) -> list[dict[str, Any]]:
        """Check all explicit refusals before trusting any retry advice."""
        choices = body.get("choices")
        entries = [body]
        if isinstance(choices, list):
            entries.extend(choice for choice in choices if isinstance(choice, dict))
        errors = [entry["error"] for entry in entries if isinstance(entry.get("error"), dict)]
        if any(str(error.get("code")) in ("401", "403") for error in errors):
            raise ModelAccessDeniedError()
        return errors

    @classmethod
    def _raise_payload_error(cls, body: dict[str, Any], response: httpx.Response) -> None:
        for error in cls._payload_errors(body):
            error_type = cls._error_type(error)
            if error_type == "rate_limit_exceeded":
                raise ModelRateLimitError("OpenRouter rate limit exceeded", response=response)
            if error_type in RETRYABLE_ERROR_TYPES:
                raise ModelRetryableError(
                    f"OpenRouter retryable provider error: {error_type}", response=response
                )
            if error_type == "not_found":
                raise ModelUnavailableError("OpenRouter model route unavailable")
            raise ModelClientError(f"OpenRouter provider error: {error_type or 'unknown'}")

    @staticmethod
    def _first_choice(body: dict[str, Any]) -> dict[str, Any]:
        for choice in body.get("choices") or []:
            if isinstance(choice, dict):
                return choice
        raise ModelOutputError("OpenRouter response did not include a completion choice")

    @staticmethod
    def _extract_text(choice: dict[str, Any]) -> str:
        message = choice.get("message")
        if not isinstance(message, dict):
            return ""
        content = message.get("content")
        if isinstance(content, str):
            return content.strip()
        if isinstance(content, list):
            texts = [
                str(part.get("text") or "")
                for part in content
                if isinstance(part, dict) and part.get("type") in {None, "text", "output_text"}
            ]
            return "\n".join(text for text in texts if text.strip()).strip()
        return ""

    @staticmethod
    def _parse_structured_output(text: str, response_format: Any) -> Any:
        if response_format is None:
            return None
        if not hasattr(response_format, "model_validate_json"):
            raise ModelClientError("Structured output format must be a Pydantic model")
        try:
            return response_format.model_validate_json(text)
        except (ValidationError, ValueError, TypeError) as error:
            raise ModelOutputError("OpenRouter structured output was invalid") from error

    def _build_messages(self, kwargs: dict[str, Any]) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = []
        if system := self._content_to_text(kwargs.get("system", "")):
            messages.append({"role": "system", "content": system})
        for message in kwargs.get("messages") or []:
            messages.append(
                {
                    "role": str(message.get("role", "user")),
                    "content": self._message_content(message.get("content", "")),
                }
            )
        if not messages:
            messages.append({"role": "user", "content": ""})
        return messages

    @staticmethod
    def _normalize_tools(raw_tools: Any) -> list[dict[str, Any]]:
        normalized: list[dict[str, Any]] = []
        for raw_tool in raw_tools or []:
            if not isinstance(raw_tool, dict):
                raise ModelClientError("Model tools must be dictionaries")

            tool = dict(raw_tool)
            tool_type = str(tool.get("type", ""))
            if tool_type == "available research tools":
                raise ModelClientError("Legacy research-tool declarations are not supported")
            if tool_type in {"web_search", "openrouter:web_search"}:
                tool["type"] = "openrouter:web_search"
                parameters = dict(tool.get("parameters") or {})
                for key, value in DEFAULT_WEB_SEARCH_PARAMETERS.items():
                    parameters.setdefault(key, value)
                tool["parameters"] = parameters
            normalized.append(tool)
        return normalized

    @classmethod
    def _message_content(cls, content: Any) -> str | list[dict[str, Any]]:
        """Preserve cacheable text blocks while normalizing legacy text content."""

        if not isinstance(content, list):
            return cls._content_to_text(content)

        blocks: list[dict[str, Any]] = []
        for part in content:
            if not isinstance(part, dict) or part.get("type", "text") != "text":
                return cls._content_to_text(content)
            block: dict[str, Any] = {
                "type": "text",
                "text": str(part.get("text", "")),
            }
            if isinstance(part.get("cache_control"), dict):
                block["cache_control"] = dict(part["cache_control"])
            blocks.append(block)
        return blocks

    @staticmethod
    def _structured_output_config(
        response_format: Any,
        *,
        strict_schema: bool = True,
    ) -> dict[str, Any]:
        if not hasattr(response_format, "model_json_schema"):
            raise ModelClientError("Structured output format must be a Pydantic model")
        if not strict_schema:
            return {"type": "json_object"}
        return {
            "type": "json_schema",
            "json_schema": {
                "name": str(getattr(response_format, "__name__", "structured_output")),
                "strict": True,
                "schema": response_format.model_json_schema(),
            },
        }

    @classmethod
    def _extract_tool_telemetry(
        cls, body: dict[str, Any], choice: dict[str, Any]
    ) -> tuple[list[dict[str, str]], list[dict[str, Any]], int]:
        sources_by_url: dict[str, dict[str, str]] = {}
        raw_message = choice.get("message")
        message: dict[str, Any] = raw_message if isinstance(raw_message, dict) else {}
        for annotation in message.get("annotations") or []:
            if not isinstance(annotation, dict) or annotation.get("type") != "url_citation":
                continue
            citation = annotation.get("url_citation") or annotation
            if not isinstance(citation, dict):
                continue
            url = str(citation.get("url") or "").strip()
            if not url:
                continue
            title = str(citation.get("title") or "").strip()
            sources_by_url[url] = {
                "url": url,
                "title": title or urlsplit(url).netloc or url,
                "page_age": str(
                    citation.get("page_age") or citation.get("published_date") or "unknown"
                ),
                "origin": "url_citation",
            }

        raw_usage = body.get("usage")
        usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        raw_server_tool_use = usage.get("server_tool_use")
        server_tool_use: dict[str, Any] = (
            raw_server_tool_use if isinstance(raw_server_tool_use, dict) else {}
        )
        web_search_calls = int(server_tool_use.get("web_search_requests") or 0)
        tool_events = [
            {
                "type": "web_search_call",
                "id": "",
                "status": "completed",
                "action_type": "openrouter:web_search",
                "source_count": len(sources_by_url) if index == 0 else 0,
            }
            for index in range(web_search_calls)
        ]
        return list(sources_by_url.values()), tool_events, web_search_calls

    @staticmethod
    def _usage(body: dict[str, Any], web_search_calls: int) -> SimpleNamespace:
        raw_usage = body.get("usage")
        usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        raw_input_details = usage.get("prompt_tokens_details")
        input_details: dict[str, Any] = (
            raw_input_details if isinstance(raw_input_details, dict) else {}
        )
        raw_output_details = usage.get("completion_tokens_details")
        output_details: dict[str, Any] = (
            raw_output_details if isinstance(raw_output_details, dict) else {}
        )
        input_tokens = int(usage.get("prompt_tokens") or 0)
        output_tokens = int(usage.get("completion_tokens") or 0)
        return SimpleNamespace(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_tokens=int(input_details.get("cached_tokens") or 0),
            cache_write_tokens=int(input_details.get("cache_write_tokens") or 0),
            reasoning_tokens=int(output_details.get("reasoning_tokens") or 0),
            web_search_calls=web_search_calls,
            total_tokens=int(usage.get("total_tokens") or input_tokens + output_tokens),
        )

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "HTTP-Referer": OPENROUTER_SITE_URL,
            "X-Title": OPENROUTER_APP_TITLE,
            "X-OpenRouter-Metadata": "enabled",
        }

    @classmethod
    def _response_error_type(cls, response: httpx.Response, *, reject_duplicates: bool) -> str:
        try:
            body = cls._response_body(response, reject_duplicates=reject_duplicates)
        except ModelOutputError:
            return ""
        cls._payload_errors(body)
        return cls._error_type(body["error"]) if isinstance(body.get("error"), dict) else ""

    @staticmethod
    def _error_type(error: dict[str, Any]) -> str:
        raw_metadata = error.get("metadata")
        metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
        kind = str(metadata.get("error_type") or error.get("error_type") or "").strip()
        return kind if kind in RETRYABLE_ERROR_TYPES or kind == "not_found" else ""

    @staticmethod
    def _content_to_text(content: Any) -> str:
        if isinstance(content, list):
            parts = [
                str(part.get("text", "")) if isinstance(part, dict) else str(part)
                for part in content
            ]
            return "\n".join(part for part in parts if part)
        return str(content)


class _Messages:
    def __init__(self, client: ModelClient) -> None:
        self.client = client

    def create(self, **kwargs: Any) -> SimpleNamespace:
        return self.client.create_message(**kwargs)

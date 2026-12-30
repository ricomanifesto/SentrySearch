"""Direct OpenRouter Chat Completions client for threat generation.

The generators depend on a deliberately small compatibility surface:
``create_model_client``, ``resolve_model_name``, and ``client.messages.create``.
This module owns OpenRouter's native HTTP contract, Pydantic validation, source
telemetry, and safe provider-error mapping without an intermediary model SDK.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field as data_field
from decimal import Decimal, InvalidOperation
import json
import math
import os
import re
from threading import Event, Lock
import time
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
from pydantic import ValidationError

from src.core import paid_backup
from src.core.research_plan import ResearchOptions
from src.core.source_urls import split_url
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
SPENDING_CHECK_SECONDS = 10.0
MAX_COMPLETION_TOKENS = 65_536
HIGH_REASONING_COMPLETION_TOKENS = 16_384

DEFAULT_MODEL = "google/gemini-3.5-flash-lite"
DEFAULT_GENERATION_PROVIDER = "google-ai-studio"
MODEL_ENV_VAR = "SENTRYSEARCH_MODEL"
DEFAULT_SYNTHESIS_MODEL = "google/gemini-3.5-flash-lite"
GLM_FREE_MODEL = "z-ai/glm-5.3:free"
PINNED_SYNTHESIS_MODELS = (DEFAULT_SYNTHESIS_MODEL, "google/gemini-helium")
DEFAULT_SYNTHESIS_PROVIDER = "google-ai-studio"
SYNTHESIS_MODEL_ENV_VAR = "SENTRYSEARCH_SYNTHESIS_MODEL"
DEFAULT_EVALUATION_MODEL = "google/gemma-4-31b-it:free"
DEFAULT_EVALUATION_FALLBACK_MODEL = "google/gemma-4-31b-it"
DEFAULT_EVALUATION_PROVIDER = "google-ai-studio"
EVALUATION_MODEL_ENV_VAR = "SENTRYSEARCH_EVALUATION_MODEL"
# The HTTP timeout only limits silence. A stalled reply that is kept open with
# whitespace never goes silent, so each reply needs a limit on its whole length too:
# a minute to start, plus the largest permitted output at these speeds. They are below
# the slowest published ones (217 tokens a second for the pinned Gemini models, 35 for
# the backup and evaluation models). Other models have no known speed, so they get more.
CALL_START_SECONDS = 60.0
TOKENS_PER_SECOND = {
    **dict.fromkeys(PINNED_SYNTHESIS_MODELS, 100),
    paid_backup.MODEL: 30,
    DEFAULT_EVALUATION_MODEL: 30,
    DEFAULT_EVALUATION_FALLBACK_MODEL: 30,
}
UNKNOWN_TOKENS_PER_SECOND = 10
# The output limit may apply to each step of a search, not to the whole reply.
SEARCH_STEPS = 4
OPENROUTER_API_KEY_ENV_VAR = "OPENROUTER_API_KEY"
OPENROUTER_BASE_URL_ENV_VAR = "OPENROUTER_BASE_URL"
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
OPENROUTER_SITE_URL = "https://sentry-search.vercel.app"
OPENROUTER_APP_TITLE = "SentrySearch"

EXA_SEARCH_USD_PER_1K = 7
MAX_ALTERNATE_SEARCHES = 3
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
    return (model_name or os.getenv(MODEL_ENV_VAR, "")).strip() or DEFAULT_MODEL


def _generation_request_options(
    purpose: ModelRoutePurpose,
    model: str,
    pinned_models: tuple[str, ...],
    default_provider: str,
) -> dict[str, Any]:
    """Configure independent recovery for pinned routes. Custom models own their routing."""

    options: dict[str, Any] = {"model": model, "route_purpose": purpose.value}
    if model not in pinned_models:
        return options
    options["provider"] = {"only": [default_provider], "allow_fallbacks": False}
    variable = f"SENTRYSEARCH_{purpose.value.upper()}_FALLBACK_MODEL"
    alternate = os.getenv(variable, "").strip() or paid_backup.MODEL
    if alternate == paid_backup.MODEL:
        options["paid_fallback_model"] = alternate
    elif alternate.lower() != "off":
        if alternate.lower().startswith("openrouter/") or not re.fullmatch(
            r"[a-zA-Z0-9][a-zA-Z0-9_.-]*/[a-zA-Z0-9][a-zA-Z0-9_.-]*:free", alternate
        ):
            raise ModelRequestRejectedError(
                f"{variable} requires the capped backup, off or one explicit :free model"
            )
        options["free_fallback_model"] = alternate
    return options


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A second value must never hide a denial or change the reported route."""

    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ModelRequestRejectedError("Ambiguous OpenRouter response")
    return fields


def _require_complete_json(text: str) -> None:
    """A paid answer must be a single object before any domain-level repair."""

    def reject_constant(_: str) -> None:
        raise ValueError("Nonfinite JSON number")

    try:
        value = json.loads(text, object_pairs_hook=_unique_fields, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise ModelOutputError("Malformed backup JSON") from error
    if not isinstance(value, dict):
        raise ModelOutputError("Unexpected backup JSON shape")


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


def _bounded_alternate_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Only the standard Exa search has a known per-query price on a free route."""

    if len(tools) != 1 or tools[0].get("type") != "openrouter:web_search":
        raise ModelRequestRejectedError("Unsupported alternate tools")
    params = tools[0]["parameters"]
    if params["engine"] != "exa" or params.get("mode", "auto") not in ("instant", "fast", "auto"):
        raise ModelRequestRejectedError("Unsupported alternate search engine or mode")
    for field in ("max_results", "max_total_results"):
        if (
            type(params[field]) is not int
            or not 0 < params[field] <= DEFAULT_WEB_SEARCH_PARAMETERS[field]
        ):
            raise ModelRequestRejectedError("Unsupported alternate search bounds")
    limit = params.get("max_uses", MAX_ALTERNATE_SEARCHES)
    if type(limit) is not int or limit < 1:
        raise ModelRequestRejectedError("Invalid alternate search limit")
    bounded = {**params, "max_uses": min(limit, MAX_ALTERNATE_SEARCHES)}
    return [{**tools[0], "parameters": bounded}]


def _server_tool_use(usage: dict[str, Any]) -> Any:
    return usage.get("server_tool_use_details", usage.get("server_tool_use", {}))


def _valid_alternate_cost(usage: Any, request: dict[str, Any]) -> bool:
    """Verify the bill against the actual outgoing tool budget before accepting output."""

    if not isinstance(usage, dict) or (
        "server_tool_use_details" in usage and "server_tool_use" in usage
    ):
        return False
    tools = _server_tool_use(usage)
    if not isinstance(tools, dict) or tools.keys() - {
        "web_search_requests",
        "tool_calls_requested",
        "tool_calls_executed",
    }:
        return False
    searches = tools.get("web_search_requests", 0)
    limit = request["tools"][0]["parameters"]["max_uses"] if request.get("tools") else 0
    if type(searches) is not int or not 0 <= searches <= limit:
        return False
    # The model can request more than the cap. Only completed searches are billable.
    executed = tools.get("tool_calls_executed", searches)
    requested = tools.get("tool_calls_requested", searches)
    if (
        type(executed) is not int
        or executed != searches
        or type(requested) is not int
        or requested < searches
    ):
        return False

    details = usage.get("cost_details", {})
    if not isinstance(details, dict):
        return False
    for key, value in details.items():
        if key == "server_tool_cost" or (key == "upstream_inference_cost" and value is None):
            continue
        if (
            key
            not in (
                "upstream_inference_cost",
                "upstream_inference_prompt_cost",
                "upstream_inference_completions_cost",
                "upstream_inference_request_cost",
            )
            or type(value) not in (int, Decimal)
            or value != 0
        ):
            return False
    expected = Decimal(searches * EXA_SEARCH_USD_PER_1K) / 1000
    return all(
        type(amount) in (int, Decimal) and amount == expected
        for amount in (usage.get("cost", 0), details.get("server_tool_cost", 0))
    )


def _validate_authoring_response(
    body: dict[str, Any], request: dict[str, Any], alternate: str
) -> None:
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
    if body.get("model") != request["model"]:
        raise ModelRequestRejectedError("Unexpected OpenRouter response model")
    if request["model"] != alternate:
        return
    if alternate == paid_backup.MODEL:
        if choices[0]["message"].get("annotations"):
            raise ModelRequestRejectedError("Unexpected backup annotations")
    elif not _valid_alternate_cost(body.get("usage", {}), request):
        raise ModelRequestRejectedError("Unexpected OpenRouter alternate cost")


def confirmed_rejection(error: ModelClientError, selected_model: str) -> bool:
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
        (DEFAULT_MODEL,),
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

    return (model_name or os.getenv(SYNTHESIS_MODEL_ENV_VAR, "")).strip() or DEFAULT_SYNTHESIS_MODEL


def synthesis_request_options(
    model_name: str | None = None, *, max_tokens: int | None = None
) -> dict[str, Any]:
    """Return deterministic routing for report-authoring and enhancement calls."""

    resolved_model = resolve_synthesis_model_name(model_name)
    options = _generation_request_options(
        ModelRoutePurpose.SYNTHESIS,
        resolved_model,
        PINNED_SYNTHESIS_MODELS,
        DEFAULT_SYNTHESIS_PROVIDER,
    )
    if resolved_model in PINNED_SYNTHESIS_MODELS:
        options["reasoning"] = {"effort": "high"}
        if max_tokens is not None:
            max_tokens = max(max_tokens, HIGH_REASONING_COMPLETION_TOKENS)
    if max_tokens is not None:
        options["max_tokens"] = max_tokens
    return options


def evidence_correction_options() -> dict[str, Any]:
    """Use the lowest supported reasoning setting for bounded extraction."""

    options = synthesis_request_options()
    if options["model"] in PINNED_SYNTHESIS_MODELS:
        options["reasoning"] = {"effort": "minimal"}
    else:
        options["temperature"] = 0
        options["reasoning"] = {"max_tokens": 0}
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


@dataclass
class _Run:
    """Keep late replies and deferred rejections attached to their original report."""

    calls: list[ModelCall]
    paid_attempts: set[ModelRoutePurpose] = data_field(default_factory=set)
    searches: list[tuple[ModelRetryableError, Event]] = data_field(default_factory=list)

    def claim_searches(self, rejections: tuple[ModelRetryableError, ...]) -> Event:
        events = [
            event
            for error, event in self.searches
            if any(error is rejected for rejected in rejections)
        ]
        if not events or len(events) != len(rejections) or len(set(events)) != 1:
            raise ModelRequestRejectedError("Missing active research rejection")
        self.searches.clear()
        return events[0]


class ModelClient:
    """Native OpenRouter adapter with the message surface used by the app."""

    def __init__(
        self,
        base_url: str | None = None,
        timeout: float = 180.0,
        api_key: str | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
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
        self._clock = clock
        self._sleep = sleep
        self._api_key = key
        self._http_client_lock = Lock()
        self._http_client: httpx.Client | None = None
        # The run that owns this client binds its own log; appends are atomic,
        # so the concurrent research requests need no lock.
        self._run = _Run([])
        self._budget_lock = Lock()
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

    @property
    def call_log(self) -> list[ModelCall]:
        return self._run.calls

    def bind_call_log(self, calls: list[ModelCall]) -> list[ModelCall]:
        """Record every following request attempt into `calls` and return it."""
        with self._budget_lock:
            if self.call_log is not calls:
                self._run = _Run(calls)
        return calls

    def _reserve_backup(
        self,
        run: _Run,
        purpose: ModelRoutePurpose | None,
        rejections: tuple[ModelRetryableError, ...],
        access_denied: Event | None,
    ) -> Event | None:
        """Claim one attempt against the same live run, including correction passes."""
        with self._budget_lock:
            if run is not self._run or purpose is None or purpose in run.paid_attempts:
                raise ModelRequestRejectedError("Backup budget unavailable")
            if purpose == ModelRoutePurpose.RESEARCH:
                access_denied = run.claim_searches(rejections)
            run.paid_attempts.add(purpose)
            return access_denied

    def _remember_search(
        self, run: _Run, request: dict[str, Any], error: ModelClientError, denied: Event | None
    ) -> None:
        tools = request.get("tools", [])
        if (
            not isinstance(error, ModelRetryableError)
            or denied is None
            or len(tools) != 1
            or tools[0].get("type") != "openrouter:web_search"
        ):
            return
        with self._budget_lock:
            if run is self._run and not denied.is_set():
                run.searches.append((error, denied))

    def spending_limit_exhausted(self) -> bool | None:
        """Check the active key once. Unknown metadata must not disable scoring."""
        try:
            response = self._send(
                "GET",
                "/key",
                ends_at=self._clock() + SPENDING_CHECK_SECONDS,
                headers=self._headers(),
                timeout=min(self.timeout, 2.0),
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
        self,
        *,
        access_denied: Event | None = None,
        deadline: float | None = None,
        **kwargs: Any,
    ) -> SimpleNamespace:
        """Generate a message through OpenRouter's Chat Completions API."""
        return self._dispatch(kwargs, access_denied=access_denied, deadline=deadline)

    def recover_research(
        self,
        rejected: dict[int, ModelRetryableError],
        *,
        options: ResearchOptions,
        passages: dict[str, str],
    ) -> SimpleNamespace:
        """Select admitted passages only for this report's rejected search requests."""
        route = research_request_options()
        if not route.get("paid_fallback_model") or not rejected:
            raise ModelRequestRejectedError("Missing configured research recovery")
        try:
            selection = paid_backup.selection_request(options, tuple(rejected), passages)
        except ValueError as error:
            raise ModelRequestRejectedError("Invalid research recovery input") from error
        return self._dispatch(
            {**route, **selection},
            access_denied=None,
            rejections=tuple(rejected.values()),
        )

    @staticmethod
    def _candidates(
        kwargs: dict[str, Any],
        purpose: ModelRoutePurpose | None,
        resume_research: bool,
    ) -> tuple[list[str], str | None]:
        fallback_models = [
            str(model).strip()
            for model in kwargs.get("fallback_models") or []
            if str(model).strip()
        ]
        primary = resolve_model_name(kwargs.get("model"))
        if paid_backup.MODEL in fallback_models:
            raise ModelRequestRejectedError("Backup requires a configured authoring route")
        if "free_fallback_model" not in kwargs and "paid_fallback_model" not in kwargs:
            return list(dict.fromkeys([primary, *fallback_models])), None
        if fallback_models or purpose not in (
            ModelRoutePurpose.RESEARCH,
            ModelRoutePurpose.SYNTHESIS,
        ):
            raise ModelRequestRejectedError("Conflicting model routes")
        expected = (
            research_request_options()
            if purpose == ModelRoutePurpose.RESEARCH
            else synthesis_request_options()
        )
        alternate = kwargs.get("free_fallback_model") or kwargs.get("paid_fallback_model")
        if not alternate or any(
            kwargs.get(key) != expected.get(key)
            for key in ("model", "free_fallback_model", "paid_fallback_model", "provider")
        ):
            raise ModelRequestRejectedError("Unconfigured model route")
        if resume_research:
            return [alternate], alternate
        # Search prompts require a tool. Paid research resumes with admitted evidence
        # only, and tool-dependent section enhancements have no safe alternate.
        if alternate == paid_backup.MODEL and (
            purpose == ModelRoutePurpose.RESEARCH or kwargs.get("tools")
        ):
            return [primary], alternate
        return [primary, alternate], alternate

    def _dispatch(
        self,
        kwargs: dict[str, Any],
        *,
        access_denied: Event | None,
        rejections: tuple[ModelRetryableError, ...] = (),
        deadline: float | None = None,
    ) -> SimpleNamespace:
        run = self._run
        route_purpose = (
            ModelRoutePurpose(kwargs["route_purpose"])
            if kwargs.get("route_purpose") is not None
            else None
        )
        candidates, alternate = self._candidates(kwargs, route_purpose, bool(rejections))
        attempt_limit = 1 if alternate else EMPTY_RESPONSE_RETRIES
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
        last_error: ModelClientError | None = None

        for selected_model in candidates:
            paid = alternate == selected_model == paid_backup.MODEL
            candidate_request = self._candidate_request(
                request,
                primary_model=primary_model,
                selected_model=selected_model,
                alternate=alternate,
            )
            state = ModelAttemptState(
                requested_model=primary_model,
                selected_model=selected_model,
                max_tokens=int(request["max_tokens"]),
            )
            while state.attempt < attempt_limit:
                # Another section can be refused while a fallback or retry is pending.
                # A suppressed request must not appear in the provider call log.
                if paid:
                    access_denied = self._reserve_backup(
                        run, route_purpose, rejections, access_denied
                    )
                if access_denied is not None and access_denied.is_set():
                    raise ModelAccessDeniedError()
                attempt_request = dict(candidate_request)
                attempt_request["max_tokens"] = state.max_tokens
                if state.attempt > 0 and not attempt_request.get("session_id"):
                    attempt_request["session_id"] = f"sentrysearch-empty-retry-{uuid4().hex}"
                started_at = self._clock()
                body: dict[str, Any] = {}
                cost_usd = None
                try:
                    response = self._post(
                        attempt_request,
                        reject_duplicates=bool(alternate),
                        deadline=deadline,
                    )
                    body = self._response_body(
                        response,
                        reject_duplicates=bool(alternate),
                        exact_cost=selected_model == alternate,
                    )
                    if paid and paid_backup.valid_receipt(body, state.max_tokens):
                        cost_usd = float(body["usage"]["cost"])
                    self._raise_payload_error(body, response)
                    if alternate:
                        _validate_authoring_response(body, attempt_request, alternate)
                    if paid and cost_usd is None:
                        raise ModelRequestRejectedError("Invalid OpenRouter backup receipt")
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
                        retry_delay = EMPTY_RESPONSE_RETRY_DELAY * (state.attempt + 1)
                        within_deadline = (
                            deadline is None or (deadline - self._clock()) > retry_delay
                        )
                        if (
                            state.attempt + 1 < attempt_limit
                            and next_max_tokens > state.max_tokens
                            and within_deadline
                        ):
                            self._record_failed_attempt(
                                run,
                                route_purpose,
                                requested_model=state.requested_model,
                                selected_model=state.selected_model,
                                provider=attempt_request.get("provider"),
                                error=length_error,
                                started_at=started_at,
                                ended_at=self._clock(),
                            )
                            state.max_tokens = next_max_tokens
                            state.attempt += 1
                            self._sleep(retry_delay)
                            continue
                        raise length_error

                    text = self._extract_text(choice)
                    if not text:
                        empty_error = ModelOutputError(
                            "OpenRouter response did not include text output"
                        )
                        retry_delay = EMPTY_RESPONSE_RETRY_DELAY * (state.attempt + 1)
                        within_deadline = (
                            deadline is None or (deadline - self._clock()) > retry_delay
                        )
                        if state.attempt + 1 < attempt_limit and within_deadline:
                            self._record_failed_attempt(
                                run,
                                route_purpose,
                                requested_model=state.requested_model,
                                selected_model=state.selected_model,
                                provider=attempt_request.get("provider"),
                                error=empty_error,
                                started_at=started_at,
                                ended_at=self._clock(),
                            )
                            state.attempt += 1
                            self._sleep(retry_delay)
                            continue
                        raise empty_error

                    if paid and response_format is not None:
                        _require_complete_json(text)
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
                        run,
                        route_purpose,
                        requested_model=state.requested_model,
                        selected_model=state.selected_model,
                        provider=attempt_request.get("provider"),
                        error=error,
                        started_at=started_at,
                        ended_at=self._clock(),
                        cost_usd=cost_usd,
                        actual_model=str(body.get("model") or "") if alternate else "",
                        actual_provider=str(body.get("provider") or "") if alternate else "",
                    )
                    if not isinstance(error, (ModelRetryableError, ModelUnavailableError)):
                        raise
                    if alternate and not confirmed_rejection(error, selected_model):
                        raise
                    if (
                        not paid
                        and alternate == paid_backup.MODEL
                        and route_purpose == ModelRoutePurpose.RESEARCH
                    ):
                        self._remember_search(run, attempt_request, error, access_denied)
                    last_error = error
                    break

                web_search_sources, tool_events, web_search_calls = self._extract_tool_telemetry(
                    body, choice
                )
                usage = self._usage(body, web_search_calls)
                if paid:
                    usage.cost = cost_usd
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
                    ended_at=self._clock(),
                    actual_model=actual_model,
                    provider=provider_name,
                    requested_providers=requested_providers,
                    cost_usd=cost_usd,
                    input_tokens=int(getattr(usage, "input_tokens", 0) or 0),
                    output_tokens=int(getattr(usage, "output_tokens", 0) or 0),
                    cached_tokens=int(getattr(usage, "cached_tokens", 0) or 0),
                    cache_write_tokens=int(getattr(usage, "cache_write_tokens", 0) or 0),
                    reasoning_tokens=int(getattr(usage, "reasoning_tokens", 0) or 0),
                    web_search_calls=int(getattr(usage, "web_search_calls", 0) or 0),
                    total_tokens=int(getattr(usage, "total_tokens", 0) or 0),
                )
                run.calls.append(model_call)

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

    def _candidate_request(
        self,
        request: dict[str, Any],
        *,
        primary_model: str,
        selected_model: str,
        alternate: str | None,
    ) -> dict[str, Any]:
        """Build the request payload for one candidate model in the fallback sequence."""

        if alternate == selected_model == paid_backup.MODEL:
            if self.base_url != DEFAULT_OPENROUTER_BASE_URL:
                raise ModelRequestRejectedError("Backup requires the canonical OpenRouter endpoint")
            try:
                return paid_backup.request_payload(request)
            except ValueError as error:
                raise ModelRequestRejectedError("Unsafe backup request") from error
        candidate_request = dict(request)
        candidate_request["model"] = selected_model
        if selected_model != primary_model:
            fallback_provider = dict(request.get("provider", {}))
            fallback_provider.pop("only", None)
            fallback_provider.pop("allow_fallbacks", None)
            if alternate:
                if request.get("tools"):
                    candidate_request["tools"] = _bounded_alternate_tools(request["tools"])
                if selected_model == GLM_FREE_MODEL and request.get("reasoning") == {
                    "effort": "minimal"
                }:
                    candidate_request["reasoning"] = {"effort": "low"}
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

    @staticmethod
    def _record_failed_attempt(
        run: _Run,
        purpose: ModelRoutePurpose | None,
        *,
        requested_model: str,
        selected_model: str,
        provider: object,
        error: ModelClientError,
        started_at: float,
        ended_at: float | None = None,
        actual_model: str = "",
        actual_provider: str = "",
        cost_usd: float | None = None,
    ) -> None:
        if purpose is None:
            return
        provider_values = provider.get("only") if isinstance(provider, dict) else ()
        if not isinstance(provider_values, (list, tuple)):
            provider_values = ()
        provider_name = ", ".join(str(value) for value in provider_values)
        run.calls.append(
            ModelCall(
                purpose=purpose,
                requested_model=requested_model,
                selected_model=selected_model,
                outcome=ModelRouteAttemptOutcome.FAILED,
                actual_model=actual_model,
                started_at=started_at,
                ended_at=time.monotonic() if ended_at is None else ended_at,
                provider=actual_provider or provider_name,
                error_code=str(error.generation_error_code),
                retryable=bool(error.retryable),
                cost_usd=cost_usd,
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

    def _call_seconds(self, request: dict[str, Any]) -> float:
        """Longest time a healthy reply of the permitted size can take."""
        speed = TOKENS_PER_SECOND.get(request["model"], UNKNOWN_TOKENS_PER_SECOND)
        steps = SEARCH_STEPS if request.get("tools") else 1
        return max(self.timeout, CALL_START_SECONDS + steps * request["max_tokens"] / speed)

    def _send(self, method: str, path: str, *, ends_at: float, **kwargs: Any) -> httpx.Response:
        """Read a whole reply, giving up at ends_at even while bytes keep arriving."""
        with self._get_http_client().stream(method, path, **kwargs) as streamed:
            chunks: list[bytes] = []
            for chunk in streamed.iter_bytes():
                chunks.append(chunk)
                if self._clock() > ends_at:
                    raise httpx.ReadTimeout("Reply was not complete in time")
            # The chunks are already decoded, so drop the headers that describe the wire.
            headers = [
                (key, value)
                for key, value in streamed.headers.raw
                if key.lower() not in {b"content-encoding", b"content-length", b"transfer-encoding"}
            ]
            return httpx.Response(
                streamed.status_code,
                headers=headers,
                content=b"".join(chunks),
                request=streamed.request,
            )

    def _post(
        self,
        request: dict[str, Any],
        *,
        reject_duplicates: bool,
        deadline: float | None = None,
    ) -> httpx.Response:
        post_kwargs: dict[str, Any] = {
            "json": request,
            "headers": self._headers(),
        }
        now = self._clock()
        ends_at = now + self._call_seconds(request)
        if deadline is not None:
            remaining = deadline - now
            if remaining <= 0:
                raise ModelTimeoutError("OpenRouter request exceeded deadline")
            post_kwargs["timeout"] = min(self.timeout, remaining)
            ends_at = min(ends_at, deadline)
        try:
            response = self._send("POST", "/chat/completions", ends_at=ends_at, **post_kwargs)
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
    def _response_body(
        response: httpx.Response, *, reject_duplicates: bool, exact_cost: bool = False
    ) -> dict[str, Any]:
        try:
            body = response.json(
                object_pairs_hook=_unique_fields if reject_duplicates else None,
                parse_float=Decimal if exact_cost else float,
            )
        except (ValueError, RecursionError, InvalidOperation) as error:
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
            parts = split_url(url)
            # A malformed citation cannot be opened or cited, like one without a URL.
            if not url or parts is None:
                continue
            title = str(citation.get("title") or "").strip()
            sources_by_url[url] = {
                "url": url,
                "title": title or parts.netloc or url,
                "page_age": str(
                    citation.get("page_age") or citation.get("published_date") or "unknown"
                ),
                "origin": "url_citation",
            }

        raw_usage = body.get("usage")
        usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
        raw_server_tool_use = _server_tool_use(usage)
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

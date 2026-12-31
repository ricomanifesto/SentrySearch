import json
import time

import httpx
import pytest
from pydantic import BaseModel

from src.core.openrouter_client import (
    ModelClient,
    ModelClientError,
    ModelRateLimitError,
    ModelRequestRejectedError,
    ModelRetryableError,
    evaluation_request_options,
    research_request_options,
    resolve_evaluation_model_name,
    resolve_model_name,
    resolve_synthesis_model_name,
    synthesis_request_options,
)
from src.domain.model_routes import ModelRoutePurpose


class StructuredResult(BaseModel):
    value: str


def chat_response(
    text: str,
    *,
    annotations=None,
    finish_reason: str = "stop",
    prompt_tokens: int = 10,
    completion_tokens: int = 20,
    cached_tokens: int = 0,
    cache_write_tokens: int = 0,
    reasoning_tokens: int = 0,
    web_search_requests: int = 0,
    model: str = "google/gemma-4-26b-a4b-it:free",
):
    return {
        "id": "gen-test",
        "object": "chat.completion",
        "model": model,
        "provider": "TestProvider",
        "choices": [
            {
                "index": 0,
                "finish_reason": finish_reason,
                "message": {
                    "role": "assistant",
                    "content": text,
                    "annotations": annotations or [],
                },
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "prompt_tokens_details": {
                "cached_tokens": cached_tokens,
                "cache_write_tokens": cache_write_tokens,
            },
            "completion_tokens_details": {"reasoning_tokens": reasoning_tokens},
            "server_tool_use": {"web_search_requests": web_search_requests},
        },
    }


def model_client(outcomes, requests=None, *, sleep=time.sleep):
    queued = list(outcomes)

    def handler(request: httpx.Request) -> httpx.Response:
        if requests is not None:
            requests.append(request)
        status_code, body, headers = queued.pop(0)
        return httpx.Response(status_code, request=request, json=body, headers=headers)

    return ModelClient(
        base_url="https://openrouter.test/api/v1",
        api_key="test-key",
        transport=httpx.MockTransport(handler),
        sleep=sleep,
    )


def test_authoring_models_can_be_overridden_independently(monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_MODEL", "example/researcher")
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_MODEL", "example/author")
    monkeypatch.setenv("SENTRYSEARCH_EVALUATION_MODEL", "example/evaluator")

    assert resolve_model_name() == "example/researcher"
    assert resolve_synthesis_model_name() == "example/author"
    assert resolve_evaluation_model_name() == "example/evaluator"
    assert research_request_options() == {
        "model": "example/researcher",
        "route_purpose": "research",
        "reasoning": {"max_tokens": 1024},
        "max_tokens": 4096,
    }
    assert synthesis_request_options() == {
        "model": "example/author",
        "route_purpose": "synthesis",
    }
    assert evaluation_request_options() == {
        "model": "example/evaluator",
        "route_purpose": "evaluation",
    }


def test_default_authoring_models_are_pinned_to_google_ai_studio(monkeypatch):
    monkeypatch.delenv("SENTRYSEARCH_MODEL", raising=False)
    monkeypatch.delenv("SENTRYSEARCH_SYNTHESIS_MODEL", raising=False)
    monkeypatch.delenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", raising=False)
    monkeypatch.delenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", raising=False)

    assert research_request_options() == {
        "model": "google/gemini-3.5-flash-lite",
        "paid_fallback_model": "deepseek/deepseek-v4.1-flash-1214",
        "route_purpose": "research",
        "reasoning": {"effort": "high"},
        "max_tokens": 16384,
        "provider": {
            "only": ["google-ai-studio"],
            "allow_fallbacks": False,
        },
    }
    assert synthesis_request_options() == {
        "model": "google/gemini-3.5-flash-lite",
        "paid_fallback_model": "deepseek/deepseek-v4.1-flash-1214",
        "route_purpose": "synthesis",
        "reasoning": {"effort": "high"},
        "provider": {
            "only": ["google-ai-studio"],
            "allow_fallbacks": False,
        },
    }


@pytest.mark.parametrize("model", ["google/gemini-2.5-flash"])
def test_authoring_headroom_preserves_nondefault_model_settings(model):
    research = research_request_options(model)
    synthesis = synthesis_request_options(model, max_tokens=4000)

    assert research["reasoning"] == {"max_tokens": 1024}
    assert research["max_tokens"] == 4096
    assert synthesis["max_tokens"] == 4000
    assert "reasoning" not in synthesis
    assert "provider" not in research
    assert "provider" not in synthesis


def test_default_synthesis_headroom_preserves_full_profile_limit():
    assert synthesis_request_options(max_tokens=4000)["max_tokens"] == 16384
    assert synthesis_request_options(max_tokens=4096)["max_tokens"] == 16384
    assert synthesis_request_options(max_tokens=65536)["max_tokens"] == 65536


def test_default_evaluation_model_is_pinned_to_google_ai_studio(monkeypatch):
    monkeypatch.delenv("SENTRYSEARCH_EVALUATION_MODEL", raising=False)

    assert evaluation_request_options() == {
        "model": "google/gemma-4-31b-it:free",
        "route_purpose": "evaluation",
        "fallback_models": ["google/gemma-4-31b-it"],
        "provider": {
            "only": ["google-ai-studio"],
            "allow_fallbacks": False,
        },
    }


def test_model_client_posts_native_openrouter_chat_completion():
    requests = []
    body = chat_response("threat report")
    client = model_client([(200, body, {})], requests)

    result = client.messages.create(
        model="google/gemma-4-26b-a4b-it:free",
        system="You are a threat analyst.",
        messages=[{"role": "user", "content": "Analyze Cobalt Strike"}],
        max_tokens=16_384,
        temperature=0.3,
        session_id="sentrysearch-synthesis-test",
        tools=[{"type": "web_search"}],
    )

    assert len(requests) == 1
    assert requests[0].url == "https://openrouter.test/api/v1/chat/completions"
    assert requests[0].headers["authorization"] == "Bearer test-key"
    assert requests[0].headers["http-referer"] == "https://sentry-search.vercel.app"
    assert requests[0].headers["x-title"] == "SentrySearch"
    assert requests[0].headers["x-openrouter-metadata"] == "enabled"
    request_body = json.loads(requests[0].content)
    assert request_body == {
        "model": "google/gemma-4-26b-a4b-it:free",
        "messages": [
            {"role": "system", "content": "You are a threat analyst."},
            {"role": "user", "content": "Analyze Cobalt Strike"},
        ],
        "max_tokens": 16_384,
        "stream": False,
        "temperature": 0.3,
        "session_id": "sentrysearch-synthesis-test",
        "tools": [
            {
                "type": "openrouter:web_search",
                "parameters": {
                    "engine": "exa",
                    "max_results": 5,
                    "max_total_results": 15,
                    "search_context_size": "medium",
                },
            }
        ],
        "provider": {"require_parameters": True, "sort": "throughput"},
    }
    assert result.content[0].text == "threat report"
    assert result.usage.input_tokens == 10
    assert result.usage.output_tokens == 20


def test_model_client_uses_same_model_paid_fallback_after_rate_limit():
    requests = []
    client = model_client(
        [
            (
                429,
                {
                    "error": {
                        "code": 429,
                        "message": "Free quota exhausted",
                        "metadata": {"error_type": "rate_limit_exceeded"},
                    }
                },
                {},
            ),
            (
                200,
                chat_response(
                    "fallback report",
                    model="google/gemma-4-26b-a4b-it",
                ),
                {},
            ),
        ],
        requests,
    )

    result = client.messages.create(
        model="google/gemma-4-26b-a4b-it:free",
        fallback_models=["google/gemma-4-26b-a4b-it"],
        provider={"only": ["google-ai-studio"], "allow_fallbacks": False},
        messages=[{"role": "user", "content": "Analyze Sliver"}],
        tools=[{"type": "web_search"}],
        route_purpose="synthesis",
    )

    assert result.content[0].text == "fallback report"
    request_bodies = [json.loads(request.content) for request in requests]
    assert [body["model"] for body in request_bodies] == [
        "google/gemma-4-26b-a4b-it:free",
        "google/gemma-4-26b-a4b-it",
    ]
    assert all("fallback_models" not in body for body in request_bodies)
    assert request_bodies[0]["provider"] == {
        "only": ["google-ai-studio"],
        "allow_fallbacks": False,
        "require_parameters": True,
        "sort": "throughput",
    }
    assert request_bodies[1]["provider"] == {
        "require_parameters": True,
        "sort": "throughput",
    }
    assert result.model == "google/gemma-4-26b-a4b-it"
    assert result.provider == "TestProvider"
    assert client.route_provenance(
        ModelRoutePurpose.SYNTHESIS,
        requested_model="google/gemma-4-26b-a4b-it:free",
        requested_providers=("google-ai-studio",),
    ).to_dict() == {
        "requested_models": ["google/gemma-4-26b-a4b-it:free"],
        "requested_providers": ["google-ai-studio"],
        "selected_models": ["google/gemma-4-26b-a4b-it"],
        "actual_models": ["google/gemma-4-26b-a4b-it"],
        "providers": ["TestProvider"],
        "used_fallback": True,
        "request_count": 1,
        "attempts": [
            {
                "requested_model": "google/gemma-4-26b-a4b-it:free",
                "selected_model": "google/gemma-4-26b-a4b-it:free",
                "actual_model": None,
                "provider": "google-ai-studio",
                "outcome": "failed",
                "error_code": "provider_rate_limited",
                "retryable": True,
            },
            {
                "requested_model": "google/gemma-4-26b-a4b-it:free",
                "selected_model": "google/gemma-4-26b-a4b-it",
                "actual_model": "google/gemma-4-26b-a4b-it",
                "provider": "TestProvider",
                "outcome": "succeeded",
                "error_code": None,
                "retryable": False,
            },
        ],
    }


def test_model_client_falls_back_when_pinned_primary_cannot_serve_synthesis():
    requests = []
    client = model_client(
        [
            (
                404,
                {
                    "error": {
                        "code": 404,
                        "message": "No endpoint can serve this request",
                        "metadata": {"error_type": "not_found"},
                    }
                },
                {},
            ),
            (200, chat_response("fallback synthesis"), {}),
        ],
        requests,
    )

    result = client.messages.create(
        model="google/gemma-4-26b-a4b-it:free",
        fallback_models=["google/gemma-4-26b-a4b-it"],
        provider={"only": ["google-ai-studio"], "allow_fallbacks": False},
        messages=[{"role": "user", "content": "Synthesize the report"}],
    )

    assert result.content[0].text == "fallback synthesis"
    request_bodies = [json.loads(request.content) for request in requests]
    assert request_bodies[0]["provider"] == {
        "only": ["google-ai-studio"],
        "allow_fallbacks": False,
    }
    assert "provider" not in request_bodies[1]


def test_model_client_keeps_research_synthesis_and_evaluation_provenance_separate():
    generation_body = chat_response("generated report")
    synthesis_body = chat_response(
        "authored report",
        model="google/gemini-2.5-flash",
    )
    evaluation_body = chat_response(
        "evaluation",
        model="google/gemma-4-31b-it:free",
    )
    client = model_client(
        [
            (200, generation_body, {}),
            (200, synthesis_body, {}),
            (200, evaluation_body, {}),
        ]
    )

    client.messages.create(
        model="google/gemma-4-26b-a4b-it:free",
        route_purpose="research",
        messages=[{"role": "user", "content": "Research"}],
    )
    client.messages.create(
        model="google/gemini-2.5-flash",
        route_purpose="synthesis",
        messages=[{"role": "user", "content": "Author"}],
    )
    client.messages.create(
        model="google/gemma-4-31b-it:free",
        route_purpose="evaluation",
        messages=[{"role": "user", "content": "Evaluate"}],
    )

    research = client.route_provenance(
        ModelRoutePurpose.RESEARCH,
        requested_model="google/gemma-4-26b-a4b-it:free",
    )
    synthesis = client.route_provenance(
        ModelRoutePurpose.SYNTHESIS,
        requested_model="google/gemini-2.5-flash",
    )
    evaluation = client.route_provenance(
        ModelRoutePurpose.EVALUATION,
        requested_model="google/gemma-4-31b-it:free",
    )

    assert research.actual_models == ("google/gemma-4-26b-a4b-it:free",)
    assert research.request_count == 1
    assert synthesis.actual_models == ("google/gemini-2.5-flash",)
    assert synthesis.request_count == 1
    assert evaluation.actual_models == ("google/gemma-4-31b-it:free",)
    assert evaluation.request_count == 1


def test_model_client_sends_strict_schema_and_parses_chat_completion():
    requests = []
    client = model_client([(200, chat_response('{"value":"ok"}'), {})], requests)

    result = client.messages.create(
        messages=[{"role": "user", "content": "Return a value"}],
        response_format=StructuredResult,
        provider={"only": ["google-ai-studio"], "allow_fallbacks": False},
        reasoning={"max_tokens": 0},
    )

    assert result.parsed == StructuredResult(value="ok")
    request_body = json.loads(requests[0].content)
    assert request_body["response_format"]["type"] == "json_schema"
    assert request_body["response_format"]["json_schema"]["name"] == "StructuredResult"
    assert request_body["response_format"]["json_schema"]["strict"] is True
    assert request_body["response_format"]["json_schema"]["schema"] == (
        StructuredResult.model_json_schema()
    )
    assert request_body["provider"] == {
        "only": ["google-ai-studio"],
        "allow_fallbacks": False,
        "require_parameters": True,
        "sort": "throughput",
    }
    assert request_body["reasoning"] == {"max_tokens": 0}


def test_model_client_uses_json_mode_and_preserves_prompt_cache_breakpoint():
    requests = []
    client = model_client(
        [(200, chat_response('{"value":"structured"}', model="google/gemini-3.5-flash-lite"), {})],
        requests,
    )

    result = client.messages.create(
        **synthesis_request_options(),
        messages=[
            {
                "role": "user",
                "content": [
                    {
                        "type": "text",
                        "text": "Evidence dossier",
                        "cache_control": {"type": "ephemeral"},
                    },
                    {"type": "text", "text": "Correction"},
                ],
            }
        ],
        response_format=StructuredResult,
        strict_response_schema=False,
        session_id="sentrysearch-synthesis-stable",
    )

    request_body = json.loads(requests[0].content)
    assert request_body["reasoning"] == {"effort": "high"}
    assert result.parsed is None
    assert result.content[-1].text == '{"value":"structured"}'
    assert request_body["response_format"] == {"type": "json_object"}
    assert request_body["messages"][0]["content"] == [
        {
            "type": "text",
            "text": "Evidence dossier",
            "cache_control": {"type": "ephemeral"},
        },
        {"type": "text", "text": "Correction"},
    ]


def test_model_client_captures_chat_citations():
    annotations = [
        {
            "type": "url_citation",
            "url_citation": {
                "url": "https://example.com/report",
                "title": "Example report",
                "content": "Source excerpt",
            },
        }
    ]
    client = model_client(
        [
            (
                200,
                chat_response(
                    "Evidence-backed research",
                    annotations=annotations,
                    cached_tokens=4,
                    cache_write_tokens=3,
                    reasoning_tokens=7,
                    web_search_requests=2,
                ),
                {},
            )
        ]
    )

    result = client.messages.create(
        messages=[{"role": "user", "content": "Analyze Example Threat"}],
        tools=[{"type": "web_search"}],
    )

    assert result.parsed is None
    assert result.response_id == "gen-test"
    assert result.provider == "TestProvider"
    assert result.web_search_sources == [
        {
            "url": "https://example.com/report",
            "title": "Example report",
            "page_age": "unknown",
            "origin": "url_citation",
        }
    ]
    assert [event["type"] for event in result.tool_events] == [
        "web_search_call",
        "web_search_call",
    ]
    assert result.tool_events[0]["source_count"] == 1
    assert [block.type for block in result.content] == ["text"]
    assert result.usage.cached_tokens == 4
    assert result.usage.cache_write_tokens == 3
    assert result.usage.reasoning_tokens == 7
    assert result.usage.web_search_calls == 2
    assert result.usage.total_tokens == 30


def test_model_client_skips_a_malformed_citation_and_keeps_the_rest():
    annotations = [
        {"type": "url_citation", "url_citation": {"url": url}}
        for url in ("https://evil[.]com/path", "https://example.com/report")
    ]
    client = model_client([(200, chat_response("Research", annotations=annotations), {})])

    result = client.messages.create(
        messages=[{"role": "user", "content": "Analyze Example Threat"}],
        tools=[{"type": "web_search"}],
    )

    assert [source["url"] for source in result.web_search_sources] == ["https://example.com/report"]


def test_model_client_rejects_server_tools_combined_with_structured_output():
    client = model_client([(200, chat_response('{"value":"unused"}'), {})])

    with pytest.raises(ModelClientError, match="separate OpenRouter requests"):
        client.messages.create(
            messages=[{"role": "user", "content": "Research and structure"}],
            tools=[{"type": "web_search"}],
            response_format=StructuredResult,
        )


def test_model_client_maps_http_rate_limit_and_preserves_retry_after():
    client = model_client(
        [
            (
                429,
                {
                    "error": {
                        "code": 429,
                        "message": "Rate limit exceeded",
                        "metadata": {"error_type": "rate_limit_exceeded"},
                    }
                },
                {"Retry-After": "12"},
            )
        ]
    )

    with pytest.raises(ModelRateLimitError) as captured:
        client.messages.create(messages=[{"role": "user", "content": "hello"}])

    assert captured.value.response is not None
    assert captured.value.response.headers["retry-after"] == "12"


def test_model_client_maps_typed_provider_error_to_retryable_failure():
    body = chat_response("")
    body["error"] = {
        "code": 502,
        "message": "Provider returned an empty response",
        "metadata": {"error_type": "provider_unavailable"},
    }
    client = model_client([(200, body, {})])

    with pytest.raises(ModelRetryableError, match="provider_unavailable"):
        client.messages.create(messages=[{"role": "user", "content": "hello"}])


def test_model_client_maps_http_service_unavailable_to_retryable_failure():
    client = model_client(
        [
            (
                503,
                {
                    "error": {
                        "code": 503,
                        "message": "Provider overloaded",
                        "metadata": {"error_type": "provider_overloaded"},
                    }
                },
                {"Retry-After": "5"},
            )
        ]
    )

    with pytest.raises(ModelRetryableError, match="provider_overloaded") as captured:
        client.messages.create(messages=[{"role": "user", "content": "hello"}])

    assert captured.value.response is not None
    assert captured.value.response.headers["retry-after"] == "5"


def test_model_client_maps_http_internal_server_error_to_retryable_failure():
    client = model_client(
        [
            (
                500,
                {"error": {"code": 500, "message": "Provider failed"}},
                {},
            )
        ]
    )

    with pytest.raises(ModelRetryableError, match="HTTP 500"):
        client.messages.create(messages=[{"role": "user", "content": "hello"}])


def test_model_client_classifies_provider_request_rejection_before_inference():
    client = model_client([(400, {"error": {"code": 400, "message": "Invalid argument"}}, {})])

    with pytest.raises(ModelRequestRejectedError, match="HTTP 400") as captured:
        client.messages.create(messages=[{"role": "user", "content": "hello"}])

    assert captured.value.generation_error_code.value == "model_request_rejected"
    assert captured.value.retryable is False


def test_model_client_retries_length_response_with_a_larger_bounded_budget():
    delays: list[float] = []
    requests = []
    client = model_client(
        [
            (200, chat_response('{"value":', finish_reason="length"), {}),
            (200, chat_response('{"value":"recovered"}'), {}),
        ],
        requests,
        sleep=delays.append,
    )

    result = client.messages.create(
        messages=[{"role": "user", "content": "hello"}],
        response_format=StructuredResult,
        max_tokens=2_000,
    )

    assert result.parsed.value == "recovered"
    assert [json.loads(request.content)["max_tokens"] for request in requests] == [2_000, 4_000]
    assert "session_id" not in json.loads(requests[0].content)
    assert json.loads(requests[1].content)["session_id"].startswith("sentrysearch-empty-retry-")
    assert delays == [1.5]


def test_model_client_preserves_caller_session_across_bounded_output_retry():
    delays: list[float] = []
    requests = []
    client = model_client(
        [
            (200, chat_response('{"value":', finish_reason="length"), {}),
            (200, chat_response('{"value":"recovered"}'), {}),
        ],
        requests,
        sleep=delays.append,
    )

    result = client.messages.create(
        messages=[{"role": "user", "content": "hello"}],
        response_format=StructuredResult,
        max_tokens=2_000,
        session_id="sentrysearch-synthesis-stable",
    )

    assert result.parsed.value == "recovered"
    assert [json.loads(request.content)["session_id"] for request in requests] == [
        "sentrysearch-synthesis-stable",
        "sentrysearch-synthesis-stable",
    ]
    assert delays == [1.5]


def test_model_client_does_not_repeat_a_length_response_at_the_token_ceiling():
    requests = []
    client = model_client(
        [(200, chat_response('{"value":', finish_reason="length"), {})],
        requests,
    )

    with pytest.raises(ModelClientError, match="incomplete"):
        client.messages.create(
            messages=[{"role": "user", "content": "hello"}],
            response_format=StructuredResult,
            max_tokens=65_536,
        )

    assert len(requests) == 1


def test_model_client_marks_invalid_structured_output_retryable():
    client = model_client([(200, chat_response("not-json"), {})])

    with pytest.raises(ModelRetryableError, match="structured output was invalid"):
        client.messages.create(
            messages=[{"role": "user", "content": "hello"}],
            response_format=StructuredResult,
        )


def test_model_client_defers_json_mode_validation_to_domain_correction_loop():
    client = model_client([(200, chat_response('{"value": 7}'), {})])

    response = client.messages.create(
        messages=[{"role": "user", "content": "hello"}],
        response_format=StructuredResult,
        strict_response_schema=False,
    )

    assert response.parsed is None
    assert response.content[-1].text == '{"value": 7}'


def test_model_client_rotates_routing_session_for_empty_response_retries():
    delays: list[float] = []
    requests = []
    client = model_client(
        [
            (200, chat_response(""), {}),
            (200, chat_response(""), {}),
            (200, chat_response("recovered report"), {}),
        ],
        requests,
        sleep=delays.append,
    )

    result = client.messages.create(
        messages=[{"role": "user", "content": "go"}],
        tools=[{"type": "web_search"}],
    )

    request_bodies = [json.loads(request.content) for request in requests]
    assert result.content[-1].text == "recovered report"
    assert "session_id" not in request_bodies[0]
    assert request_bodies[1]["session_id"].startswith("sentrysearch-empty-retry-")
    assert request_bodies[2]["session_id"].startswith("sentrysearch-empty-retry-")
    assert request_bodies[1]["session_id"] != request_bodies[2]["session_id"]
    assert delays == [1.5, 3.0]


def test_model_client_requires_openrouter_api_key(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    with pytest.raises(ModelClientError, match="OPENROUTER_API_KEY"):
        ModelClient()


def test_model_requests_reuse_the_shared_verification_context(monkeypatch):
    from src.core import tls

    monkeypatch.setattr(tls, "_context", None)
    verify_contexts = []
    created_clients = []
    client_class = httpx.Client

    def recording_client(**kwargs):
        verify_contexts.append(kwargs.get("verify"))
        created = client_class(**kwargs)
        created_clients.append(created)
        return created

    monkeypatch.setattr("src.core.openrouter_client.httpx.Client", recording_client)
    first_client = model_client(
        [(200, chat_response("first"), {}), (200, chat_response("second"), {})]
    )
    second_client = model_client([(200, chat_response("third"), {})])

    try:
        for _ in range(2):
            first_client.messages.create(
                model="google/gemma-4-26b-a4b-it:free",
                system="You are a threat analyst.",
                messages=[{"role": "user", "content": "Analyze Cobalt Strike"}],
                max_tokens=1024,
            )
        assert len(created_clients) == 1

        second_client.messages.create(
            model="google/gemma-4-26b-a4b-it:free",
            system="You are a threat analyst.",
            messages=[{"role": "user", "content": "Analyze Sliver"}],
            max_tokens=1024,
        )
    finally:
        first_client.close()
        second_client.close()

    shared = tls.default_verify_context()
    assert verify_contexts == [shared, shared]
    assert all(client.is_closed for client in created_clients)


def test_model_client_pools_http_client_across_concurrent_calls_and_context_manager(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    created_clients = []
    client_class = httpx.Client

    def recording_client(**kwargs):
        created = client_class(**kwargs)
        created_clients.append(created)
        return created

    monkeypatch.setattr("src.core.openrouter_client.httpx.Client", recording_client)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, request=request, json=chat_response("parallel ok"))

    with ModelClient(
        base_url="https://openrouter.test/api/v1",
        api_key="test-key",
        transport=httpx.MockTransport(handler),
    ) as client:
        with ThreadPoolExecutor(max_workers=6) as executor:
            results = list(
                executor.map(
                    lambda idx: client.messages.create(
                        messages=[{"role": "user", "content": f"Prompt {idx}"}],
                        max_tokens=256,
                    ),
                    range(12),
                )
            )

    assert len(results) == 12
    assert all(result.content[0].text == "parallel ok" for result in results)
    assert len(created_clients) == 1
    assert created_clients[0].is_closed is True


def test_model_client_falls_back_on_http_200_in_body_provider_error():
    requests = []
    in_body_error = {
        "id": "gen-err",
        "error": {
            "code": 502,
            "message": "Upstream free tier overloaded",
            "metadata": {"error_type": "provider_unavailable"},
        },
    }
    client = model_client(
        [
            (200, in_body_error, {}),
            (
                200,
                chat_response(
                    "fallback evaluation",
                    model="google/gemma-4-31b-it",
                ),
                {},
            ),
        ],
        requests,
    )

    result = client.messages.create(
        **evaluation_request_options("google/gemma-4-31b-it:free"),
        messages=[{"role": "user", "content": "Evaluate section"}],
    )

    assert result.content[0].text == "fallback evaluation"
    assert [json.loads(req.content)["model"] for req in requests] == [
        "google/gemma-4-31b-it:free",
        "google/gemma-4-31b-it",
    ]
    provenance = client.route_provenance(
        ModelRoutePurpose.EVALUATION,
        requested_model="google/gemma-4-31b-it:free",
        requested_providers=("google-ai-studio",),
    ).to_dict()
    assert provenance["used_fallback"] is True
    assert provenance["request_count"] == 1
    assert provenance["attempts"] == [
        {
            "requested_model": "google/gemma-4-31b-it:free",
            "selected_model": "google/gemma-4-31b-it:free",
            "actual_model": None,
            "provider": "google-ai-studio",
            "outcome": "failed",
            "error_code": "provider_unavailable",
            "retryable": True,
        },
        {
            "requested_model": "google/gemma-4-31b-it:free",
            "selected_model": "google/gemma-4-31b-it",
            "actual_model": "google/gemma-4-31b-it",
            "provider": "TestProvider",
            "outcome": "succeeded",
            "error_code": None,
            "retryable": False,
        },
    ]


@pytest.mark.parametrize("finish_reason", ["cancelled", "error"])
def test_model_client_falls_back_on_cancelled_or_error_finish_reason(finish_reason):
    requests = []
    client = model_client(
        [
            (
                200,
                chat_response(
                    "partial",
                    finish_reason=finish_reason,
                    model="google/gemma-4-31b-it:free",
                ),
                {},
            ),
            (
                200,
                chat_response(
                    "fallback complete",
                    model="google/gemma-4-31b-it",
                ),
                {},
            ),
        ],
        requests,
    )

    result = client.messages.create(
        **evaluation_request_options("google/gemma-4-31b-it:free"),
        messages=[{"role": "user", "content": "Evaluate section"}],
    )

    assert result.content[0].text == "fallback complete"
    assert [json.loads(req.content)["model"] for req in requests] == [
        "google/gemma-4-31b-it:free",
        "google/gemma-4-31b-it",
    ]
    provenance = client.route_provenance(
        ModelRoutePurpose.EVALUATION,
        requested_model="google/gemma-4-31b-it:free",
        requested_providers=("google-ai-studio",),
    ).to_dict()
    assert provenance["used_fallback"] is True
    assert len(provenance["attempts"]) == 2
    assert provenance["attempts"][0]["outcome"] == "failed"
    assert provenance["attempts"][0]["error_code"] == "model_output_invalid"
    assert provenance["attempts"][1]["outcome"] == "succeeded"
    assert provenance["attempts"][1]["selected_model"] == "google/gemma-4-31b-it"


def test_model_client_falls_back_after_persistent_empty_text_on_primary():
    delays: list[float] = []
    requests = []
    client = model_client(
        [
            (200, chat_response("", model="google/gemma-4-31b-it:free"), {}),
            (200, chat_response("", model="google/gemma-4-31b-it:free"), {}),
            (200, chat_response("", model="google/gemma-4-31b-it:free"), {}),
            (200, chat_response("fallback text", model="google/gemma-4-31b-it"), {}),
        ],
        requests,
        sleep=delays.append,
    )

    result = client.messages.create(
        **evaluation_request_options("google/gemma-4-31b-it:free"),
        messages=[{"role": "user", "content": "Evaluate section"}],
    )

    assert result.content[0].text == "fallback text"
    assert [json.loads(req.content)["model"] for req in requests] == [
        "google/gemma-4-31b-it:free",
        "google/gemma-4-31b-it:free",
        "google/gemma-4-31b-it:free",
        "google/gemma-4-31b-it",
    ]
    provenance = client.route_provenance(
        ModelRoutePurpose.EVALUATION,
        requested_model="google/gemma-4-31b-it:free",
        requested_providers=("google-ai-studio",),
    ).to_dict()
    assert provenance["used_fallback"] is True
    assert provenance["request_count"] == 1
    assert [attempt["outcome"] for attempt in provenance["attempts"]] == [
        "failed",
        "failed",
        "failed",
        "succeeded",
    ]
    assert provenance["attempts"][-1]["selected_model"] == "google/gemma-4-31b-it"
    assert delays == [1.5, 3.0]


def test_model_client_expands_length_budget_on_primary_before_falling_back():
    delays: list[float] = []
    requests = []
    client = model_client(
        [
            (200, chat_response('{"value":', finish_reason="length"), {}),
            (200, chat_response('{"value":', finish_reason="length"), {}),
            (200, chat_response('{"value":', finish_reason="length"), {}),
            (
                200,
                chat_response('{"value":"from-fallback"}', model="google/gemma-4-31b-it"),
                {},
            ),
        ],
        requests,
        sleep=delays.append,
    )

    result = client.messages.create(
        **evaluation_request_options("google/gemma-4-31b-it:free"),
        messages=[{"role": "user", "content": "Evaluate section"}],
        response_format=StructuredResult,
        max_tokens=16_384,
    )

    assert result.parsed == StructuredResult(value="from-fallback")
    bodies = [json.loads(req.content) for req in requests]
    assert [(body["model"], body["max_tokens"]) for body in bodies] == [
        ("google/gemma-4-31b-it:free", 16_384),
        ("google/gemma-4-31b-it:free", 32_768),
        ("google/gemma-4-31b-it:free", 65_536),
        ("google/gemma-4-31b-it", 16_384),
    ]
    assert delays == [1.5, 3.0]


@pytest.mark.parametrize("error_type", ["provider_unavailable", "rate_limit_exceeded", "not_found"])
def test_model_client_falls_back_on_http_200_choice_level_in_body_error(error_type):
    requests = []
    choice_error_body = chat_response("", model="google/gemma-4-31b-it:free")
    choice_error_body["choices"][0]["error"] = {
        "code": 502,
        "message": f"Choice error: {error_type}",
        "metadata": {"error_type": error_type},
    }
    client = model_client(
        [
            (200, choice_error_body, {}),
            (200, chat_response("fallback choice ok", model="google/gemma-4-31b-it"), {}),
        ],
        requests,
    )

    result = client.messages.create(
        **evaluation_request_options("google/gemma-4-31b-it:free"),
        messages=[{"role": "user", "content": "Evaluate section"}],
    )

    assert result.content[0].text == "fallback choice ok"
    assert [json.loads(req.content)["model"] for req in requests] == [
        "google/gemma-4-31b-it:free",
        "google/gemma-4-31b-it",
    ]
    provenance = client.route_provenance(
        ModelRoutePurpose.EVALUATION,
        requested_model="google/gemma-4-31b-it:free",
        requested_providers=("google-ai-studio",),
    ).to_dict()
    assert provenance["used_fallback"] is True
    assert len(provenance["attempts"]) == 2
    assert provenance["attempts"][0]["outcome"] == "failed"
    assert provenance["attempts"][1]["outcome"] == "succeeded"


@pytest.mark.parametrize(
    ("status", "error"),
    [
        (403, {"metadata": {"error_type": "rate_limit_exceeded"}}),
        (401, {"error_type": "provider_unavailable"}),
        (200, {"code": 403, "error_type": "timeout"}),
        (200, {"code": "401", "error_type": "not_found"}),
    ],
)
def test_access_refusal_takes_priority_over_retry_hints(status, error):
    requests = []
    client = model_client(
        [
            (status, {"error": {**error, "message": "private-detail"}}, {}),
            (200, chat_response("unexpected fallback"), {}),
        ],
        requests,
    )
    with client, pytest.raises(ModelRequestRejectedError, match="access denied") as exc:
        client.messages.create(**evaluation_request_options(), messages=[])
    assert "private-detail" not in str(exc.value)
    assert exc.value.retryable is False
    assert len(requests) == len(client.call_log) == 1
    assert client.call_log[0].retryable is False


def test_choice_access_refusal_overrides_retryable_envelope():
    requests = []
    body = {
        "error": {"error_type": "rate_limit_exceeded"},
        "choices": [{"error": {"code": 403, "message": "private-detail"}}],
    }
    client = model_client(
        [(200, body, {}), (200, chat_response("unexpected fallback"), {})], requests
    )
    with client, pytest.raises(ModelRequestRejectedError, match="access denied"):
        client.messages.create(**evaluation_request_options(), messages=[])
    assert len(requests) == 1


@pytest.mark.parametrize("status", [200, 400, 503])
def test_unknown_provider_error_details_are_not_logged_by_callers(status):
    body = {"error": {"metadata": {"error_type": "private-detail"}}}
    client = model_client([(status, body, {})])
    with client, pytest.raises(ModelClientError) as caught:
        client.messages.create(messages=[])
    assert "private-detail" not in str(caught.value)


def test_refusal_from_another_section_cancels_pending_evaluator_fallback():
    from threading import Event

    denied = Event()
    requests = []

    def respond(request):
        requests.append(request)
        denied.set()
        return httpx.Response(429, json={"error": {"code": 429}})

    client = ModelClient(api_key="test", transport=httpx.MockTransport(respond))
    with client, pytest.raises(ModelRequestRejectedError, match="access denied"):
        client.messages.create(**evaluation_request_options(), messages=[], access_denied=denied)
    assert len(requests) == len(client.call_log) == 1
    assert client.call_log[0].retryable is True


@pytest.mark.parametrize(
    "data,expected",
    [
        ({"limit_remaining": 0}, True),
        ({"limit_remaining": 1, "effective_budget": {"remaining_usd": -0.01}}, True),
        ({"limit_remaining": None, "effective_budget": {"remaining_usd": 0}}, True),
        ({"limit_remaining": 2.5, "limit": 5, "usage": 100}, False),
        ({"limit_remaining": None, "effective_budget": None}, False),
        ({"limit_remaining": False}, None),
        ({"limit_remaining": "0"}, None),
        ({"effective_budget": ["0"]}, None),
        (None, None),
    ],
)
def test_spending_limit_uses_only_active_budgets(data, expected):
    requests = []
    with model_client([(200, {"data": data}, {})], requests) as client:
        assert client.spending_limit_exhausted() is expected
        assert not client.call_log
    [request] = requests
    assert request.method == "GET"
    assert str(request.url) == "https://openrouter.test/api/v1/key"
    assert request.headers["authorization"] == "Bearer test-key"
    assert not request.content
    assert max(request.extensions["timeout"].values()) <= 3


@pytest.mark.parametrize(
    "status,content",
    [
        (403, b'{"data":{"limit_remaining":0}}'),
        (200, b"private-detail"),
        (200, b'{"data":{"limit_remaining":-Infinity}}'),
    ],
)
def test_unconfirmed_spending_limit_returns_unknown_without_provider_details(
    status, content, caplog
):
    def respond(request):
        return httpx.Response(status, content=content)

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        assert client.spending_limit_exhausted() is None
        assert not client.call_log
    assert "private-detail" not in caplog.text
    assert "test-key" not in caplog.text


@pytest.mark.parametrize("purpose", ["research", "synthesis"])
def test_free_alternate_is_independently_configurable_for_each_authoring_route(
    monkeypatch, purpose
):
    options = {"research": research_request_options, "synthesis": synthesis_request_options}
    before = {name: build() for name, build in options.items()}
    evaluator = evaluation_request_options()
    custom = options[purpose]("example/custom")
    variable = f"SENTRYSEARCH_{purpose.upper()}_FALLBACK_MODEL"
    monkeypatch.setenv(variable, "   ")
    assert options[purpose]()["paid_fallback_model"] == "deepseek/deepseek-v4.1-flash-1214"
    monkeypatch.setenv(variable, " off ")
    assert "free_fallback_model" not in options[purpose]()
    assert "paid_fallback_model" not in options[purpose]()
    for name, build in options.items():
        assert (build() != before[name]) == (name == purpose)
    monkeypatch.setenv(variable, "example/standby:free")
    for name, build in options.items():
        assert (build() != before[name]) == (name == purpose)
    assert options[purpose]("example/custom") == custom
    assert evaluation_request_options() == evaluator
    for invalid in ("example/paid", "example/a,example/b:free", "example/a:online:free"):
        monkeypatch.setenv(variable, invalid)
        with pytest.raises(ModelRequestRejectedError):
            options[purpose]()


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (429, {"error": {"code": 402}}),
        (429, {"error": {"code": "429"}}),
        (429, {"error": {"code": 429, "refusal": "policy"}}),
        (503, {"error": {"code": 503, "usage": {"total_tokens": 1}}}),
        (503, {"error": {"code": 503, "metadata": {"tool_calls": [{}]}}}),
        (503, {"error": {"code": 503, "metadata": {"error": {"code": 403}}}}),
        (503, {"error": {"code": 503, "metadata": {"status": 401}}}),
        (429, {"error": {"code": 429, "metadata": {"type": "quota_exceeded"}}}),
        (503, {"error": {"code": 503, "message": {"refusal": True}}}),
        (
            200,
            {
                **chat_response('{"value":"partial"}', model="google/gemini-3.5-flash-lite"),
                "refusal": "policy",
            },
        ),
        (503, {"error": {"code": 503, "metadata": {"error_type": "timeout"}}}),
        (429, {"error": {"code": 429}, "choices": [{"error": {"code": "403"}}]}),
        (503, {"error": {"code": 503}, "usage": {"total_tokens": 1}}),
        (503, {"error": {"code": 503}, "model": "other/model"}),
        (503, {}),
        (502, {"error": {"code": 502}}),
        (200, {"error": {"code": 429, "error_type": "rate_limit_exceeded"}}),
        (200, chat_response("invalid route", model="other/model")),
        (200, chat_response("", model="google/gemini-3.5-flash-lite")),
        (
            200,
            chat_response(
                "incomplete", model="google/gemini-3.5-flash-lite", finish_reason="length"
            ),
        ),
        (200, chat_response("invalid JSON", model="google/gemini-3.5-flash-lite")),
    ],
)
def test_authoring_never_replays_ambiguous_or_conflicting_responses(monkeypatch, status, body):
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", "example/standby:free")
    requests = []
    with model_client([(status, body, {})], requests) as client, pytest.raises(ModelClientError):
        client.messages.create(
            **synthesis_request_options(), messages=[], response_format=StructuredResult
        )
    assert len(requests) == len(client.call_log) == 1
    assert not client.call_log[0].succeeded


@pytest.mark.parametrize("failure", ["timeout", "connection", "exhausted", "mismatch", "denied"])
def test_research_route_owns_attempt_budget_across_outer_retries(monkeypatch, failure):
    from threading import Event

    from src.core.model_retry import RetryingModelRequests

    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", "example/standby:free")
    requests = []
    denied = Event()

    def respond(request):
        requests.append(json.loads(request.content)["model"])
        if failure == "timeout":
            raise httpx.ReadTimeout("unknown delivery")
        if failure == "connection":
            raise httpx.ReadError("unknown delivery")
        if failure == "denied":
            denied.set()
        if failure == "mismatch" and len(requests) == 2:
            return httpx.Response(200, json=chat_response("unexpected", model="example/paid"))
        return httpx.Response(429, json={"error": {"code": 429}})

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        caller = RetryingModelRequests()
        caller.client = client
        with pytest.raises(ModelClientError):
            caller._request_model(**research_request_options(), messages=[], access_denied=denied)
    expected = ["google/gemini-3.5-flash-lite"]
    if failure in ("exhausted", "mismatch"):
        expected.append("example/standby:free")
    assert requests == [call.selected_model for call in client.call_log] == expected
    assert not any(call.succeeded for call in client.call_log)
    if failure == "mismatch":
        assert client.call_log[-1].actual_model == "example/paid"


@pytest.mark.parametrize(
    "changes",
    [
        {"free_fallback_model": "example/paid"},
        {"free_fallback_model": "example/unconfigured:free"},
        {"model": "example/custom"},
        {"route_purpose": "evaluation"},
        {"fallback_models": ["example/paid"]},
    ],
)
def test_invalid_alternate_options_stop_before_dispatch(monkeypatch, changes):
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", "example/standby:free")
    options = {**synthesis_request_options(), **changes}
    with model_client([]) as client, pytest.raises(ModelRequestRejectedError):
        client.messages.create(**options, messages=[])
    assert not client.call_log


@pytest.mark.parametrize("cost", [0.01, None])
def test_free_alternate_rejects_contradictory_price(monkeypatch, cost):
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", "example/standby:free")
    body = chat_response("recovered", model="example/standby:free")
    body["usage"]["cost"] = cost
    with model_client([(503, {"error": {"code": 503}}, {}), (200, body, {})]) as client:
        with pytest.raises(ModelRequestRejectedError):
            client.messages.create(**synthesis_request_options(), messages=[])
        assert len(client.call_log) == 2
        assert not client.call_log[-1].succeeded
        assert client.call_log[-1].provider == "TestProvider"


@pytest.mark.parametrize("alias", ["openrouter/free:free", "../..:free"])
def test_reject_automatic_or_invalid_route_names(monkeypatch, alias):
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", alias)
    with pytest.raises(ModelRequestRejectedError):
        research_request_options()


@pytest.mark.parametrize("failure", ["filtered", "nested", "duplicate_code", "duplicate_model"])
def test_authoring_refuses_conflicting_completions_and_duplicate_fields(monkeypatch, failure):
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", "example/standby:free")
    requests = []

    def respond(request):
        model = json.loads(request.content)["model"]
        requests.append(model)
        if failure == "duplicate_code" and len(requests) == 1:
            return httpx.Response(429, content=b'{"error":{"code":403,"code":429}}')
        body = chat_response("partial output", model=model)
        if failure == "filtered":
            body["choices"][0]["finish_reason"] = "content_filter"
        if failure == "nested":
            body["choices"][0]["message"]["error"] = {"code": 403}
        if failure == "duplicate_model":
            return httpx.Response(200, content='{"model":"other/model",' + json.dumps(body)[1:])
        return httpx.Response(200, json=body)

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(ModelRequestRejectedError):
            client.messages.create(**research_request_options(), messages=[])
    assert len(requests) == len(client.call_log) == 1
    assert not client.call_log[0].succeeded


@pytest.mark.parametrize(
    "conflict",
    [
        {"native_finish_reason": "MAX_TOKENS"},
        {"native_finish_reason": "SAFETY"},
        {"part": {"type": "refusal", "refusal": "denied"}},
        {"part": {"type": "error", "error": {"code": 403}}},
        {"part": {"type": "text", "text": "", "error": {"code": 403}}},
        {"part": {"type": "text", "text": "", "refusal": "blocked"}},
        {"part": {"type": "tool_call"}},
        {"message": {"tool_calls": [{"type": "function"}]}},
        {"message": {"role": "tool"}},
        {"message": {"status": "failed"}},
        {"part": {"type": "text", "status": "incomplete", "text": ""}},
        {"part": {"type": "text", "blocked": True, "text": ""}},
        {"part": {"type": "text", "text": {"refusal": "blocked"}}},
        {"message": {"finish_reason": "content_filter"}},
        {"message": {"native_finish_reason": "MAX_TOKENS"}},
    ],
)
def test_alternate_rejects_partial_structured_content_before_usage_or_provenance(
    monkeypatch, conflict
):
    from src.domain.model_calls import usage_totals

    alternate = "example/standby:free"
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", alternate)
    body = chat_response("", model=alternate)
    choice = body["choices"][0]
    message = choice["message"]
    message["content"] = [{"type": "text", "text": '{"value":"partial"}'}]
    if "part" in conflict:
        message["content"].append(conflict["part"])
    elif "message" in conflict:
        message.update(conflict["message"])
    else:
        choice.update(conflict)
    with model_client([(429, {"error": {"code": 429}}, {}), (200, body, {})]) as client:
        options = synthesis_request_options()
        with pytest.raises(ModelClientError):
            client.messages.create(**options, messages=[], response_format=StructuredResult)
        route = client.route_provenance("synthesis", requested_model=options["model"])
        assert len(route.attempts) == 2 and not route.request_count
        assert not route.actual_models and not route.selected_models
        assert usage_totals(client.call_log)["total_tokens"] == 0


def test_authoring_accepts_consistent_text_parts_and_native_stop(monkeypatch):
    alternate = "example/standby:free"
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", alternate)
    body = chat_response("", model=alternate)
    choice = body["choices"][0]
    choice["native_finish_reason"] = "STOP"
    choice["message"]["content"] = [
        {"type": "text", "text": '{"value":'},
        {"type": "output_text", "text": '"complete"}'},
    ]
    with model_client([(503, {"error": {"code": 503}}, {}), (200, body, {})]) as client:
        result = client.messages.create(
            **synthesis_request_options(), messages=[], response_format=StructuredResult
        )
        assert result.parsed == StructuredResult(value="complete")


@pytest.mark.parametrize("model", ["google/gemini-helium"])
def test_explicit_gemini_author_keeps_provider_limits_and_recovery(monkeypatch, model):
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_MODEL", model)
    options = synthesis_request_options(max_tokens=4000)
    assert options["model"] == model
    assert options["provider"] == {"only": ["google-ai-studio"], "allow_fallbacks": False}
    assert options["reasoning"] == {"effort": "high"}
    assert options["max_tokens"] == 16384
    assert options["paid_fallback_model"] == "deepseek/deepseek-v4.1-flash-1214"
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL", "off")
    assert "free_fallback_model" not in synthesis_request_options()
    assert "paid_fallback_model" not in synthesis_request_options()


def test_off_restores_primary_only_truncation_retry(monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", "off")
    delays: list[float] = []
    primary = "google/gemini-3.5-flash-lite"
    requests = []
    outcomes = [
        (200, chat_response("partial", model=primary, finish_reason="length"), {}),
        (200, chat_response("complete", model=primary), {}),
    ]
    with model_client(outcomes, requests, sleep=delays.append) as client:
        client.messages.create(**research_request_options(), messages=[])
    sent = [json.loads(request.content) for request in requests]
    assert [item["model"] for item in sent] == [primary, primary]
    assert [item["max_tokens"] for item in sent] == [16384, 32768]
    assert delays == [1.5]


def test_blank_authoring_models_resolve_to_pinned_defaults(monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_MODEL", " ")
    monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_MODEL", "")
    assert research_request_options()["model"] == "google/gemini-3.5-flash-lite"
    assert synthesis_request_options()["model"] == "google/gemini-3.5-flash-lite"


def _search_charge(count=2):
    return {
        "cost": count * 7 / 1000,
        "cost_details": {
            "upstream_inference_cost": None,
            "upstream_inference_prompt_cost": 0,
            "upstream_inference_completions_cost": 0,
            "server_tool_cost": count * 7 / 1000,
        },
        "server_tool_use_details": {
            "web_search_requests": count,
            "tool_calls_requested": count,
            "tool_calls_executed": count,
        },
    }


@pytest.mark.parametrize("field", ["server_tool_use_details", "server_tool_use"])
@pytest.mark.parametrize("cap", [1, 6])
def test_free_standby_accepts_only_bounded_hosted_search_fees(field, cap, monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", "z-ai/glm-5.3:free")
    requests = []
    count = min(cap, 3)
    body = chat_response("research", model="z-ai/glm-5.3:free")
    usage = _search_charge(count)
    usage[field] = usage.pop("server_tool_use_details")
    body["usage"] = usage
    tools = [{"type": "web_search", "parameters": {"max_uses": cap}}]
    with model_client([(503, {"error": {"code": 503}}, {}), (200, body, {})], requests) as client:
        result = client.messages.create(**research_request_options(), messages=[], tools=tools)
        assert client.call_log[-1].web_search_calls == result.usage.web_search_calls == count
        assert len(result.tool_events) == count
    first, second = [json.loads(r.content)["tools"][0]["parameters"] for r in requests]
    assert first["max_uses"] == cap
    assert second == {**first, "max_uses": count}


@pytest.mark.parametrize(
    "changes",
    [
        {"cost": 0.0141},
        {"cost": True},
        {"cost": "0.014"},
        {"cost": 0},
        {"cost_details": {}},
        {"cost_details": {"server_tool_cost": 0.007}},
        {"cost_details": {"server_tool_cost": 0.014, "upstream_inference_prompt_cost": 0.001}},
        {"cost_details": {"server_tool_cost": 0.014, "upstream_inference_completions_cost": True}},
        {"cost_details": {"server_tool_cost": 0.014, "upstream_inference_request_cost": 0.001}},
        {"cost_details": {"server_tool_cost": 0.014, "upstream_inference_cost": 0.001}},
        {"cost_details": {"server_tool_cost": 0.014, "other": 0.001}},
        {"server_tool_use_details": None},
        {"server_tool_use_details": {"web_search_requests": True}},
        {"server_tool_use_details": {"web_search_requests": 2.0}},
        {"server_tool_use_details": {"web_search_requests": 1}},
        {"server_tool_use_details": {"web_search_requests": 2, "web_fetch_requests": 1}},
        {"server_tool_use_details": {"web_search_requests": 2, "tool_calls_executed": 3}},
        {"server_tool_use": {"web_search_requests": 1}},
        _search_charge(4),
    ],
)
def test_free_standby_rejects_inconsistent_search_fees(changes, monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", "z-ai/glm-5.3:free")
    requests = []
    body = chat_response("research", model="z-ai/glm-5.3:free")
    body["usage"] = {**_search_charge(), **changes}
    outcomes = [(429, {"error": {"code": 429}}, {}), (200, body, {})]
    with model_client(outcomes, requests) as client, pytest.raises(ModelRequestRejectedError):
        client.messages.create(
            **research_request_options(), messages=[], tools=[{"type": "web_search"}]
        )
    assert len(requests) == len(client.call_log) == 2
    assert not any(call.succeeded for call in client.call_log)


@pytest.mark.parametrize(
    ("tools", "attempts"),
    [
        ([], 2),
        ([{"type": "web_search", "parameters": {"max_uses": 1}}], 2),
        ([{"type": "web_search", "parameters": {"mode": "deep"}}], 1),
        ([{"type": "web_search", "parameters": {"engine": "native"}}], 1),
        ([{"type": "web_search", "parameters": {"max_results": 11}}], 1),
        ([{"type": "web_search"}, {"type": "openrouter:web_fetch"}], 1),
    ],
)
def test_free_standby_never_accepts_search_fees_outside_the_actual_request(
    tools, attempts, monkeypatch
):
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", "z-ai/glm-5.3:free")
    body = chat_response("research", model="z-ai/glm-5.3:free")
    body["usage"] = _search_charge()
    requests = []
    outcomes = [(429, {"error": {"code": 429}}, {}), (200, body, {})]
    with model_client(outcomes, requests) as client, pytest.raises(ModelRequestRejectedError):
        client.messages.create(**research_request_options(), messages=[], tools=tools)
    assert len(requests) == attempts
    assert not any(call.succeeded for call in client.call_log)


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "0.0140000000000000001"])
def test_free_standby_requires_exact_finite_search_fee(number, monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_RESEARCH_FALLBACK_MODEL", "z-ai/glm-5.3:free")
    body = chat_response("research", model="z-ai/glm-5.3:free")
    body["usage"] = _search_charge()
    body["usage"]["cost"] = "REPLACE_COST"
    responses = iter([(429, {"error": {"code": 429}}), (200, body)])

    def respond(request):
        status, payload = next(responses)
        return httpx.Response(status, content=json.dumps(payload).replace('"REPLACE_COST"', number))

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(ModelRequestRejectedError):
            client.messages.create(
                **research_request_options(), messages=[], tools=[{"type": "web_search"}]
            )
        assert len(client.call_log) == 2
        assert not any(call.succeeded for call in client.call_log)


PAID_BACKUP = "deepseek/deepseek-v4.1-flash-1214"


def paid_completion():
    body = chat_response('{"value":"complete"}', model=PAID_BACKUP)
    body["provider"] = "DigitalOcean"
    body["usage"].update(cost=0.00001, is_byok=False)
    return body


def test_paid_backup_caps_full_context_and_records_discounted_invoice():
    from src.core.generation_run import GenerationRun
    from src.core.performance_metrics import project_metrics

    requests = []

    def respond(request):
        assert str(request.url) == "https://openrouter.ai/api/v1/chat/completions"
        requests.append(json.loads(request.content))
        if len(requests) == 1:
            return httpx.Response(503, json={"error": {"code": 503}})
        return httpx.Response(200, json=paid_completion())

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        response = client.messages.create(
            **synthesis_request_options(),
            max_tokens=65536,
            messages=[
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "evidence", "cache_control": {"type": "ephemeral"}}
                    ],
                }
            ],
            response_format=StructuredResult,
            session_id="original",
            metadata={"private": "metadata"},
            plugins=[{"id": "web"}],
            tool_choice="auto",
        )
    primary, paid = requests
    assert primary["model"] == "google/gemini-3.5-flash-lite"
    assert paid == {
        "model": PAID_BACKUP,
        "provider": {
            "only": ["digitalocean"],
            "allow_fallbacks": False,
            "data_collection": "deny",
            "zdr": True,
            "require_parameters": True,
            "max_price": {"prompt": 0.15, "completion": 0.60, "request": 0, "image": 0},
        },
        "messages": [{"role": "user", "content": "evidence"}],
        "response_format": primary["response_format"],
        "max_tokens": 65536,
        "stream": False,
    }
    assert response.parsed == StructuredResult(value="complete")
    assert client.call_log[-1].cost_usd == 0.00001
    run = GenerationRun(tool_name="Example", model=primary["model"])
    run.start_metrics()
    run.api_ended_clock = run.metrics_started_clock + 1
    assert project_metrics(run, client.call_log).total_cost == 0.00001


@pytest.mark.parametrize(
    "changes",
    [
        {"model": "other/model"},
        {"provider": "other"},
        {"usage": None},
        {"usage": {}},
        {"usage": {"cost": True}},
        {"usage": {"cost": "0.00001"}},
        {"usage": {"cost": -0.001}},
        {"usage": {"cost": 0.00001351}},
        {"usage": {"prompt_tokens": 0}},
        {"usage": {"prompt_tokens": 1048577, "total_tokens": 1048597}},
        {"usage": {"completion_tokens": 16385, "total_tokens": 16395}},
        {"usage": {"completion_tokens": True}},
        {"usage": {"prompt_tokens": 10.0}},
        {"usage": {"total_tokens": 25}},
        {"usage": {"is_byok": True}},
        {"usage": {"is_byok": 0}},
        {"usage": {"cost_details": {"server_tool_cost": 0.00001}}},
        {"usage": {"cost_details": {"upstream_inference_request_cost": 0.00001}}},
        {"usage": {"server_tool_use": {"web_search_requests": 1}}},
        {"usage": {"completion_tokens_details": {"reasoning_tokens": 21}}},
        {"usage": {"prompt_tokens_details": {"cache_write_tokens": 1}}},
        {"usage": {"cost_details": {"other": 0.00001}}},
        {"choices": [{"finish_reason": "length", "message": {"content": "partial"}}]},
        {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"content": "result", "annotations": [{"type": "url_citation"}]},
                }
            ]
        },
    ],
)
def test_paid_backup_fails_closed_on_inconsistent_receipts(changes):
    body = paid_completion()
    if changes.get("usage"):
        body["usage"].update(changes["usage"])
    else:
        body.update(changes)
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        if len(requests) == 1:
            return httpx.Response(429, json={"error": {"code": 429}})
        return httpx.Response(200, json=body)

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(ModelClientError):
            client.messages.create(
                **synthesis_request_options(), messages=[{"content": "evidence"}]
            )
    assert [item["model"] for item in requests] == ["google/gemini-3.5-flash-lite", PAID_BACKUP]
    assert not any(call.succeeded for call in client.call_log)


@pytest.mark.parametrize(
    "failure", ["custom_url", "tools", "cap", "timeout", "ambiguous", "denied", "alternate_failure"]
)
def test_paid_backup_never_replays_on_unknown_completion_or_retries_backup(failure):
    from threading import Event
    from src.core.model_retry import RetryingModelRequests

    denied = Event()
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        if failure == "timeout":
            raise httpx.ReadTimeout("unknown")
        if failure == "denied":
            denied.set()
        if failure == "ambiguous":
            return httpx.Response(429, json={"error": {"code": 429}, "usage": {}})
        return httpx.Response(429, json={"error": {"code": 429}})

    with ModelClient(
        api_key="test-key",
        base_url="https://openrouter.test/api/v1" if failure == "custom_url" else None,
        transport=httpx.MockTransport(respond),
    ) as client:
        caller = RetryingModelRequests()
        caller.client = client
        with pytest.raises(ModelClientError):
            caller._request_model(
                **synthesis_request_options(),
                messages=[{"content": "evidence"}],
                tools=[{"type": "web_search"}] if failure == "tools" else [],
                max_tokens=65537 if failure == "cap" else 100,
                access_denied=denied,
            )
    assert len(requests) == (2 if failure == "alternate_failure" else 1)
    assert len(client.call_log) == len(requests)


def test_paid_synthesis_slot_survives_correction_and_resets_next_report():
    from src.core.openrouter_client import evidence_correction_options

    requests = []

    def respond(request):
        model = json.loads(request.content)["model"]
        requests.append(model)
        if model != PAID_BACKUP:
            return httpx.Response(429, json={"error": {"code": 429}})
        body = paid_completion()
        body["usage"]["cost_details"] = {
            "upstream_inference_cost": None,
            "upstream_inference_prompt_cost": 0.0000015,
            "upstream_inference_completions_cost": 0.000012,
            "server_tool_cost": None,
        }
        return httpx.Response(200, json=body)

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        client.bind_call_log([])
        client.messages.create(**synthesis_request_options(), messages=[{"content": "first"}])
        with pytest.raises(ModelClientError):
            client.messages.create(
                **evidence_correction_options(), messages=[{"content": "correction"}]
            )
        assert len(client.call_log) == 3
        client.bind_call_log([])
        client.messages.create(**synthesis_request_options(), messages=[{"content": "next"}])
        assert len(client.call_log) == 2
    primary = "google/gemini-3.5-flash-lite"
    assert requests == [primary, PAID_BACKUP, primary, primary, PAID_BACKUP]


@pytest.mark.parametrize("content", ['{"value":1', '{"value":1,"value":2}', '{"value":NaN}'])
def test_paid_json_mode_never_repairs_partial_or_ambiguous_backup(content):
    def respond(request):
        if json.loads(request.content)["model"] != PAID_BACKUP:
            return httpx.Response(503, json={"error": {"code": 503}})
        body = paid_completion()
        body["choices"][0]["message"]["content"] = content
        return httpx.Response(200, json=body)

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(ModelClientError):
            client.messages.create(
                **synthesis_request_options(),
                messages=[{"content": "evidence"}],
                response_format=StructuredResult,
                strict_response_schema=False,
            )
        assert len(client.call_log) == 2


@pytest.mark.parametrize(
    "case",
    [
        "stale",
        "late",
        "other_client",
        "synthesis",
        "forged",
        "copied",
        "no_search",
        "no_event",
        "denied",
        "reused",
    ],
)
def test_recovery_rejection_belongs_to_one_live_search(case):
    from threading import Event

    paid_calls = []
    denied = Event()

    def respond(request):
        body = json.loads(request.content)
        if body["model"] == PAID_BACKUP:
            paid_calls.append(body)
            result = paid_completion()
            result["choices"][0]["message"]["content"] = '{"citations":["S1:0123456789abcdef"]}'
            return httpx.Response(200, json=result)
        if case == "late":
            client.bind_call_log([])
        return httpx.Response(503, json={"error": {"code": 503}})

    with (
        ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client,
        ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as other,
    ):
        client.bind_call_log([])
        if case == "forged":
            rejection = ModelRetryableError(
                "made up", response=httpx.Response(503, json={"error": {"code": 503}})
            )
        else:
            options = (
                synthesis_request_options() if case == "synthesis" else research_request_options()
            )
            with pytest.raises(ModelRetryableError) as info:
                client.messages.create(
                    **options,
                    tools=[] if case == "no_search" else [{"type": "web_search"}],
                    messages=[{"content": "research"}],
                    access_denied=None if case == "no_event" else denied,
                )
            rejection = info.value
            if case == "copied":
                rejection = ModelRetryableError("copy", response=rejection.response)
        if case == "denied":
            denied.set()
        if case == "stale":
            client.bind_call_log([])
        target = other if case == "other_client" else client

        def recover():
            from src.core.research_plan import DEFAULT_RESEARCH

            return target.recover_research(
                {0: rejection},
                options=DEFAULT_RESEARCH,
                passages={"S1:0123456789abcdef": "Captured evidence"},
            )

        if case == "reused":
            recover()
            assert len(paid_calls) == 1
            paid_calls.clear()
        with pytest.raises(ModelClientError):
            recover()
        assert not paid_calls


@pytest.mark.parametrize("case", ["length", "malformed", "missing", "byok", "timeout"])
def test_paid_failure_distinguishes_known_charges_from_missing_receipts(case):
    from src.core.generation_run import GenerationRun
    from src.core.performance_metrics import PerformanceTracker, project_metrics

    def respond(request):
        if json.loads(request.content)["model"] != PAID_BACKUP:
            return httpx.Response(429, json={"error": {"code": 429}})
        if case == "timeout":
            raise httpx.ReadTimeout("unknown")
        body = paid_completion()
        body["usage"].update(
            prompt_tokens=100, completion_tokens=10, total_tokens=110, cost=0.00002
        )
        if case == "length":
            body["choices"][0]["finish_reason"] = "length"
        if case == "malformed":
            body["choices"] = []
        if case == "missing":
            del body["usage"]["cost"]
        if case == "byok":
            body["is_byok"] = True
        return httpx.Response(200, json=body)

    with ModelClient(api_key="test-key", transport=httpx.MockTransport(respond)) as client:
        with pytest.raises(ModelClientError):
            client.messages.create(
                **synthesis_request_options(), messages=[{"content": "evidence"}]
            )
    assert len(client.call_log) == 2 and not client.call_log[-1].succeeded
    run = GenerationRun(tool_name="Example", model="google/gemini-3.5-flash-lite")
    metrics = project_metrics(run, client.call_log)
    expected = 0.00002 if case in ("length", "malformed") else None
    assert client.call_log[-1].cost_usd == expected
    assert metrics.reported_inference_cost == metrics.total_cost == expected
    assert PerformanceTracker().generate_evaluation_summary([metrics])["total_cost_usd"] == expected


def test_model_client_stops_empty_retry_without_sleeping_past_monotonic_deadline():
    from src.core.openrouter_client import ModelOutputError

    clock = [100.0]
    sleeps: list[float] = []
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        clock[0] += 9.5
        return httpx.Response(200, json=chat_response(""))

    with ModelClient(
        api_key="test-key",
        transport=httpx.MockTransport(respond),
        clock=lambda: clock[0],
        sleep=sleeps.append,
    ) as client:
        with pytest.raises(ModelOutputError, match="did not include text output"):
            client.messages.create(
                messages=[{"role": "user", "content": "hello"}],
                deadline=110.0,
            )

    assert len(requests) == 1
    assert sleeps == []


class PaddedBody(httpx.SyncByteStream):
    """Send whitespace every three seconds until the answer is ready, on a fake clock."""

    def __init__(self, clock: list[float], *, answer_after: float, payload: bytes) -> None:
        self.clock = clock
        self.answer_after = answer_after
        self.payload = payload
        self.closed = False

    def __iter__(self):
        for _ in range(int(self.answer_after // 3)):
            self.clock[0] += 3
            yield b"\n         \n"
        for start in range(0, len(self.payload), 64):
            yield self.payload[start : start + 64]

    def close(self) -> None:
        self.closed = True


def padded_client(answer_after, *, status=200, headers=None, payload=None, timeout=180.0):
    clock = [1_000.0]
    bodies: list[PaddedBody] = []
    waits = list(answer_after)
    content = json.dumps(chat_response("ready")).encode() if payload is None else payload

    def respond(request: httpx.Request) -> httpx.Response:
        bodies.append(PaddedBody(clock, answer_after=waits.pop(0), payload=content))
        return httpx.Response(status, headers=headers, stream=bodies[-1])

    client = ModelClient(
        api_key="test-key",
        transport=httpx.MockTransport(respond),
        clock=lambda: clock[0],
        sleep=lambda _seconds: None,
        timeout=timeout,
    )
    return client, clock, bodies


def ask(client, **kwargs):
    return client.messages.create(messages=[{"role": "user", "content": "hello"}], **kwargs)


GEMINI = "google/gemini-3.5-flash-lite"
HELIUM = "google/gemini-helium"
BACKUP = "deepseek/deepseek-v4.1-flash-1214"
EVALUATOR = "google/gemma-4-31b-it:free"


@pytest.mark.parametrize(
    ("model", "max_tokens", "limit"),
    [
        (EVALUATOR, 1_000, 180),
        (EVALUATOR, 2_000, 180),
        (EVALUATOR, 8_000, 327),
        (GEMINI, 8_192, 180),
        (GEMINI, 16_384, 224),
        (GEMINI, 65_536, 716),
        (HELIUM, 65_536, 716),
        (BACKUP, 65_536, 2_245),
        ("google/gemma-4-31b-it", 8_000, 327),
        ("vendor/custom", 4_096, 470),
    ],
)
def test_a_reply_kept_open_with_whitespace_ends_at_its_limit(model, max_tokens, limit):
    from src.core.openrouter_client import ModelTimeoutError

    client, clock, bodies = padded_client([30_000])
    with client, pytest.raises(ModelTimeoutError):
        ask(
            client,
            model=model,
            max_tokens=max_tokens,
            route_purpose=ModelRoutePurpose.EVALUATION.value,
        )

    assert limit - 3 <= clock[0] - 1_000 <= limit + 3
    assert len(bodies) == 1
    assert bodies[0].closed
    assert [str(call.error_code) for call in client.call_log] == ["provider_timeout"]


@pytest.mark.parametrize(
    ("model", "max_tokens", "tokens_per_second"),
    [
        # The slowest published speed of each default route.
        (GEMINI, 65_536, 344),
        (HELIUM, 65_536, 217),
        (BACKUP, 65_536, 77),
        (EVALUATOR, 8_000, 35),
    ],
)
def test_the_largest_reply_at_the_slowest_published_speed_is_kept(
    model, max_tokens, tokens_per_second
):
    client, _, _ = padded_client([max_tokens / tokens_per_second + 30])
    with client:
        assert ask(client, model=model, max_tokens=max_tokens).content[0].text == "ready"


def test_a_search_gets_room_for_four_full_steps():
    from src.core.openrouter_client import ModelTimeoutError

    client, clock, _ = padded_client([700, 30_000])
    search = {"model": GEMINI, "max_tokens": 16_384, "tools": [{"type": "web_search"}]}
    with client:
        assert ask(client, **search).content[0].text == "ready"
        started = clock[0]
        with pytest.raises(ModelTimeoutError):
            ask(client, **search)
    assert 713 <= clock[0] - started <= 719


def test_the_total_limit_is_never_shorter_than_the_silence_limit():
    client, _, _ = padded_client([390], timeout=400.0)
    with client:
        assert ask(client, model=EVALUATOR, max_tokens=1_000).content[0].text == "ready"


def test_a_distant_caller_deadline_does_not_extend_the_total_limit():
    from src.core.openrouter_client import ModelTimeoutError

    client, clock, _ = padded_client([30_000])
    with client, pytest.raises(ModelTimeoutError):
        ask(client, model=EVALUATOR, max_tokens=1_000, deadline=20_000.0)
    assert clock[0] <= 1_183


@pytest.mark.parametrize("region", ["Zürich".encode(), "Zürich".encode("latin-1")])
def test_a_header_outside_ascii_does_not_lose_the_reply(region):
    client, _, _ = padded_client([3], headers=[(b"x-region", region)])
    with client:
        assert ask(client).content[0].text == "ready"


def test_a_caller_deadline_also_stops_a_reply_kept_open_with_whitespace():
    from src.core.openrouter_client import ModelTimeoutError

    client, clock, _ = padded_client([30_000])
    with client, pytest.raises(ModelTimeoutError):
        ask(client, deadline=1_030.0)
    assert clock[0] <= 1_033


def test_a_stalled_call_is_asked_again_by_the_retry_policy():
    from src.core.model_retry import call_with_model_retry

    client, clock, bodies = padded_client([30_000, 6])
    with client:
        result = call_with_model_retry(
            lambda: ask(client), operation="test", sleep=lambda _seconds: None
        )
    assert result.content[0].text == "ready"
    assert len(bodies) == 2
    assert clock[0] - 1_000 < 2_000


def test_a_stalled_model_moves_to_the_next_model():
    client, _, bodies = padded_client([30_000, 6])
    with client:
        ask(client, model="vendor/first", fallback_models=["vendor/second"])
    assert client.call_log[-1].selected_model == "vendor/second"
    assert len(bodies) == 2


def test_a_padded_refusal_keeps_its_meaning():
    client, _, bodies = padded_client(
        [6], status=429, headers={"retry-after": "7"}, payload=b'{"error":{"code":429}}'
    )
    with client, pytest.raises(ModelRateLimitError) as error:
        ask(client)
    response = error.value.response
    assert response is not None
    assert response.headers["retry-after"] == "7"
    assert response.json() == {"error": {"code": 429}}
    assert bodies[0].closed


def test_a_compressed_reply_is_still_decoded():
    import gzip

    payload = gzip.compress(json.dumps(chat_response("ready")).encode())
    client, _, _ = padded_client([0], headers={"content-encoding": "gzip"}, payload=payload)
    with client:
        assert ask(client).content[0].text == "ready"


def test_the_spending_check_does_not_wait_for_a_reply_kept_open():
    client, clock, bodies = padded_client([30_000], payload=b'{"data":{"limit_remaining":0}}')
    with client:
        assert client.spending_limit_exhausted() is None
    assert clock[0] <= 1_020
    assert bodies[0].closed


@pytest.mark.parametrize(
    ("field", "reason", "content"),
    [
        ("finish_reason", "content_filter", ""),
        ("finish_reason", "CONTENT_FILTER", "I cannot assist with that."),
        ("finish_reason", "safety", ""),
        ("finish_reason", "SAFETY", ""),
        ("finish_reason", "refusal", ""),
        ("finish_reason", "recitation", ""),
        ("finish_reason", "prohibited_content", ""),
        ("native_finish_reason", "SAFETY", ""),
        ("native_finish_reason", "PROHIBITED_CONTENT", ""),
        ("native_finish_reason", "Recitation", ""),
    ],
)
def test_policy_refusal_stop_reasons_fail_fast_without_retrying_empty_output(
    field, reason, content
):
    from src.core.openrouter_client import EMPTY_RESPONSE_RETRIES

    requests = []
    sleeps = []
    body = chat_response(content, finish_reason="stop" if field != "finish_reason" else reason)
    if field != "finish_reason":
        body["choices"][0][field] = reason

    client = model_client(
        [(200, body, {}) for _ in range(EMPTY_RESPONSE_RETRIES + 1)],
        requests,
        sleep=sleeps.append,
    )
    with client, pytest.raises(ModelRequestRejectedError) as caught:
        client.messages.create(
            model="example/custom-model",
            fallback_models=["example/fallback-model"],
            messages=[{"role": "user", "content": "Analyze sample"}],
            route_purpose="evaluation",
        )

    assert caught.value.retryable is False
    assert len(requests) == 1
    assert sleeps == []
    assert len(client.call_log) == 1
    assert client.call_log[0].retryable is False


@pytest.mark.parametrize("finish_reason", [None, "", "stop"])
def test_empty_output_without_policy_refusal_remains_retryable(finish_reason):
    from src.core.openrouter_client import EMPTY_RESPONSE_RETRIES, ModelOutputError

    requests = []
    sleeps = []
    body = chat_response("")
    if finish_reason is None:
        body["choices"][0].pop("finish_reason", None)
    else:
        body["choices"][0]["finish_reason"] = finish_reason

    client = model_client(
        [(200, body, {}) for _ in range(EMPTY_RESPONSE_RETRIES)],
        requests,
        sleep=sleeps.append,
    )
    with client, pytest.raises(ModelOutputError) as caught:
        client.messages.create(
            model="example/custom-model",
            messages=[{"role": "user", "content": "Analyze sample"}],
            route_purpose="evaluation",
        )

    assert caught.value.retryable is True
    assert len(requests) == EMPTY_RESPONSE_RETRIES
    assert len(sleeps) == EMPTY_RESPONSE_RETRIES - 1

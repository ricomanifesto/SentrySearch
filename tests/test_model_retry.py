from types import SimpleNamespace
from typing import Any

import pytest

from src.core.model_retry import RetryPolicy, RetryingModelRequests, call_with_model_retry
from src.core.openrouter_client import ModelRateLimitError, ModelRetryableError


class RateLimitWithResponse(ModelRateLimitError):
    response: Any


def test_model_retry_uses_bounded_exponential_backoff():
    outcomes = [ModelRetryableError("busy"), ModelRetryableError("busy"), "ok"]
    delays = []

    def request():
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    result = call_with_model_retry(
        request,
        operation="test request",
        policy=RetryPolicy(max_attempts=3, base_delay_seconds=5, max_delay_seconds=120),
        sleep=delays.append,
        jitter=lambda _minimum, _maximum: 1,
    )

    assert result == "ok"
    assert delays == [6, 11]


def test_rate_limit_retry_honors_retry_after_header():
    error = RateLimitWithResponse("busy")
    error.response = SimpleNamespace(headers={"retry-after": "7.5"})
    outcomes = [error, "ok"]
    delays = []

    def request():
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    result = call_with_model_retry(
        request,
        operation="test request",
        sleep=delays.append,
        jitter=lambda _minimum, _maximum: 2,
    )

    assert result == "ok"
    assert delays == [9.5]


def test_rate_limit_retry_caps_retry_after_header():
    error = RateLimitWithResponse("busy")
    error.response = SimpleNamespace(headers={"retry-after": "600"})
    outcomes = [error, "ok"]
    delays = []

    def request():
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    result = call_with_model_retry(
        request,
        operation="test request",
        policy=RetryPolicy(max_delay_seconds=30),
        sleep=delays.append,
        jitter=lambda _minimum, _maximum: 2,
    )

    assert result == "ok"
    assert delays == [30]


def test_rate_limit_retry_does_not_retry_other_failures():
    attempts = 0

    def request():
        nonlocal attempts
        attempts += 1
        raise ValueError("invalid request")

    with pytest.raises(ValueError, match="invalid request"):
        call_with_model_retry(
            request,
            operation="test request",
            sleep=lambda _delay: None,
        )

    assert attempts == 1


def test_retrying_model_requests_accepts_a_single_attempt_stage_policy():
    class Requests(RetryingModelRequests):
        def __init__(self):
            self.attempts = 0
            self.client = SimpleNamespace(messages=SimpleNamespace(create=self.create))

        def create(self, **_kwargs):
            self.attempts += 1
            raise ModelRetryableError("busy")

    requests = Requests()

    with pytest.raises(ModelRetryableError, match="busy"):
        requests._request_model(
            retry_policy=RetryPolicy(max_attempts=1),
            messages=[{"role": "user", "content": "hello"}],
        )

    assert requests.attempts == 1


def test_retry_after_parses_numeric_and_http_date_headers():
    from datetime import datetime, timezone
    from src.core.model_retry import _retry_after_seconds

    num_err = RateLimitWithResponse("busy")
    num_err.response = SimpleNamespace(headers={"retry-after": "12"})
    assert _retry_after_seconds(num_err) == pytest.approx(12.0)

    date_err = RateLimitWithResponse("busy")
    date_err.response = SimpleNamespace(headers={"retry-after": "Sun, 27 Dec 2026 23:45:10 GMT"})
    ref = datetime(2026, 12, 27, 23, 45, 0, tzinfo=timezone.utc)
    assert _retry_after_seconds(date_err, now=ref) == pytest.approx(10.0)

    past_ref = datetime(2026, 12, 27, 23, 46, 0, tzinfo=timezone.utc)
    assert _retry_after_seconds(date_err, now=past_ref) == pytest.approx(0.0)


def test_call_with_model_retry_stops_before_sleeping_when_deadline_exhausted():
    clock = [100.0]
    sleeps: list[float] = []
    attempts = 0

    def request():
        nonlocal attempts
        attempts += 1
        clock[0] += 9.5
        raise ModelRetryableError("transient")

    with pytest.raises(ModelRetryableError, match="transient"):
        call_with_model_retry(
            request,
            operation="deadline-check",
            policy=RetryPolicy(max_attempts=3, base_delay_seconds=5, max_delay_seconds=60),
            sleep=sleeps.append,
            jitter=lambda _lo, _hi: 0.0,
            deadline=110.0,
            clock=lambda: clock[0],
        )

    assert attempts == 1
    assert sleeps == []


def test_section_validator_shares_429_cooldown_and_logs_constant_summary(monkeypatch):
    import src.core.section_sources as section_sources
    import src.core.section_validator as section_validator
    from src.core.section_validator import SectionValidator

    # 1. Shared 429 cooldown across sibling evaluation calls.
    clock = [50.0]
    waits: list[float] = []
    rate_limit = RateLimitWithResponse("rate limited")
    rate_limit.response = SimpleNamespace(headers={"retry-after": "5"})
    responses: list[Any] = [rate_limit, "ok-1", "ok-2"]

    class FakeMessages:
        def create(self, **_kwargs: Any):
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    def fake_sleep(delay: float) -> None:
        waits.append(delay)
        clock[0] += delay

    validator = SectionValidator(
        SimpleNamespace(messages=FakeMessages()),
        monotonic_clock=lambda: clock[0],
        sleep=fake_sleep,
    )
    assert validator._request_evaluation(messages=[]) == "ok-1"
    # Simulate a second worker arriving immediately while cooldown is still active.
    validator._rate_limit_until = clock[0] + 4.0
    assert validator._request_evaluation(messages=[]) == "ok-2"
    assert any(w >= 4.0 for w in waits)

    # 2. Inner-loop debug logging stays constant regardless of block/result counts.
    source_logs: list[tuple[Any, ...]] = []
    validator_logs: list[tuple[Any, ...]] = []
    monkeypatch.setattr(section_sources.logger, "debug", lambda *a, **_kw: source_logs.append(a))
    monkeypatch.setattr(
        section_validator.logger, "debug", lambda *a, **_kw: validator_logs.append(a)
    )

    search_results = [
        SimpleNamespace(
            type="web_search_result",
            url=f"https://vendor-{idx}.example.test/advisory/{idx}",
            title=f"Advisory {idx}",
            page_age="2026-10-01",
        )
        for idx in range(50)
    ]
    blocks = [
        *[SimpleNamespace(type="text", text=f"preamble {i}") for i in range(5)],
        SimpleNamespace(type="web_search_tool_result", content=search_results),
        *[SimpleNamespace(type="text", text=f"post {i}") for i in range(10)],
    ]
    fake_response = SimpleNamespace(content=blocks)
    extracted = validator._extract_web_search_sources_from_response(
        fake_response, "technicalDetails", "ExampleTool"
    )
    assert len(extracted) == 50
    assert len(source_logs) <= 2

    # Exercise _enhance_section_with_web_search block collection & text joining.
    json_blocks = [
        SimpleNamespace(type="web_search_tool_result", content=search_results),
        SimpleNamespace(type="text", text='{"architecture":'),
        SimpleNamespace(type="text", text=' ["component A"]}'),
    ]
    monkeypatch.setattr(
        validator, "_request_model", lambda **_kw: SimpleNamespace(content=json_blocks)
    )
    enhanced = validator._enhance_section_with_web_search("technicalDetails", {}, "ExampleTool")
    assert enhanced == {"architecture": ["component A"]}
    assert len(validator_logs) <= 3

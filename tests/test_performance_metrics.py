from types import SimpleNamespace
from contextvars import copy_context

import pytest

from src.core.performance_metrics import PerformanceTracker
from src.core.trace_exporter import get_trace_exporter


def test_performance_tracker_measures_contract_tools_usage_and_cost(tmp_path):
    tracker = PerformanceTracker(str(tmp_path / "metrics.jsonl"))
    tracker.start_request(
        "Example Threat",
        model="google/gemma-4-26b-a4b-it:free",
    )
    response = SimpleNamespace(
        usage=SimpleNamespace(
            input_tokens=1_000,
            output_tokens=100,
            cached_tokens=200,
            cache_write_tokens=300,
            reasoning_tokens=40,
            total_tokens=1_100,
            web_search_calls=2,
        ),
        tool_events=[],
        web_search_sources=[{"url": "https://one.example"}, {"url": "https://two.example"}],
    )

    tracker.record_api_response(response)
    tracker.record_contract_result(schema_valid=True, source_attested=True)
    metrics = tracker.finish_request()

    assert metrics is not None
    assert metrics.cached_tokens == 200
    assert metrics.cache_write_tokens == 300
    assert metrics.reasoning_tokens == 40
    assert metrics.cache_hit is True
    assert metrics.web_search_calls == 2
    assert metrics.source_count == 2
    assert metrics.schema_valid is True
    assert metrics.source_attested is True
    assert metrics.web_search_cost == pytest.approx(0.014)
    assert metrics.total_cost == pytest.approx(0.014)

    summary = tracker.generate_evaluation_summary([metrics])
    assert summary["response_success_rate"] == 1.0
    assert summary["schema_success_rate"] == 1.0
    assert summary["source_attestation_rate"] == 1.0
    assert summary["avg_reasoning_tokens"] == 40
    assert summary["avg_source_count"] == 2
    assert summary["avg_web_search_calls"] == 2


@pytest.mark.parametrize("model", ["google/gemini-3.5-flash-lite", "google/gemini-2.5-flash"])
def test_performance_tracker_prices_gemini_prompt_cache_usage(tmp_path, model):
    tracker = PerformanceTracker(str(tmp_path / "metrics.jsonl"))
    tracker.start_request(
        "Example Threat",
        model=model,
        cache_enabled=True,
    )
    response = SimpleNamespace(
        usage=SimpleNamespace(
            input_tokens=1_000,
            output_tokens=100,
            cached_tokens=200,
            cache_write_tokens=300,
            reasoning_tokens=0,
            total_tokens=1_100,
            web_search_calls=0,
        ),
        tool_events=[],
        web_search_sources=[],
    )

    tracker.record_api_response(response)
    metrics = tracker.finish_request()

    assert metrics is not None
    assert metrics.cache_enabled is True
    assert metrics.cache_hit is True
    assert metrics.input_cost == pytest.approx(0.00015)
    assert metrics.output_cost == pytest.approx(0.00025)
    assert metrics.cache_read_cost == pytest.approx(0.000006)
    assert metrics.cache_write_cost == pytest.approx(0.000115, abs=1e-9)
    assert metrics.total_cost == pytest.approx(0.000521, abs=1e-9)


def test_performance_tracker_keeps_request_state_local_to_context(tmp_path):
    tracker = PerformanceTracker(str(tmp_path / "metrics.jsonl"))
    first_context = copy_context()
    second_context = copy_context()

    first_id = first_context.run(tracker.start_request, "First")
    second_id = second_context.run(tracker.start_request, "Second")

    assert first_id != second_id
    first_metrics = first_context.run(lambda: tracker.current_metrics)
    second_metrics = second_context.run(lambda: tracker.current_metrics)

    assert first_metrics is not None
    assert second_metrics is not None
    assert first_metrics.query == "First"
    assert second_metrics.query == "Second"
    assert tracker.current_metrics is None


def test_trace_exporter_factory_does_not_share_active_trace(tmp_path):
    first = get_trace_exporter(str(tmp_path / "first"))
    second = get_trace_exporter(str(tmp_path / "second"))

    first.start_trace("First")
    second.start_trace("Second")

    assert first.current_trace is not None
    assert second.current_trace is not None
    assert first is not second
    assert first.current_trace["tool_name"] == "First"
    assert second.current_trace["tool_name"] == "Second"

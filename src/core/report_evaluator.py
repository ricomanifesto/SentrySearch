"""Evaluator-only retry path for an already researched and synthesized report."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Literal, Mapping

from src.core.openrouter_client import create_model_client, evaluation_request_options
from src.core.parallel_section_validator import ParallelSectionValidator
from src.core.recommendation_integrity import validate_quality_recommendations
from src.core.section_validator import (
    apply_recommendation_integrity_gate,
    is_evaluation_assessment_complete,
)
from src.domain.model_routes import ModelRouteProvenance, ModelRoutePurpose


@dataclass(frozen=True, slots=True)
class SavedReportEvaluation:
    """One evaluator-only attempt and the route that actually handled it."""

    profile: dict[str, Any]
    quality_assessment: dict[str, Any]
    evaluation_route: dict[str, Any]
    failure_code: Literal["evaluator_access_denied", "evaluator_budget_exhausted"] | None = None

    @property
    def succeeded(self) -> bool:
        return is_evaluation_assessment_complete(self.quality_assessment)


def _evaluation_route(client: object) -> dict[str, Any]:
    options = evaluation_request_options()
    provider = options.get("provider")
    requested = provider.get("only") if isinstance(provider, Mapping) else ()
    requested_providers = tuple(str(value) for value in requested or ())
    summarize = getattr(client, "route_provenance", None)
    if callable(summarize):
        return summarize(
            ModelRoutePurpose.EVALUATION,
            requested_model=str(options["model"]),
            requested_providers=requested_providers,
        ).to_dict()
    return ModelRouteProvenance.summarize(
        (),
        requested_model=str(options["model"]),
        requested_providers=requested_providers,
    ).to_dict()


def evaluate_saved_report(profile: Mapping[str, Any]) -> SavedReportEvaluation:
    """Re-evaluate stored evidence without repeating web research or synthesis."""

    clean_profile = deepcopy(dict(profile))
    for key in tuple(clean_profile):
        if key.startswith("_"):
            clean_profile.pop(key, None)
    clean_profile.pop("comprehensiveWebSearchSources", None)

    client = create_model_client()
    try:
        # The evaluator owns one call log for this attempt; the evaluation route is
        # projected from it rather than from anything the client accumulated.
        bind = getattr(client, "bind_call_log", None)
        if callable(bind):
            bind([])
        validator = ParallelSectionValidator(client)
        check_limit = getattr(client, "spending_limit_exhausted", None)
        if callable(check_limit) and check_limit() is True:
            return SavedReportEvaluation(
                profile=clean_profile,
                quality_assessment=validator.unavailable_assessment(),
                evaluation_route=_evaluation_route(client),
                failure_code="evaluator_budget_exhausted",
            )
        assessment = validator.validate_complete_profile(
            clean_profile,
            tool_name=None,
            evidence_text=None,
        )
        source_block = clean_profile.get("webSearchSources")
        primary_sources = (
            source_block.get("primarySources") if isinstance(source_block, Mapping) else []
        )
        validate_quality_recommendations(
            assessment,
            primary_sources if isinstance(primary_sources, list) else [],
            clean_profile,
        )
        apply_recommendation_integrity_gate(assessment)
        clean_profile["_quality_assessment"] = assessment
        evaluation_route = _evaluation_route(client)
    finally:
        close_client = getattr(client, "close", None)
        if callable(close_client):
            close_client()
    return SavedReportEvaluation(
        profile=clean_profile,
        quality_assessment=assessment,
        evaluation_route=evaluation_route,
        failure_code=(
            "evaluator_access_denied" if validator.evaluation_access_denied.is_set() else None
        ),
    )

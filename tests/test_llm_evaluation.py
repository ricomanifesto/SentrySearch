from copy import deepcopy
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from src.core.markdown_generator import generate_markdown, render_quality_assessment
from src.core.parallel_section_validator import ParallelSectionValidator, SectionEnhancement
from src.core.report_evaluator import SavedReportEvaluation, evaluate_saved_report
from src.core.section_validator import SectionValidator, should_accept_section_enhancement
from src.core.threat_profile_schema import CommandAndControl, ForensicArtifacts
from src.core.validation_criteria import (
    CONSISTENCY_PROMPT,
    SECTION_CRITERIA,
    ConsistencyEvaluation,
    CriterionSpec,
    JudgeCriterionCheck,
    SectionValidationResult,
    parse_consistency_evaluation_response,
    parse_section_evaluation_response,
    select_profile_sections,
)


def judge_checks_for(
    section_name: str,
    *,
    failed_ids: dict[str, str | None] | None = None,
    omit_ids: set[str] | None = None,
) -> list[dict]:
    failed = failed_ids or {}
    omitted = omit_ids or set()
    checks = []
    for spec in SECTION_CRITERIA[section_name].criteria:
        if spec.check_id in omitted:
            continue
        passed = spec.check_id not in failed
        checks.append(
            {
                "check_id": spec.check_id,
                "passed": passed,
                "finding": None if passed else failed[spec.check_id],
            }
        )
    return checks


def section_judge_payload(
    section_name: str,
    *,
    failed_ids: dict[str, str | None] | None = None,
    omit_ids: set[str] | None = None,
    strengths: list[str] | None = None,
    weaknesses: list[str] | None = None,
    missing_elements: list[str] | None = None,
    improvement_suggestions: list[str] | None = None,
) -> dict:
    return {
        "checks": judge_checks_for(section_name, failed_ids=failed_ids, omit_ids=omit_ids),
        "strengths": strengths if strengths is not None else ["Clear technical structure."],
        "weaknesses": weaknesses if weaknesses is not None else [],
        "missing_elements": missing_elements if missing_elements is not None else [],
        "improvement_suggestions": (
            improvement_suggestions if improvement_suggestions is not None else []
        ),
    }


def evaluated_section(section_name: str, *failed_ids: str) -> dict:
    """Build a comparable result with actual deterministic and judge identities."""

    criteria = SECTION_CRITERIA[section_name]
    content = {key: "Example" for key in criteria.required_fields}
    steps = SectionValidator(None)._run_deterministic_step_checks(section_name, content, criteria)
    for check in steps:
        if check["check_id"] in failed_ids:
            check.update(passed=False, finding="Incomplete section.")
    payload = section_judge_payload(section_name, failed_ids={key: None for key in failed_ids})
    result = parse_section_evaluation_response(
        SimpleNamespace(parsed=payload),
        criteria=criteria,
        section_name=section_name,
        deterministic_checks=steps,
    )
    assert {c["check_id"] for c in result["checks"] if not c["passed"]} == set(failed_ids)
    return result


def v2_section_validation(
    section_name: str,
    *,
    verdict: str = "pass",
    recommendation: str = "PASS",
    checks_passed: int = 6,
    checks_total: int = 6,
    blocking_failures: int = 0,
    advisory_failures: int = 0,
    was_evaluated: bool = True,
    is_critical: bool | None = None,
    checks: list[dict] | None = None,
    improvement_suggestions: list[str] | None = None,
) -> dict:
    critical = SECTION_CRITERIA[section_name].is_critical if is_critical is None else is_critical
    return {
        "section": section_name,
        "is_critical": critical,
        "was_evaluated": was_evaluated,
        "verdict": verdict,
        "recommendation": recommendation,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "blocking_failures": blocking_failures,
        "advisory_failures": advisory_failures,
        "checks": checks if checks is not None else [],
        "strengths": [],
        "weaknesses": [],
        "missing_elements": [],
        "improvement_suggestions": improvement_suggestions or [],
    }


def consistency_payload(
    *,
    timeline_consistent: bool = True,
    technical_claims_consistent: bool = True,
    terminology_consistent: bool = True,
    evidence_boundaries_respected: bool = True,
    inconsistencies: list[str] | None = None,
    recommendations: list[str] | None = None,
) -> ConsistencyEvaluation:
    return ConsistencyEvaluation(
        timeline_consistent=timeline_consistent,
        technical_claims_consistent=technical_claims_consistent,
        terminology_consistent=terminology_consistent,
        evidence_boundaries_respected=evidence_boundaries_respected,
        inconsistencies=inconsistencies or [],
        recommendations=recommendations or [],
    )


def populated_technical_details() -> dict:
    return {
        "architecture": "Modular client-server backdoor implemented in C++ with TLS transport.",
        "operatingSystems": ["Windows 10", "Windows Server 2019"],
        "capabilities": ["Remote shell execution", "Encrypted file staging"],
        "dependencies": ["WinHTTP", "OpenSSL 3.0"],
    }


def test_every_section_criteria_defines_typed_binary_criterion_specs():
    assert len(SECTION_CRITERIA) == 7
    for section_name, criteria in SECTION_CRITERIA.items():
        assert len(criteria.criteria) >= 3, section_name
        check_ids = [spec.check_id for spec in criteria.criteria]
        assert len(check_ids) == len(set(check_ids)), section_name
        assert all(isinstance(spec, CriterionSpec) for spec in criteria.criteria)
        assert all(spec.severity in {"blocking", "advisory"} for spec in criteria.criteria)
        assert any(spec.severity == "blocking" for spec in criteria.criteria), section_name


def test_section_validation_result_forbids_legacy_likert_fields_and_bounds_narratives():
    schema = SectionValidationResult.model_json_schema()

    assert "scores" not in schema["properties"]
    assert "recommendation" not in schema["properties"]
    assert "verdict" not in schema["properties"]
    for field_name in (
        "strengths",
        "weaknesses",
        "missing_elements",
        "improvement_suggestions",
    ):
        field_schema = schema["properties"][field_name]
        assert field_schema["maxItems"] == 3
        assert field_schema["items"]["maxLength"] == 240

    payload = section_judge_payload("technicalDetails")
    payload["scores"] = {"overall": 4.5}
    with pytest.raises(ValidationError):
        SectionValidationResult.model_validate(payload)


def test_consistency_prompt_uses_binary_checks_instead_of_five_point_scale():
    assert "0 to 5" not in CONSISTENCY_PROMPT
    assert "timeline_consistent" in CONSISTENCY_PROMPT
    assert "technical_claims_consistent" in CONSISTENCY_PROMPT
    assert "terminology_consistent" in CONSISTENCY_PROMPT
    assert "evidence_boundaries_respected" in CONSISTENCY_PROMPT


def test_failed_judge_check_with_blank_finding_receives_deterministic_finding():
    check = JudgeCriterionCheck.model_validate(
        {"check_id": "technical_specificity", "passed": False, "finding": "   "}
    )

    assert check.passed is False
    assert isinstance(check.finding, str)
    assert check.finding.strip() != ""

    payload = section_judge_payload(
        "technicalDetails",
        failed_ids={"technical_specificity": ""},
    )
    response = SimpleNamespace(parsed=SectionValidationResult.model_validate(payload))

    parsed = parse_section_evaluation_response(
        response,
        criteria=SECTION_CRITERIA["technicalDetails"],
        section_name="technicalDetails",
        deterministic_checks=[],
    )

    failed_check = next(
        item for item in parsed["checks"] if item["check_id"] == "technical_specificity"
    )
    assert failed_check["passed"] is False
    assert failed_check["finding"]


def test_omitted_expected_judge_check_id_fails_closed():
    criteria = SECTION_CRITERIA["technicalDetails"]
    omitted_id = criteria.criteria[0].check_id
    payload = section_judge_payload("technicalDetails", omit_ids={omitted_id})
    response = SimpleNamespace(parsed=SectionValidationResult.model_validate(payload))

    parsed = parse_section_evaluation_response(
        response,
        criteria=criteria,
        section_name="technicalDetails",
        deterministic_checks=[],
    )

    omitted_check = next(item for item in parsed["checks"] if item["check_id"] == omitted_id)
    assert omitted_check["passed"] is False
    assert omitted_check["source"] == "judge"
    assert omitted_check["finding"]
    assert "omitted" in omitted_check["finding"].lower()
    assert parsed["verdict"] == "fail"
    assert parsed["recommendation"] == "RETRY"
    assert parsed["blocking_failures"] == 1


def test_deterministic_missing_required_fields_fails_section_even_when_judge_passes_all():
    class Messages:
        def create(self, **kwargs):
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("technicalDetails")
                )
            )

    validator = SectionValidator(SimpleNamespace(messages=Messages()))

    result = validator.validate_section(
        "technicalDetails",
        {
            "architecture": "Modular client-server design.",
            "operatingSystems": ["Windows"],
            "capabilities": [],
            "dependencies": [],
        },
    )

    required_check = next(
        check for check in result["checks"] if check["check_id"] == "required_fields_populated"
    )
    assert required_check["source"] == "deterministic"
    assert required_check["severity"] == "blocking"
    assert required_check["passed"] is False
    assert "capabilities" in required_check["finding"]
    assert "dependencies" in required_check["finding"]
    assert result["verdict"] == "fail"
    assert result["recommendation"] == "RETRY"
    assert result["blocking_failures"] == 1


def test_deterministic_placeholder_filler_catches_boilerplate_without_false_positives():
    class Messages:
        def create(self, **kwargs):
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("technicalDetails")
                )
            )

    validator = SectionValidator(SimpleNamespace(messages=Messages()))

    boilerplate_result = validator.validate_section(
        "technicalDetails",
        {
            "architecture": "No verified information found in available sources.",
            "operatingSystems": ["Windows 11"],
            "capabilities": ["TBD"],
            "dependencies": ["WinHTTP"],
        },
    )
    placeholder_check = next(
        check
        for check in boilerplate_result["checks"]
        if check["check_id"] == "no_placeholder_filler"
    )
    assert placeholder_check["source"] == "deterministic"
    assert placeholder_check["passed"] is False
    assert boilerplate_result["verdict"] == "fail"

    legit_result = validator.validate_section(
        "technicalDetails",
        {
            "architecture": "Exploits a zero-day kernel race condition used by an unknown attacker.",
            "operatingSystems": ["Windows 11"],
            "capabilities": ["Memory-only loader with unknown obfuscation key"],
            "dependencies": ["ntdll.dll"],
        },
    )
    legit_check = next(
        check for check in legit_result["checks"] if check["check_id"] == "no_placeholder_filler"
    )
    assert legit_check["passed"] is True
    assert legit_result["verdict"] == "pass"


def test_blocked_evidence_admissibility_fails_evaluation_gate_deterministically():
    class Messages:
        def create(self, **kwargs):
            if kwargs["response_format"] is ConsistencyEvaluation:
                return SimpleNamespace(parsed=consistency_payload())
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("webSearchSources")
                )
            )

    validator = SectionValidator(SimpleNamespace(messages=Messages()))
    profile = {
        "evidenceAdmissibility": {
            "status": "blocked",
            "blockingFindings": ["Operational indicator came from an excluded source."],
        },
        "webSearchSources": {
            "searchQueriesUsed": ["example malware analysis"],
            "primarySources": [{"url": "https://example.com/report", "title": "Report"}],
            "searchStrategy": "Reviewed primary vendor reports.",
        },
    }

    result = validator.validate_complete_profile(profile)

    assert result["evaluation_schema_version"] == 2
    assert result["verdict"] == "fail"
    assert result["blocking_failures"] >= 1
    assert any("blocked" in issue.lower() for issue in result["critical_issues"])
    ws_checks = result["section_validations"]["webSearchSources"]["checks"]
    admissibility_check = next(
        check for check in ws_checks if check["check_id"] == "evidence_admissibility_gate"
    )
    assert admissibility_check["source"] == "deterministic"
    assert admissibility_check["severity"] == "blocking"
    assert admissibility_check["passed"] is False


def test_select_profile_sections_reports_sections_without_a_rubric():
    profile = {
        "coreMetadata": {"name": "Example"},
        "technicalDetails": {"architecture": "client-server"},
        "toolOverview": {"description": "Example tool"},
        "detectionAndMitigation": {"iocs": {}},
        "_quality_assessment": {"evaluation_schema_version": 2, "verdict": "pass"},
    }

    selected, skipped = select_profile_sections(profile)

    assert list(selected) == ["technicalDetails", "detectionAndMitigation"]
    assert skipped == ["toolOverview"]


def test_validate_section_uses_the_structured_binary_evaluation_contract():
    class Messages:
        def __init__(self):
            self.request: dict | None = None

        def create(self, **kwargs):
            self.request = kwargs
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("technicalDetails")
                )
            )

    messages = Messages()
    validator = SectionValidator(SimpleNamespace(messages=messages))

    result = validator.validate_section("technicalDetails", populated_technical_details())

    assert messages.request is not None
    assert messages.request["model"] == "google/gemma-4-31b-it:free"
    assert messages.request["provider"] == {
        "only": ["google-ai-studio"],
        "allow_fallbacks": False,
    }
    assert messages.request["response_format"] is SectionValidationResult
    assert result["section"] == "technicalDetails"
    assert result["is_critical"] is True
    assert result["was_evaluated"] is True
    assert result["verdict"] == "pass"
    assert result["recommendation"] == "PASS"
    assert result["blocking_failures"] == 0
    assert result["advisory_failures"] == 0
    assert result["checks_passed"] == result["checks_total"]
    assert result["timestamp"].endswith("+00:00")


def test_validate_section_includes_profile_source_context():
    class Messages:
        def __init__(self):
            self.request: dict | None = None

        def create(self, **kwargs):
            self.request = kwargs
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("forensicArtifacts")
                )
            )

    messages = Messages()
    validator = SectionValidator(SimpleNamespace(messages=messages))
    validator.profile_source_context = {
        "primarySources": [
            {
                "title": "Vendor report",
                "url": "https://example.com/vendor-report",
                "keyFindings": "Observed payload.dll execution.",
            }
        ]
    }

    validator.validate_section(
        "forensicArtifacts",
        {
            "fileSystemArtifacts": ["payload.dll"],
            "registryArtifacts": ["HKCU\\Software\\Example"],
            "networkArtifacts": ["example.test:443"],
        },
    )

    assert messages.request is not None
    prompt = messages.request["messages"][0]["content"]
    assert "Attested profile source context" in prompt
    assert "https://example.com/vendor-report" in prompt


def test_error_validation_is_unavailable_with_zero_evaluated_checks():
    result = SectionValidator._create_error_validation("technicalDetails", True)

    assert result["section"] == "technicalDetails"
    assert result["was_evaluated"] is False
    assert result["verdict"] == "unavailable"
    assert result["recommendation"] == "UNAVAILABLE"
    assert result["checks_passed"] == 0
    assert result["checks_total"] == 0
    assert result["blocking_failures"] == 0
    assert result["advisory_failures"] == 0
    assert result["checks"] == []


def test_consistency_check_enforces_binary_invariant_and_fails_report_verdict():
    class Messages:
        def __init__(self):
            self.request: dict | None = None

        def create(self, **kwargs):
            self.request = kwargs
            if kwargs["response_format"] is ConsistencyEvaluation:
                return SimpleNamespace(
                    parsed=consistency_payload(
                        timeline_consistent=True,
                        technical_claims_consistent=True,
                        terminology_consistent=True,
                        evidence_boundaries_respected=True,
                        inconsistencies=[
                            "First-seen date in technicalDetails contradicts threatIntelligence."
                        ],
                        recommendations=["Align first-seen year across sections."],
                    )
                )
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("technicalDetails")
                )
            )

    messages = Messages()
    validator = SectionValidator(SimpleNamespace(messages=messages))

    result = validator.validate_complete_profile(
        {"technicalDetails": populated_technical_details()}
    )

    consistency = result["consistency"]
    assert consistency["was_evaluated"] is True
    assert consistency["passed"] is False
    assert consistency["checks_total"] == 4
    assert consistency["checks_passed"] == 3
    assert consistency["technical_claims_consistent"] is False
    assert "consistency_score" not in consistency
    assert result["blocking_failures"] == 1
    assert result["verdict"] == "fail"
    assert result["needs_improvement"] is True
    assert any("contradicts" in issue for issue in result["critical_issues"])


def test_parse_consistency_response_handles_passing_binary_checks():
    response = SimpleNamespace(parsed=consistency_payload())

    parsed = parse_consistency_evaluation_response(response)

    assert parsed == {
        "was_evaluated": True,
        "passed": True,
        "checks_passed": 4,
        "checks_total": 4,
        "timeline_consistent": True,
        "technical_claims_consistent": True,
        "terminology_consistent": True,
        "evidence_boundaries_respected": True,
        "inconsistencies": [],
        "recommendations": [],
    }


@pytest.mark.parametrize("validator_type", [SectionValidator, ParallelSectionValidator])
@pytest.mark.parametrize(
    "payload", [None, {}, {**consistency_payload().model_dump(), "timeline_consistent": "true"}]
)
def test_incomplete_consistency_cannot_pass_a_clean_section(validator_type, payload):
    class Messages:
        def create(self, **kwargs):
            if kwargs["response_format"] is ConsistencyEvaluation:
                return SimpleNamespace(parsed=payload)
            return SimpleNamespace(parsed=section_judge_payload("technicalDetails"))

    result = validator_type(SimpleNamespace(messages=Messages())).validate_complete_profile(
        {"technicalDetails": populated_technical_details()}
    )
    assert result["section_validations"]["technicalDetails"]["verdict"] == "pass"
    assert result["verdict"] == "unavailable"
    assert result["needs_improvement"] is True
    assert result["checks_passed"] is result["checks_total"] is None
    assert result["summary"].get("checks_total") is None
    assert "timeline_consistent" not in result["consistency"]
    assert result["consistency"]["was_evaluated"] is False
    assert result["blocking_failures"] == 0
    assert "**Status**: Not evaluated" in render_quality_assessment(result)
    assert not SavedReportEvaluation({}, result, {}).succeeded


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        [],
        {"was_evaluated": 1},
        {"checks_passed": True},
        {"checks_total": 3},
        {"passed": 1},
        {"technical_claims_consistent": False},
    ],
)
def test_missing_or_inconsistent_final_summary_preserves_known_blockers(invalid):
    valid = parse_consistency_evaluation_response(SimpleNamespace(parsed=consistency_payload()))
    results = {
        "section_validations": {
            "technicalDetails": v2_section_validation(
                "technicalDetails", verdict="fail", blocking_failures=1, checks_passed=5
            )
        }
    }
    if invalid is not None:
        results["consistency"] = {**valid, **invalid} if isinstance(invalid, dict) else invalid
    result = SectionValidator(None)._finalize_validation_results(results)
    assert result["verdict"] == "unavailable"
    assert result["blocking_failures"] == 1
    assert result["summary"]["failed_sections"] == 1
    assert result["critical_issues"]
    assert not SavedReportEvaluation({}, result, {}).succeeded


@pytest.mark.parametrize("validator_type", [SectionValidator, ParallelSectionValidator])
@pytest.mark.parametrize("outcome", ["swapped", "duplicate", "omitted", "unknown", "improved"])
def test_profile_rewrite_preserves_each_blocking_criterion(validator_type, outcome, monkeypatch):
    section = "technicalDetails"
    initial = section_judge_payload(
        section, failed_ids={"technical_specificity": None, "environment_precision": None}
    )
    candidate = section_judge_payload(
        section, failed_ids={"factual_grounding": None} if outcome == "swapped" else {}
    )
    checks = candidate["checks"]
    if outcome == "duplicate":
        checks.append(checks[0])
    if outcome == "omitted":
        checks.pop()
    if outcome == "unknown":
        checks.append({"check_id": "unlisted", "passed": True})
    checks.reverse()
    responses = iter([initial, candidate])

    class Messages:
        def create(self, **kwargs):
            if kwargs["response_format"] is ConsistencyEvaluation:
                return SimpleNamespace(parsed=consistency_payload())
            return SimpleNamespace(parsed=next(responses))

    validator = validator_type(SimpleNamespace(messages=Messages()))
    original = populated_technical_details()
    revised = {**original, "architecture": "Revised architecture."}
    profile = {section: deepcopy(original)}

    def rewrite(_name, content, _tool):
        content.update(revised)
        return content

    monkeypatch.setattr(validator, "_enhance_section_with_web_search", rewrite)
    result = validator.validate_complete_profile(profile, tool_name="Example")
    assert len(validator.validation_history) == 2
    accepted = outcome == "improved"
    assert profile[section] == (revised if accepted else original)
    assert result["section_validations"][section] == validator.validation_history[int(accepted)]
    assert "judge_checks_complete" not in result["section_validations"][section]
    assert result["validation_attempts"][section] == (2 if accepted else 1)
    assert result["verdict"] == ("pass" if accepted else "fail")
    assert result["blocking_failures"] == (0 if accepted else 1)
    if validator_type is ParallelSectionValidator:
        assert result["parallel_metrics"]["sections_enhanced"] == int(accepted)


@pytest.mark.parametrize(
    "change",
    [
        "omission",
        "duplicate",
        "source",
        "severity",
        "nonbinary",
        "count",
        "section",
        "unavailable",
        "aggregate",
    ],
)
def test_rewrite_rejects_incomparable_check_evidence(change):
    initial = evaluated_section(
        "technicalDetails", "technical_specificity", "environment_precision"
    )
    revised = evaluated_section("technicalDetails")
    checks = revised["checks"]
    if change == "omission":
        checks.pop()
        revised.update(checks_total=5, checks_passed=5)
    elif change == "duplicate":
        checks[0] = checks[1]
    elif change == "source":
        checks[0]["source"] = "judge"
    elif change == "severity":
        checks[0]["severity"] = "advisory"
    elif change == "nonbinary":
        checks[0]["passed"] = 1
    elif change == "count":
        revised["checks_passed"] = 7
    elif change == "section":
        revised["section"] = "other"
    elif change == "unavailable":
        revised["verdict"] = "unavailable"
    else:
        revised.pop("checks")
    assert not should_accept_section_enhancement(initial, revised)


def test_sequential_validation_recomputes_critical_issues_after_monotonic_enhancement():
    class ImprovingValidator(SectionValidator):
        def __init__(self):
            super().__init__(client=None)
            self.validation_count = 0

        def validate_section(self, section_name, content):
            self.validation_count += 1
            if self.validation_count == 1:
                return evaluated_section(
                    section_name, "required_fields_populated", "technical_specificity"
                )
            return evaluated_section(section_name)

        def _enhance_section_with_web_search(self, section_name, content, tool_name):
            return {**content, "capabilities": ["Example capability"]}

        def _check_consistency(self, profile):
            return parse_consistency_evaluation_response(
                SimpleNamespace(parsed=consistency_payload())
            )

    validator = ImprovingValidator()

    result = validator.validate_complete_profile(
        {"technicalDetails": {"architecture": "client-server"}},
        tool_name="Example",
    )

    assert result["evaluation_schema_version"] == 2
    assert result["overall_score"] is None
    assert result["verdict"] == "pass"
    assert result["critical_issues"] == []
    assert result["needs_improvement"] is False
    assert result["checks_passed"] == 10
    assert result["checks_total"] == 10


def test_recommendations_surface_section_suggestions_for_needs_enhancement():
    validator = SectionValidator(client=None)
    results = {
        "critical_issues": [],
        "section_validations": {
            "technicalDetails": v2_section_validation(
                "technicalDetails",
                verdict="needs_enhancement",
                recommendation="ENHANCE",
                checks_passed=5,
                checks_total=6,
                blocking_failures=0,
                advisory_failures=1,
                improvement_suggestions=["Add dependency versions."],
            )
        },
        "consistency": {"inconsistencies": []},
    }

    recommendations = validator._generate_recommendations(results)

    assert recommendations == ["Improve technicalDetails: Add dependency versions."]


def test_parallel_enhancement_accepts_monotonic_improvement_without_mutating_profile():
    class ImprovingParallelValidator(ParallelSectionValidator):
        def _enhance_section_with_web_search(self, section_name, content, tool_name):
            return {**content, "enhanced": True}

        def validate_section(self, section_name, content):
            return evaluated_section(section_name)

    validator = ImprovingParallelValidator(client=None, max_concurrent_enhancements=2)
    profile = {
        "threatIntelligence": {"value": "original"},
        "forensicArtifacts": {"value": "original"},
    }
    original_profile = deepcopy(profile)
    validation_results = {
        "section_validations": {
            "threatIntelligence": evaluated_section(
                "threatIntelligence", "campaign_timeframes", "ttp_linkage"
            ),
            "forensicArtifacts": evaluated_section(
                "forensicArtifacts", "artifact_context", "artifact_breadth"
            ),
        },
        "validation_attempts": {name: 1 for name in profile},
    }

    enhancements = validator._enhance_sections_parallel(validation_results, profile, "Example")

    assert profile == original_profile
    assert list(enhancements) == list(profile)
    assert all(isinstance(result, SectionEnhancement) for result in enhancements.values())
    assert all(result.content["enhanced"] is True for result in enhancements.values())


def test_parallel_enhancement_rejects_rewrite_introducing_blocking_failure_or_no_progress():
    class BlockingRegressionValidator(ParallelSectionValidator):
        def _enhance_section_with_web_search(self, section_name, content, tool_name):
            return {**content, "candidate": "more checks passed but added a blocking failure"}

        def validate_section(self, section_name, content):
            if section_name == "forensicArtifacts":
                # Gain a pass but introduce a blocker.
                return evaluated_section(section_name, "artifact_specificity", "artifact_context")
            return evaluated_section(section_name, "campaign_timeframes", "ttp_linkage")

    validator = BlockingRegressionValidator(client=None)
    profile = {
        "forensicArtifacts": {"value": "original"},
        "threatIntelligence": {"value": "original"},
    }
    validation_results = {
        "section_validations": {
            "forensicArtifacts": evaluated_section(
                "forensicArtifacts", "artifact_context", "artifact_breadth", "no_placeholder_filler"
            ),
            "threatIntelligence": evaluated_section(
                "threatIntelligence", "campaign_timeframes", "ttp_linkage"
            ),
        }
    }

    enhancements = validator._enhance_sections_parallel(validation_results, profile, "Example")

    assert enhancements == {}


def test_parallel_enhancement_limits_work_to_five_weakest_sections():
    class ImprovingParallelValidator(ParallelSectionValidator):
        def _enhance_section_with_web_search(self, section_name, content, tool_name):
            return {**content, "enhanced": True}

        def validate_section(self, section_name, content):
            return evaluated_section(section_name)

    validator = ImprovingParallelValidator(client=None)
    profile = {
        "commandAndControl": {"value": "original"},
        "detectionAndMitigation": {"value": "original"},
        "threatIntelligence": {"value": "original"},
        "forensicArtifacts": {"value": "original"},
        "mitigationAndResponse": {"value": "original"},
        "technicalDetails": {"value": "original"},
    }
    # Ordered weakest -> strongest by (blocking_failures desc, advisory_failures desc, pass_ratio asc)
    section_states = {
        "forensicArtifacts": (
            "artifact_specificity",
            "evidence_boundaries",
            "artifact_context",
            "artifact_breadth",
            "no_placeholder_filler",
        ),
        "threatIntelligence": (
            "attribution_discipline",
            "risk_justification",
            "campaign_timeframes",
            "ttp_linkage",
        ),
        "detectionAndMitigation": ("ioc_validity", "behavioral_specificity", "indicator_context"),
        "mitigationAndResponse": (
            "actionable_mitigations",
            "prioritization",
            "procedural_and_technical_balance",
        ),
        "commandAndControl": ("protocol_specificity", "beaconing_detail"),
        "technicalDetails": ("environment_precision",),
    }
    validation_results = {
        "section_validations": {
            name: evaluated_section(name, *failed) for name, failed in section_states.items()
        }
    }

    enhancements = validator._enhance_sections_parallel(validation_results, profile, "Example")

    assert list(enhancements) == [
        "forensicArtifacts",
        "threatIntelligence",
        "detectionAndMitigation",
        "mitigationAndResponse",
        "commandAndControl",
    ]


@pytest.mark.parametrize(
    "model", [None, "google/gemini-helium", "google/gemini-2.5-flash", "example/author"]
)
def test_attested_evidence_enhancement_uses_structured_output_without_web_tools(monkeypatch, model):
    if model is None:
        monkeypatch.delenv("SENTRYSEARCH_SYNTHESIS_MODEL", raising=False)
    else:
        monkeypatch.setenv("SENTRYSEARCH_SYNTHESIS_MODEL", model)
    enhanced = ForensicArtifacts(
        fileSystemArtifacts=["C:\\Windows\\Temp\\payload.dll"],
        registryArtifacts=["HKCU\\Software\\Example"],
        networkArtifacts=["example.test:443"],
        memoryArtifacts=["Search for the mutex Global\\Example"],
        logArtifacts=["Event ID 4688 spawning rundll32.exe"],
    )

    class Messages:
        def __init__(self):
            self.request = None

        def create(self, **kwargs):
            self.request = kwargs
            return SimpleNamespace(parsed=enhanced)

    messages = Messages()
    validator = SectionValidator(SimpleNamespace(messages=messages))

    result = validator._enhance_section_from_attested_evidence(
        "forensicArtifacts",
        {
            "fileSystemArtifacts": [],
            "registryArtifacts": [],
            "networkArtifacts": [],
            "memoryArtifacts": [],
            "logArtifacts": [],
        },
        "Example Threat",
        "An incident report observed payload.dll and Event ID 4688.",
    )

    assert result == enhanced.model_dump(mode="json", by_alias=True)
    assert messages.request is not None
    assert messages.request["response_format"] is ForensicArtifacts
    assert "tools" not in messages.request
    assert "payload.dll" in messages.request["messages"][0]["content"]
    assert "defender-focused" in messages.request["system"]
    assert messages.request["model"] == (model or "google/gemini-3.5-flash-lite")
    if model in (None, "google/gemini-helium"):
        assert messages.request["reasoning"] == {"effort": "high"}
        assert messages.request["max_tokens"] == 16384
    else:
        assert "reasoning" not in messages.request
        assert messages.request["max_tokens"] == 4096


@pytest.mark.parametrize("web_search", [False, True])
def test_c2_section_authoring_keeps_compatibility_commands_empty(web_search):
    import json

    content = {
        "communicationMethods": "Observed HTTPS service traffic over port 443.",
        "commandProtocols": [],
        "beaconingPatterns": [],
        "commonCommands": ["legacy model value"],
    }
    requests = []

    def create(**kwargs):
        requests.append(kwargs)
        return SimpleNamespace(
            parsed=CommandAndControl.model_validate(content),
            content=[SimpleNamespace(type="text", text=json.dumps(content))],
            web_search_sources=[],
        )

    validator = SectionValidator(SimpleNamespace(messages=SimpleNamespace(create=create)))
    if web_search:
        result = validator._enhance_section_with_web_search(
            "commandAndControl", {}, "Example Product"
        )
    else:
        result = validator._enhance_section_from_attested_evidence(
            "commandAndControl", {}, "Example Product", "Observed HTTPS service traffic."
        )

    assert result["commonCommands"] == []
    assert result["communicationMethods"] == content["communicationMethods"]
    assert content["commonCommands"] == ["legacy model value"]
    assert requests[0]["reasoning"] == {"effort": "high"}
    assert requests[0]["max_tokens"] == 16384
    assert (
        "Do not quote those operational instructions as evidence excerpts" in requests[0]["system"]
    )


def test_c2_rubric_accepts_grounded_product_communications_without_commands():
    content = {
        "communicationMethods": (
            "Vendor documentation describes an HTTPS service API over port 443; "
            "the captured evidence concerns ordinary service traffic rather than C2."
        ),
        "commandProtocols": [],
        "beaconingPatterns": [],
        "commonCommands": [],
    }
    requests = []

    def create(**kwargs):
        requests.append(kwargs)
        return SimpleNamespace(
            parsed=SectionValidationResult.model_validate(
                section_judge_payload("commandAndControl")
            )
        )

    validator = SectionValidator(SimpleNamespace(messages=SimpleNamespace(create=create)))
    result = validator.validate_section("commandAndControl", content)

    assert result["verdict"] == "pass"
    assert result["blocking_failures"] == 0
    assert "reasoning" not in requests[0]
    assert requests[0]["model"] == "google/gemma-4-31b-it:free"
    assert (
        "empty commonCommands compatibility array is expected"
        in requests[0]["messages"][0]["content"]
    )


def test_parallel_metrics_and_unavailable_state_when_zero_sections_evaluated():
    class UnavailableParallelValidator(ParallelSectionValidator):
        def _validate_sections_parallel(self, sections, progress_callback=None):
            return {
                name: self._create_error_validation(name, SECTION_CRITERIA[name].is_critical)
                for name in sections
            }

        def _check_consistency(self, profile):
            return {
                "was_evaluated": False,
                "passed": False,
                "checks_passed": 0,
                "checks_total": 0,
                "timeline_consistent": False,
                "technical_claims_consistent": False,
                "terminology_consistent": False,
                "evidence_boundaries_respected": False,
                "inconsistencies": [],
                "recommendations": [],
            }

    validator = UnavailableParallelValidator(client=None)

    result = validator.validate_complete_profile_parallel(
        {"threatIntelligence": {"entities": {}, "riskAssessment": {}}}
    )

    assert result["evaluation_schema_version"] == 2
    assert result["verdict"] == "unavailable"
    assert result["overall_score"] is None
    assert result["checks_passed"] is None
    assert result["checks_total"] is None
    assert result["needs_improvement"] is True
    assert result["summary"]["evaluated_sections"] == 0
    assert result["summary"]["unavailable_sections"] == 1
    metrics = result["parallel_metrics"]
    assert metrics["sections_processed"] == 1
    assert metrics["sections_enhanced"] == 0
    assert metrics["max_concurrent_validations"] == 3
    assert "estimated_sequential_time" not in metrics
    assert "speedup_factor" not in metrics
    assert "time_saved_seconds" not in metrics


def test_evaluate_saved_report_downgrades_pass_on_unverified_recommendations_and_detects_unavailable(
    monkeypatch,
):
    class PassingClient:
        class _Messages:
            def create(self, **kwargs):
                if kwargs["response_format"] is ConsistencyEvaluation:
                    return SimpleNamespace(
                        parsed=consistency_payload(
                            recommendations=[
                                "Populate ips from external vendor blogs not in the source ledger."
                            ]
                        )
                    )
                return SimpleNamespace(
                    parsed=SectionValidationResult.model_validate(
                        section_judge_payload("technicalDetails")
                    )
                )

        def __init__(self):
            self.messages = self._Messages()

    monkeypatch.setattr(
        "src.core.report_evaluator.create_model_client",
        lambda: PassingClient(),
    )

    saved = evaluate_saved_report(
        {
            "technicalDetails": populated_technical_details(),
        }
    )

    assert saved.succeeded is True
    assert saved.quality_assessment["evaluation_schema_version"] == 2
    assert saved.quality_assessment["blocking_failures"] == 0
    assert saved.quality_assessment["advisory_failures"] == 0
    assert len(saved.quality_assessment["unverified_recommendations"]) == 1
    assert saved.quality_assessment["verdict"] == "needs_enhancement"
    assert saved.quality_assessment["needs_improvement"] is True

    class FailingClient:
        class _Messages:
            def create(self, **kwargs):
                raise RuntimeError("Judge provider unavailable")

        def __init__(self):
            self.messages = self._Messages()

    monkeypatch.setattr(
        "src.core.report_evaluator.create_model_client",
        lambda: FailingClient(),
    )

    failed_eval = evaluate_saved_report({"technicalDetails": populated_technical_details()})

    assert failed_eval.succeeded is False
    assert failed_eval.quality_assessment["verdict"] == "unavailable"
    assert failed_eval.quality_assessment["summary"]["evaluated_sections"] == 0

    legacy_ok = SavedReportEvaluation(
        profile={},
        quality_assessment={
            "overall_score": 4.2,
            "summary": {"evaluated_sections": 3},
        },
        evaluation_route={},
    )
    assert legacy_ok.succeeded is True
    legacy_zero = SavedReportEvaluation(
        profile={},
        quality_assessment={
            "overall_score": 4.2,
            "summary": {"evaluated_sections": 0},
        },
        evaluation_route={},
    )
    assert legacy_zero.succeeded is False


def test_render_quality_assessment_renders_v2_binary_report_and_retained_v1_cleanly():
    v2_quality = {
        "evaluation_schema_version": 2,
        "verdict": "fail",
        "overall_score": None,
        "checks_passed": 10,
        "checks_total": 14,
        "blocking_failures": 2,
        "advisory_failures": 2,
        "needs_improvement": True,
        "critical_issues": [
            "detectionAndMitigation [required_fields_populated]: Missing or empty required fields: iocs",
            "consistency: First-seen date differs between sections.",
        ],
        "section_validations": {
            "technicalDetails": v2_section_validation(
                "technicalDetails",
                verdict="pass",
                recommendation="PASS",
                checks_passed=6,
                checks_total=6,
                blocking_failures=0,
                advisory_failures=0,
            ),
            "detectionAndMitigation": v2_section_validation(
                "detectionAndMitigation",
                verdict="fail",
                recommendation="RETRY",
                checks_passed=1,
                checks_total=4,
                blocking_failures=1,
                advisory_failures=2,
                checks=[
                    {
                        "check_id": "required_fields_populated",
                        "label": "Required fields populated",
                        "severity": "blocking",
                        "source": "deterministic",
                        "passed": False,
                        "finding": "Missing or empty required fields: iocs",
                    }
                ],
            ),
        },
        "consistency": {
            "was_evaluated": True,
            "passed": False,
            "checks_passed": 3,
            "checks_total": 4,
            "timeline_consistent": False,
            "technical_claims_consistent": True,
            "terminology_consistent": True,
            "evidence_boundaries_respected": True,
            "inconsistencies": ["First-seen date differs between sections."],
            "recommendations": [],
        },
        "summary": {
            "total_sections": 2,
            "evaluated_sections": 2,
            "passed_sections": 1,
            "enhance_sections": 0,
            "failed_sections": 1,
            "unavailable_sections": 0,
            "checks_passed": 10,
            "checks_total": 14,
            "blocking_failures": 2,
            "advisory_failures": 2,
        },
        "recommendations": ["Fix missing IOCs in detectionAndMitigation."],
        "unverified_recommendations": [
            {
                "recommendation": "Populate IPs from external reports.",
                "reason": "The suggestion does not name a concrete admitted source-backed ips value.",
            }
        ],
        "skipped_sections": ["toolOverview"],
    }

    v2_markdown = render_quality_assessment(v2_quality)

    assert "## Quality Assessment Report" in v2_markdown
    assert "FAIL" in v2_markdown
    assert "10/14" in v2_markdown
    assert "### Section Criterion Checks" in v2_markdown
    assert "| Section | Gate | Checks Passed | Blocking Failures | Action |" in v2_markdown
    assert "Missing or empty required fields: iocs" in v2_markdown
    assert "Populate IPs from external reports." in v2_markdown
    assert "### Cross-Section Consistency" in v2_markdown
    assert "First-seen date differs between sections." in v2_markdown
    assert "None/5.0" not in v2_markdown
    assert v2_markdown.index("Detection And Mitigation") < v2_markdown.index("Technical Details")

    full_md = generate_markdown(
        {"coreMetadata": {"name": "Example"}, "_quality_assessment": v2_quality}
    )
    assert "None/5.0" not in full_md
    assert "Not scored (evaluator unavailable)" not in full_md

    # Retained v1 Likert assessment still renders cleanly without crashing
    v1_quality = {
        "overall_score": 3.8,
        "summary": {
            "total_sections": 3,
            "passed_sections": 1,
            "enhance_sections": 1,
            "failed_sections": 1,
        },
        "section_validations": {
            "technicalDetails": {
                "scores": {"overall": 4.2},
                "recommendation": "PASS",
            },
            "detectionAndMitigation": {
                "scores": {"overall": 2.8},
                "recommendation": "RETRY",
            },
            "forensicArtifacts": {
                "scores": {"overall": 3.4},
                "recommendation": "ENHANCE",
            },
        },
        "recommendations": ["Add source context."],
        "skipped_sections": ["toolOverview"],
        "consistency": {
            "consistency_score": None,
            "inconsistencies": [],
            "was_evaluated": True,
        },
    }

    v1_markdown = render_quality_assessment(v1_quality)

    assert "3.8/5.0" in v1_markdown
    assert "- **Sections to Enhance**: 1" in v1_markdown
    assert "### Sections Not Scored\n\n- Tool Overview" in v1_markdown
    assert "None/5.0" not in v1_markdown
    assert v1_markdown.index("Detection And Mitigation") < v1_markdown.index("Forensic Artifacts")
    assert v1_markdown.index("Forensic Artifacts") < v1_markdown.index("Technical Details")


def test_saved_evaluation_refusal_stops_queued_requests_then_recovers(
    monkeypatch, threat_profile_data, caplog
):
    import asyncio
    import json

    import httpx
    from fastapi import BackgroundTasks

    from src.api import main as api
    from src.auth.supabase_auth import AuthenticatedUser
    from src.core.openrouter_client import ModelClient
    from src.core.source_ledger import canonicalize_profile_sources

    profile, _ = canonicalize_profile_sources(threat_profile_data)
    original = deepcopy(profile)
    owner = AuthenticatedUser(
        user_id="owner", email="owner@example.test", metadata={"role": "analyst"}
    )
    requests = []
    failures = []
    completed = []
    leases = iter(["budget", None, "still-spent", "initial", "denied", "restored"])
    preflights = []
    phase = "spent"

    def respond(request):
        if request.method == "GET":
            preflights.append(phase)
            if phase == "spent":
                return httpx.Response(
                    200, json={"data": {"limit_remaining": 0, "label": "private-detail"}}
                )
            if phase == "consistency":
                raise httpx.ReadTimeout("private-detail")
            if phase == "denied":
                return httpx.Response(403, json={"error": {"message": "private-detail"}})
            return httpx.Response(200, json={"data": {"limit_remaining": 1, "usage": 100}})

        body = json.loads(request.content)
        prompt = body["messages"][0]["content"]
        section = (
            prompt.split("Section name: ", 1)[1].splitlines()[0]
            if "Section name: " in prompt
            else None
        )
        requests.append((section, body))
        if phase == "denied" or (phase == "consistency" and not section):
            return httpx.Response(403, json={"error": {"error_type": "private-detail"}})
        payload = section_judge_payload(section) if section else consistency_payload().model_dump()
        return httpx.Response(
            200, json={"choices": [{"message": {"content": json.dumps(payload)}}]}
        )

    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "legacy")
    monkeypatch.setattr(
        "src.core.report_evaluator.create_model_client",
        lambda: ModelClient(api_key="test", transport=httpx.MockTransport(respond)),
    )
    monkeypatch.setattr(
        api.report_service,
        "get_report",
        lambda report_id, **kwargs: {"id": report_id, "user_id": owner.id, "threat_data": profile},
    )
    monkeypatch.setattr(api.report_service, "has_runtime_dispatch", lambda _id: False)
    monkeypatch.setattr(
        api.report_service, "begin_report_evaluation", lambda _id, user_id: user_id == owner.id
    )
    monkeypatch.setattr(
        api.report_service, "claim_report_evaluation", lambda _id, user_id: next(leases)
    )
    monkeypatch.setattr(
        api.report_service, "fail_report_evaluation", lambda _id, **kwargs: failures.append(kwargs)
    )
    monkeypatch.setattr(
        api.report_service,
        "complete_report_evaluation",
        lambda _id, **kwargs: completed.append(kwargs),
    )

    async def retry():
        tasks = BackgroundTasks()
        response = await api.retry_report_evaluation("saved", tasks, owner)
        assert response["evaluation_status"] == "pending"
        assert [task.func for task in tasks.tasks] == [api.run_background_evaluation]
        await tasks()

    api.run_report_evaluation("saved", "other")
    assert not requests and not preflights
    api.run_report_evaluation("saved", owner.id)
    assert preflights == ["spent"]
    api.run_report_evaluation("saved", owner.id)
    assert preflights == ["spent"]  # No lease.
    asyncio.run(retry())
    assert preflights == ["spent", "spent"]
    assert not requests and not completed
    assert [failure["evaluation_lease"] for failure in failures] == ["budget", "still-spent"]
    for failure in failures:
        assert failure["error_code"] == "evaluator_budget_exhausted"
        assert failure["evaluation_route"]["attempts"] == []
        assessment = failure["quality_assessment"]
        assert assessment["verdict"] == "unavailable"
        assert assessment["summary"]["evaluated_sections"] == 0
        assert assessment["checks_passed"] is assessment["checks_total"] is None
        assert assessment["overall_score"] is None
    assert "private-detail" not in caplog.text + str(failures)
    assert profile == original
    failures.clear()

    phase = "consistency"
    api.run_report_evaluation("saved", owner.id)
    assert len(requests) == len(SECTION_CRITERIA) + 1
    assert requests[-1][0] is None
    assert failures[0]["quality_assessment"]["summary"]["evaluated_sections"] == len(
        SECTION_CRITERIA
    )

    requests.clear()
    phase = "denied"
    asyncio.run(retry())
    assert 1 <= len(requests) <= 3  # Only sections already in flight.
    assert all(section for section, _ in requests)
    assert len(failures[1]["evaluation_route"]["attempts"]) == len(requests)
    assert [failure["evaluation_lease"] for failure in failures] == ["initial", "denied"]
    for failure in failures:
        assert failure["error_code"] == "evaluator_access_denied"
        assessment = failure["quality_assessment"]
        assert assessment["verdict"] == "unavailable"
        assert assessment["checks_passed"] is assessment["checks_total"] is None
        assert assessment["overall_score"] is None
    assert "private-detail" not in caplog.text + str(failures)
    assert not completed

    phase = "restored"
    requests.clear()
    asyncio.run(retry())
    assert len(requests) == len(SECTION_CRITERIA) + 1
    assert all("tools" not in body for _, body in requests)
    assert preflights == ["spent", "spent", "consistency", "denied", "restored"]
    assert len(failures) == 2
    [result] = completed
    assert result["evaluation_lease"] == "restored"
    assert result["quality_assessment"]["checks_total"] > 0
    assert result["threat_data"] == profile == original

"""Offline TDD tests for positive-evidence grounding, post-rewrite validation, and gap labels."""

from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace
from typing import cast

from src.api import report_jobs
from src.core.evidence_grounding import (
    enforce_grounded_report_content,
    format_report_content_preview,
    summarize_evidence_gaps,
)
from src.core.markdown_generator import generate_markdown
from src.core.report_evaluator import SavedReportEvaluation
from src.core.section_validator import SectionValidator
from src.core.synthesis_prompt import synthesis_prompt
from src.core.threat_profile_generator import _apply_embedded_evidence_correction
from src.core.validation_criteria import ConsistencyEvaluation, SectionValidationResult
from src.storage.report_service import ReportStorageService
from tests.test_llm_evaluation import consistency_payload, section_judge_payload


def _sparse_fictional_sources(snapshot_text: str | None = None) -> list[dict]:
    text = (
        snapshot_text
        if snapshot_text is not None
        else (
            "Fictional ERP exposes an invoice API endpoint that allowed unauthorized "
            "session reuse when reverse-proxy headers were forwarded. Defenders should "
            "audit invoice API access logs for repeated session tokens and enforce "
            "strict proxy header stripping."
        )
    )
    return [
        {
            "sourceId": "S1",
            "url": "https://vendor.example.org/advisories/quarkus-clickhouse-fictional-erp",
            "title": "Quarkus ClickHouse Advisory",
            "keyFindings": "Built on Quarkus and ClickHouse.",
            "evidencePurpose": "operational",
            "contentSnapshot": {
                "status": "captured",
                "sha256": "b" * 64,
                "text": text,
            },
        }
    ]


def test_positive_evidence_rejects_family_bleed_unknown_frameworks_negated_text_and_self_attestation(
    threat_profile_data,
):
    # Python does NOT attest Django/Flask; Java does NOT attest Spring/Tomcat;
    # negated Windows/PostgreSQL MUST NOT attest Windows/PostgreSQL;
    # URL/title/keyFindings/aliases mentioning Quarkus/ClickHouse MUST NOT self-attest!
    sources = _sparse_fictional_sources(
        "Fictional ERP is written in Python and Java. It does not run on Windows and "
        "is not built with PostgreSQL. The invoice API endpoint parses reverse-proxy headers."
    )
    profile = deepcopy(threat_profile_data)
    profile["coreMetadata"]["name"] = "Fictional ERP"
    profile["toolOverview"]["knownAliases"] = ["Quarkus ERP", "Django Suite"]
    profile["toolOverview"]["description"] = (
        "Fictional ERP is powered by Quarkus and ClickHouse. " "It exposes an invoice API endpoint."
    )
    profile["toolOverview"]["primaryPurpose"] = "Built on Django and Flask for accounting."
    profile["technicalDetails"] = {
        "architecture": (
            "Fictional ERP uses Spring Boot on Tomcat with PostgreSQL. "
            "The invoice API endpoint parses reverse-proxy headers."
        ),
        "operatingSystems": ["Windows", "Linux"],
        "dependencies": [
            "Python",
            "Django",
            "Flask",
            "Spring Boot",
            "Quarkus",
            "ClickHouse",
            "Reverse proxy",
        ],
        "encryption": "Uses TLS",
        "obfuscation": "This report did not verify obfuscation mechanisms from captured sources.",
        "persistence": ["Repeated session token reuse", "Runs on Windows service"],
        "capabilities": ["Unauthorized invoice API session reuse", "Uses Django ORM"],
    }

    report = enforce_grounded_report_content(profile, sources)

    # Family bleed rejected: Python kept, Django/Flask/Spring Boot/Quarkus/ClickHouse rejected
    assert profile["technicalDetails"]["dependencies"] == ["Python", "Reverse proxy"]
    # Negated Windows & unattested Linux both rejected
    assert profile["technicalDetails"]["operatingSystems"] == []
    # Unattested Spring Boot/Tomcat/PostgreSQL sentence stripped; attested sentence kept
    assert "Spring Boot" not in profile["technicalDetails"]["architecture"]
    assert "PostgreSQL" not in profile["technicalDetails"]["architecture"]
    assert "invoice API" in profile["technicalDetails"]["architecture"]
    # toolOverview protected against unknown frameworks & family bleed (no self-attestation from URL/aliases/keyFindings)
    assert "Quarkus" not in profile["toolOverview"]["description"]
    assert "ClickHouse" not in profile["toolOverview"]["description"]
    assert "invoice API" in profile["toolOverview"]["description"]
    assert "Django" not in profile["toolOverview"]["primaryPurpose"]
    assert "Flask" not in profile["toolOverview"]["primaryPurpose"]
    # Negated Windows & unattested Django stripped from persistence/capabilities
    assert profile["technicalDetails"]["persistence"] == ["Repeated session token reuse"]
    assert profile["technicalDetails"]["capabilities"] == ["Unauthorized invoice API session reuse"]
    assert len(report.removed_technical_claims) >= 6


def test_missing_captured_snapshot_fails_closed_on_generated_product_claims(threat_profile_data):
    profile = deepcopy(threat_profile_data)
    profile["toolOverview"]["description"] = "Runs on Quarkus with ClickHouse."
    profile["technicalDetails"] = {
        "architecture": "Built on Elixir Phoenix with ClickHouse.",
        "operatingSystems": ["Linux"],
        "dependencies": ["ClickHouse", "Quarkus"],
        "encryption": "TLS",
        "obfuscation": "TBD",
        "persistence": [],
        "capabilities": [],
    }
    unavailable_sources = [
        {
            "sourceId": "S1",
            "url": "https://vendor.example.org/quarkus",
            "title": "Quarkus",
            "keyFindings": "Runs on Linux with ClickHouse and Quarkus.",
            "evidencePurpose": "operational",
            "contentSnapshot": {"status": "unavailable", "text": None, "sha256": None},
        }
    ]

    report = enforce_grounded_report_content(profile, unavailable_sources)

    assert report.removed_technical_claims
    assert profile["technicalDetails"]["operatingSystems"] == []
    assert profile["technicalDetails"]["dependencies"] == []
    for forbidden in ("Quarkus", "ClickHouse", "Elixir", "Phoenix", "Linux"):
        assert forbidden not in json.dumps(profile["technicalDetails"])
        assert forbidden not in json.dumps(profile["toolOverview"])
    # Placeholder filler MUST NOT be silently rewritten into passing text!
    assert profile["technicalDetails"]["obfuscation"] == "TBD"


def test_negative_controls_preserve_blockers_without_placeholder_bypass():
    class Messages:
        def create(self, **kwargs):
            prompt = kwargs["messages"][0]["content"]
            if "Section name: detectionAndMitigation" in prompt:
                section = "detectionAndMitigation"
            elif "Section name: mitigationAndResponse" in prompt:
                section = "mitigationAndResponse"
            else:
                section = "technicalDetails"
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(section_judge_payload(section))
            )

    validator = SectionValidator(SimpleNamespace(messages=Messages()))

    # 1. Sparse report with no atomic IOCs MUST NOT auto-pass required_fields_populated
    no_iocs = validator.validate_section(
        "detectionAndMitigation",
        {
            "iocs": {"hashes": [], "domains": [], "ips": [], "urls": [], "filenames": []},
            "behavioralIndicators": ["Repeated invoice API session token reuse"],
        },
    )
    req_ioc = next(c for c in no_iocs["checks"] if c["check_id"] == "required_fields_populated")
    assert req_ioc["passed"] is False
    assert req_ioc["severity"] == "blocking"
    assert no_iocs["verdict"] == "fail"

    # 2. Missing detectionMethods MUST NOT auto-pass required_fields_populated
    no_det = validator.validate_section(
        "mitigationAndResponse",
        {
            "preventiveMeasures": ["Strip untrusted proxy headers"],
            "detectionMethods": [],
            "responseActions": ["Revoke active invoice API sessions"],
            "recoveryGuidance": [],
        },
    )
    req_det = next(c for c in no_det["checks"] if c["check_id"] == "required_fields_populated")
    assert req_det["passed"] is False
    assert "detectionMethods" in (req_det["finding"] or "")
    assert no_det["verdict"] == "fail"

    # 3. Placeholder filler in obfuscation MUST NOT be bypassed by grounding and MUST fail blocking
    profile = {
        "technicalDetails": {
            "architecture": "Invoice API server",
            "operatingSystems": [],
            "dependencies": ["Reverse proxy"],
            "capabilities": ["Session validation"],
            "obfuscation": "No verified information found in the attested research",
        }
    }
    enforce_grounded_report_content(profile, _sparse_fictional_sources())
    assert "No verified information" in profile["technicalDetails"]["obfuscation"]
    filler = validator.validate_section("technicalDetails", profile["technicalDetails"])
    placeholder = next(c for c in filler["checks"] if c["check_id"] == "no_placeholder_filler")
    assert placeholder["passed"] is False
    assert placeholder["severity"] == "blocking"
    assert filler["verdict"] == "fail"


def test_post_rewrite_validation_rejects_unattested_tech_claims_introduced_by_evaluator(
    monkeypatch,
):
    call_count = 0

    class Messages:
        def create(self, **kwargs):
            nonlocal call_count
            if kwargs["response_format"] is ConsistencyEvaluation:
                return SimpleNamespace(parsed=consistency_payload())
            call_count += 1
            if call_count == 1:
                payload = section_judge_payload(
                    "technicalDetails",
                    failed_ids={"operational_utility": "Needs detail."},
                )
                return SimpleNamespace(parsed=SectionValidationResult.model_validate(payload))
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("technicalDetails")
                )
            )

    validator = SectionValidator(SimpleNamespace(messages=Messages()))
    # Enhancement tries to inject an unattested framework ("Quarkus" + "ClickHouse")
    monkeypatch.setattr(
        validator,
        "_enhance_section_with_web_search",
        lambda _name, content, _tool: {
            **content,
            "architecture": "Built on Quarkus with ClickHouse.",
            "dependencies": ["ClickHouse"],
        },
    )
    profile = {
        "claimAttribution": {
            "schemaVersion": "5",
            "claims": [
                {
                    "claimClass": "threat_activity",
                    "claimField": "riskFactors",
                    "claimIndex": 0,
                    "evidenceRole": "direct_evidence",
                    "sourceIds": ["S1"],
                    "supportingEvidence": [
                        {
                            "sourceId": "S1",
                            "excerpt": "Fictional ERP invoice API parses reverse-proxy headers.",
                        }
                    ],
                }
            ],
        },
        "technicalDetails": {
            "architecture": "Invoice API parses reverse-proxy headers.",
            "operatingSystems": [],
            "dependencies": ["Reverse proxy"],
            "capabilities": ["Session validation"],
        },
    }

    validator.validate_complete_profile(profile, tool_name="Fictional ERP")
    # Unattested Quarkus/ClickHouse rewrite MUST be rejected; original grounded content preserved
    assert "Quarkus" not in profile["technicalDetails"]["architecture"]
    assert "ClickHouse" not in profile["technicalDetails"]["dependencies"]


def test_sentence_initial_lowercase_and_passive_tech_claims_caught_without_suppressing_prose(
    threat_profile_data,
    caplog,
):
    sources = _sparse_fictional_sources(
        "Fictional ERP exposes an invoice API endpoint that allowed unauthorized "
        "session reuse when reverse-proxy headers were forwarded."
    )
    profile = deepcopy(threat_profile_data)
    profile["coreMetadata"]["name"] = "Fictional ERP"
    profile["toolOverview"]["description"] = (
        "Django powers the application. "
        "It uses django. "
        "Python is used for the backend. "
        "Fictional ERP exposes an invoice API endpoint."
    )
    profile["technicalDetails"] = {
        "architecture": (
            "Django powers the application. "
            "It uses django. "
            "Python is used for the backend. "
            "Symmetric encryption is used for payload protection. "
            "The invoice API endpoint parses reverse-proxy headers."
        ),
        "operatingSystems": [],
        "dependencies": [],
        "encryption": "Uses TLS",
        "obfuscation": "This report did not verify obfuscation mechanisms from captured sources.",
        "persistence": [],
        "capabilities": ["Unauthorized invoice API session reuse"],
    }

    report = enforce_grounded_report_content(profile, sources)
    assert "Django" not in profile["toolOverview"]["description"]
    assert "django" not in profile["toolOverview"]["description"]
    assert "Python" not in profile["toolOverview"]["description"]
    assert "invoice API endpoint" in profile["toolOverview"]["description"]
    assert "Django" not in profile["technicalDetails"]["architecture"]
    assert "django" not in profile["technicalDetails"]["architecture"]
    assert "Python" not in profile["technicalDetails"]["architecture"]
    # Normal technical prose must NOT be swept away.
    assert (
        "Symmetric encryption is used for payload protection."
        in profile["technicalDetails"]["architecture"]
    )
    assert "reverse-proxy headers" in profile["technicalDetails"]["architecture"]
    assert len(report.removed_technical_claims) >= 2

    # SectionValidator rewrite rejection must log count only, never rejected claim content.
    validator = SectionValidator(SimpleNamespace(messages=SimpleNamespace()))
    with caplog.at_level("WARNING", logger="src.core.section_validator"):
        ok = validator._rewrite_is_grounded(
            "technicalDetails",
            {"architecture": "Invoice API parses reverse-proxy headers."},
            {"architecture": "ZedFramework powers the invoice API."},
            {"coreMetadata": {"name": "Fictional ERP"}},
        )
    assert ok is False
    warning_text = "\n".join(record.getMessage() for record in caplog.records)
    assert "ZedFramework" not in warning_text
    assert "1" in warning_text


def test_run_report_evaluation_blocks_persisting_ungrounded_evaluator_rewrite(threat_profile_data):
    stored_profile = deepcopy(threat_profile_data)
    stored_profile["technicalDetails"] = {
        "architecture": "Invoice API parses reverse-proxy headers.",
        "operatingSystems": [],
        "dependencies": ["Reverse proxy"],
        "encryption": "TLS",
        "obfuscation": "This report did not verify obfuscation mechanisms from captured sources.",
        "persistence": [],
        "capabilities": ["Remote access"],
    }
    report_row = {
        "id": "rep-eval-1",
        "user_id": "user-a",
        "threat_data": stored_profile,
        "web_sources": stored_profile["webSearchSources"]["primarySources"],
        "markdown_content": "# Existing",
    }
    completed: list[dict] = []
    failed: list[str] = []

    class _FakeService:
        s3_manager = SimpleNamespace(download_content=lambda _k: "# Existing")

        def get_report(self, *_args, **_kwargs):
            return deepcopy(report_row)

        def claim_report_evaluation(self, *_args, **_kwargs):
            return "lease-1"

        def complete_report_evaluation(self, _rid, **kwargs):
            completed.append(kwargs)
            return True

        def fail_report_evaluation(self, _rid, **kwargs):
            failed.append(kwargs.get("error_code", ""))
            return True

    def _bad_evaluator(profile):
        mutated = deepcopy(dict(profile))
        mutated["technicalDetails"]["architecture"] = "Powered by Quarkus with ClickHouse."
        mutated["technicalDetails"]["dependencies"] = ["ClickHouse"]
        return SavedReportEvaluation(
            profile=mutated,
            quality_assessment={
                "evaluation_schema_version": 2,
                "verdict": "pass",
                "summary": {"evaluated_sections": 1},
            },
            evaluation_route={},
        )

    report_jobs.run_report_evaluation(
        cast(ReportStorageService, _FakeService()),
        "rep-eval-1",
        "user-a",
        reader_safe_threat_data=lambda r: deepcopy(r["threat_data"]),
        canonicalize_profile_sources=lambda p: (
            deepcopy(dict(p)),
            p["webSearchSources"]["primarySources"],
        ),
        evaluate_saved_report=_bad_evaluator,
    )
    assert completed == []
    assert failed == ["evaluator_unavailable"]


def test_embedded_evidence_correction_preserves_valid_detection_methods_and_iocs(
    threat_profile_data,
):
    profile = deepcopy(threat_profile_data)
    profile["mitigationAndResponse"] = {
        "preventiveMeasures": [
            {
                "value": "Strip untrusted proxy headers",
                "evidenceRole": "direct_evidence",
                "sourceIds": ["S1"],
                "supportingEvidence": [{"sourceId": "S1", "excerpt": "proxy header stripping"}],
            }
        ],
        "detectionMethods": [
            {
                "value": "Audit invoice API access logs for repeated session tokens",
                "evidenceRole": "direct_evidence",
                "sourceIds": ["S1"],
                "supportingEvidence": [
                    {"sourceId": "S1", "excerpt": "audit invoice API access logs"}
                ],
            }
        ],
        "responseActions": [],
        "recoveryGuidance": [],
    }
    profile["detectionAndMitigation"] = {
        "iocs": {
            "hashes": [],
            "domains": [],
            "ips": [],
            "urls": [],
            "filenames": [
                {
                    "value": "example.exe",
                    "evidenceRole": "direct_evidence",
                    "sourceIds": ["S1"],
                    "supportingEvidence": [{"sourceId": "S1", "excerpt": "example.exe"}],
                }
            ],
        },
        "behavioralIndicators": [],
    }

    correction = {
        "riskFactor": {
            "value": "Unauthorized session reuse",
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "unauthorized session reuse"}],
        },
        "forensicArtifact": {
            "claimField": "logArtifacts",
            "value": "Invoice API access logs",
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "invoice API access logs"}],
        },
        "detectionIndicator": {
            "claimField": "behavioralIndicators",
            "value": "Repeated session tokens on invoice API",
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "repeated session tokens"}],
        },
        "mitigationAction": {
            "claimField": "responseActions",
            "value": "Revoke reused session tokens",
            "evidenceRole": "direct_evidence",
            "supportingEvidence": [{"sourceId": "S1", "excerpt": "session tokens"}],
        },
    }

    _apply_embedded_evidence_correction(profile, correction)

    assert len(profile["mitigationAndResponse"]["detectionMethods"]) == 1
    assert len(profile["mitigationAndResponse"]["preventiveMeasures"]) == 1
    assert len(profile["mitigationAndResponse"]["responseActions"]) == 1
    assert len(profile["detectionAndMitigation"]["iocs"]["filenames"]) == 1
    assert len(profile["detectionAndMitigation"]["behavioralIndicators"]) == 1


def test_gap_labels_state_what_report_verified_not_blanket_source_absence(threat_profile_data):
    profile = deepcopy(threat_profile_data)
    profile["toolOverview"]["description"] = "Fictional ERP is an accounting platform."
    profile["technicalDetails"]["operatingSystems"] = []
    profile["technicalDetails"]["dependencies"] = []
    profile["technicalDetails"][
        "obfuscation"
    ] = "This report did not verify obfuscation mechanisms from captured sources."
    profile["detectionAndMitigation"]["iocs"] = {
        "hashes": [],
        "domains": [],
        "ips": [],
        "urls": [],
        "filenames": [],
    }
    profile["mitigationAndResponse"]["detectionMethods"] = []

    gaps = summarize_evidence_gaps(profile)
    assert gaps
    assert all("this report did not verify" in gap.lower() for gap in gaps)
    assert all("attested sources did not document" not in gap.lower() for gap in gaps)

    preview = format_report_content_preview(profile)
    assert preview is not None
    assert preview.startswith("Fictional ERP is an accounting platform.")
    assert "no verified atomic IOCs" in preview
    assert len(preview) <= 240

    markdown = generate_markdown(profile)
    assert "## Evidence Coverage and Gaps" in markdown
    assert "This report did not verify atomic indicators of compromise" in markdown
    assert "### Detection Methods" in markdown
    assert "This report did not verify detection methods" in markdown

    prompt = synthesis_prompt(
        "Fictional ERP",
        research_text="Attested research",
        source_catalog="[]",
        withheld_source_count=0,
    )
    assert "No verified information found in the attested research" not in prompt
    assert "technology stack" in prompt.lower()
    assert "detectionMethods" in prompt

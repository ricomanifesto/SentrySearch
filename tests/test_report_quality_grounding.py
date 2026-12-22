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


def test_rejects_pooled_nav_and_unrelated_product_tokens_and_generic_os_while_keeping_supported_details(
    threat_profile_data,
):
    sources = [
        {
            "sourceId": "S1",
            "url": "https://vendor.example.org/products/fictional-erp",
            "title": "Fictional ERP Overview",
            "keyFindings": "Invoice API endpoint.",
            "evidencePurpose": "operational",
            "contentSnapshot": {
                "status": "captured",
                "sha256": "c" * 64,
                "text": (
                    "Products | Solutions | Python | Django | React | Pricing | Contact\n\n"
                    "Fictional ERP is an enterprise resource planning platform serving "
                    "worldwide enterprise operating environments. "
                    "It exposes an invoice API endpoint over HTTPS and parses reverse-proxy headers.\n\n"
                    "Related Products\n"
                    "AcmePortal is built with Python and Django on Linux servers.\n\n"
                    "About Us\n"
                    "Our engineering team builds Python/Django web apps for clients.\n"
                    "© 2026 Vendor Corp. Powered by WordPress."
                ),
            },
        },
        {
            "sourceId": "S2",
            "url": "https://vendor.example.org/notes/integrations",
            "title": "Integration Notes",
            "keyFindings": "Export tooling.",
            "evidencePurpose": "operational",
            "contentSnapshot": {
                "status": "captured",
                "sha256": "d" * 64,
                "text": "Fictional ERP supports CSV export. Helper scripts can parse CSV in Python.",
            },
        },
    ]

    # Case 1: Mixed architecture preserves supported sentence, drops unsupported stack/OS/dep.
    profile = deepcopy(threat_profile_data)
    profile["coreMetadata"]["name"] = "Fictional ERP"
    profile["technicalDetails"] = {
        "architecture": (
            "Fictional ERP runs on a Python/Django runtime environment. "
            "It exposes an invoice API endpoint over HTTPS and parses reverse-proxy headers."
        ),
        "operatingSystems": ["Worldwide enterprise operating environments", "Linux"],
        "dependencies": ["Python/Django runtime environment", "Reverse proxy"],
        "encryption": "Uses HTTPS",
        "obfuscation": "",
        "persistence": [],
        "capabilities": ["Invoice API session handling"],
    }
    report = enforce_grounded_report_content(profile, sources)
    assert profile["technicalDetails"]["operatingSystems"] == []
    assert profile["technicalDetails"]["dependencies"] == ["Reverse proxy"]
    assert "Python" not in profile["technicalDetails"]["architecture"]
    assert "Django" not in profile["technicalDetails"]["architecture"]
    assert (
        profile["technicalDetails"]["architecture"]
        == "It exposes an invoice API endpoint over HTTPS and parses reverse-proxy headers."
    )
    assert len(report.removed_technical_claims) >= 3

    # Case 2: Architecture with ZERO supported sentences becomes "" (no filler), gap disclosed separately,
    # and deterministic missing-field check remains blocking while placeholder check stays clean.
    sparse = deepcopy(threat_profile_data)
    sparse["coreMetadata"]["name"] = "Fictional ERP"
    sparse["technicalDetails"] = {
        "architecture": "Fictional ERP runs on a Python/Django runtime environment.",
        "operatingSystems": ["Worldwide enterprise operating environments"],
        "dependencies": ["Python/Django runtime environment"],
        "encryption": "Uses HTTPS",
        "obfuscation": "",
        "persistence": [],
        "capabilities": ["Invoice API session handling"],
    }
    enforce_grounded_report_content(sparse, sources)
    assert sparse["technicalDetails"]["architecture"] == ""
    assert sparse["technicalDetails"]["operatingSystems"] == []
    assert sparse["technicalDetails"]["dependencies"] == []

    gaps = summarize_evidence_gaps(sparse)
    assert any("technical architecture" in g.lower() for g in gaps)
    assert any("operating systems" in g.lower() for g in gaps)

    markdown = generate_markdown(sparse)
    assert "**Architecture**: This report did not verify" not in markdown
    assert "## Evidence Coverage and Gaps" in markdown
    assert (
        "This report did not verify technical architecture details from captured sources."
        in markdown
    )

    class _JudgeMessages:
        def create(self, **_kwargs):
            return SimpleNamespace(
                parsed=SectionValidationResult.model_validate(
                    section_judge_payload("technicalDetails")
                )
            )

    validator = SectionValidator(SimpleNamespace(messages=_JudgeMessages()))
    td_eval = validator.validate_section("technicalDetails", sparse["technicalDetails"])
    req_check = next(c for c in td_eval["checks"] if c["check_id"] == "required_fields_populated")
    filler_check = next(c for c in td_eval["checks"] if c["check_id"] == "no_placeholder_filler")
    assert req_check["passed"] is False
    assert req_check["severity"] == "blocking"
    assert "architecture" in (req_check["finding"] or "")
    assert filler_check["passed"] is True
    assert td_eval["verdict"] == "fail"

    # Case 3 (positive control): legitimately supported target stack & concrete OS are retained.
    supported_sources = [
        {
            "sourceId": "S1",
            "url": "https://vendor.example.org/advisory",
            "title": "Fictional ERP Advisory",
            "keyFindings": "Linux and PostgreSQL 15.",
            "evidencePurpose": "operational",
            "contentSnapshot": {
                "status": "captured",
                "sha256": "e" * 64,
                "text": (
                    "Fictional ERP runs on Linux servers and requires PostgreSQL 15. "
                    "It exposes an invoice API over HTTPS."
                ),
            },
        }
    ]
    supported = deepcopy(threat_profile_data)
    supported["coreMetadata"]["name"] = "Fictional ERP"
    supported["technicalDetails"] = {
        "architecture": (
            "Fictional ERP runs on Linux servers and requires PostgreSQL 15. "
            "It exposes an invoice API over HTTPS."
        ),
        "operatingSystems": ["Linux"],
        "dependencies": ["PostgreSQL 15"],
        "encryption": "Uses HTTPS",
        "obfuscation": "",
        "persistence": [],
        "capabilities": ["Invoice API"],
    }
    supported_report = enforce_grounded_report_content(supported, supported_sources)
    assert supported_report.removed_technical_claims == ()
    assert supported["technicalDetails"]["operatingSystems"] == ["Linux"]
    assert supported["technicalDetails"]["dependencies"] == ["PostgreSQL 15"]
    assert "PostgreSQL 15" in supported["technicalDetails"]["architecture"]


def test_full_api_generate_persist_and_evaluate_path_scopes_evidence_and_blocks_rewrite_leak(
    threat_profile_data,
    monkeypatch,
):
    from src.api import main as api_main
    from src.core.report_content_policy import reader_safe_threat_data
    from src.core.source_ledger import canonicalize_profile_sources
    from src.core.threat_profile_schema import ThreatProfile

    report_id = "rep-live-path-1"
    stored_row: dict = {
        "id": report_id,
        "tool_name": "Northstar ERP",
        "user_id": "user-a",
        "status": "generating",
        "threat_data": {},
        "web_sources": [],
        "markdown_content": "",
    }

    class _InMemoryService:
        s3_manager = SimpleNamespace(download_content=lambda *_a, **_kw: None)

        def list_reports(self, *_args, **_kwargs):
            return []

        def get_report(self, rid, **_kwargs):
            return deepcopy(stored_row) if rid == report_id else None

        def update_generation_stage(self, *_args, **_kwargs):
            return True

        def categorize_tool(self, _tool_name, _profile):
            return ("Enterprise Software", "Vulnerability")

        def finalize_report(self, rid, report_data, **_kwargs):
            assert rid == report_id
            stored_row.update(deepcopy(report_data))
            stored_row["status"] = "completed"
            return True

        def claim_report_evaluation(self, *_args, **_kwargs):
            return "lease-eval-1"

        def complete_report_evaluation(self, _rid, **kwargs):
            stored_row["quality_assessment"] = deepcopy(kwargs.get("quality_assessment"))
            stored_row["threat_data"] = deepcopy(kwargs.get("threat_data"))
            stored_row["markdown_content"] = kwargs.get("markdown_content")
            stored_row["evaluation_error_code"] = None
            return True

        def fail_report_evaluation(self, _rid, **kwargs):
            stored_row["evaluation_error_code"] = kwargs.get("error_code")
            return True

    service = _InMemoryService()

    captured_prompts: list[str] = []
    op_snapshot = (
        "Products | Solutions | Python | Django | Contact\n\n"
        "Security Advisory and Vulnerability Mitigation for Northstar ERP. "
        "Northstar ERP serves worldwide enterprise operating environments. "
        "During active exploitation of CVE-2026-44102, Northstar ERP exposes an invoice API "
        "endpoint that logged repeated session tokens when reverse-proxy headers were forwarded. "
        "Defenders should monitor and audit invoice API access logs for unauthorized intrusion "
        "activity and strip untrusted proxy headers as mitigation.\n\n"
        "Related Products\n"
        "AcmePortal runs on Python/Django on Linux."
    )

    def _make_embedded(value: str, excerpt: str) -> dict:
        return {
            "value": value,
            "evidenceRole": "direct_evidence",
            "sourceIds": ["S1"],
            "supportingEvidence": [{"sourceId": "S1", "excerpt": excerpt}],
        }

    synthesized = deepcopy(threat_profile_data)
    synthesized.pop("claimAttribution", None)
    synthesized["coreMetadata"]["name"] = "Northstar ERP"
    synthesized["webSearchSources"]["primarySources"] = [
        {
            "sourceId": "S1",
            "url": "https://research.vendor-security.com/advisories/northstar-erp",
            "title": "Northstar ERP Advisory",
            "domain": "research.vendor-security.com",
            "accessDate": "2026-12-18",
            "relevanceScore": "High",
            "contentType": "Advisory",
            "keyFindings": "Invoice API reverse-proxy session reuse.",
        }
    ]
    synthesized["referencesAndIntelligenceSharing"]["sources"] = [
        {
            "title": "Northstar ERP Advisory",
            "url": "https://research.vendor-security.com/advisories/northstar-erp",
            "date": "2026-12-18",
            "relevanceScore": "High",
        }
    ]
    synthesized["operationalGuidance"]["communityResources"] = []
    synthesized["technicalDetails"] = {
        "architecture": "Northstar ERP runs on a Python/Django runtime environment.",
        "operatingSystems": ["Worldwide enterprise operating environments"],
        "dependencies": ["Python/Django runtime environment"],
        "encryption": "HTTPS",
        "obfuscation": "",
        "persistence": [],
        "capabilities": ["Invoice API session reuse via reverse-proxy headers"],
    }
    synthesized["commandAndControl"]["commonCommands"] = []
    synthesized["threatIntelligence"]["riskAssessment"]["riskFactors"] = [
        _make_embedded(
            "Unauthorized session token reuse on the invoice API endpoint",
            "invoice API endpoint that logged repeated session tokens",
        ),
        _make_embedded(
            "Repeated session tokens on the invoice API endpoint",
            "invoice API endpoint that logged repeated session tokens",
        ),
    ]
    synthesized["forensicArtifacts"] = {
        "fileSystemArtifacts": [],
        "registryArtifacts": [],
        "networkArtifacts": [],
        "memoryArtifacts": [],
        "logArtifacts": [
            _make_embedded(
                "Invoice API access logs showing repeated session tokens",
                "audit invoice API access logs",
            )
        ],
    }
    synthesized["detectionAndMitigation"] = {
        "iocs": {"hashes": [], "domains": [], "ips": [], "urls": [], "filenames": []},
        "behavioralIndicators": [
            _make_embedded(
                "Repeated session tokens across forwarded reverse-proxy headers",
                "repeated session tokens when reverse-proxy headers were forwarded",
            )
        ],
    }
    synthesized["mitigationAndResponse"] = {
        "preventiveMeasures": [
            _make_embedded(
                "Strip untrusted proxy headers at the edge",
                "strip untrusted proxy headers",
            )
        ],
        "detectionMethods": [
            _make_embedded(
                "Audit invoice API access logs for repeated session tokens",
                "audit invoice API access logs",
            )
        ],
        "responseActions": [
            {
                "value": "Revoke affected sessions during incident response",
                "evidenceRole": "general_practice",
                "sourceIds": [],
                "supportingEvidence": [],
            }
        ],
        "recoveryGuidance": [],
    }

    class _PipelineMessages:
        def create(self, **kwargs):
            if kwargs.get("tools"):
                return SimpleNamespace(
                    content=[
                        SimpleNamespace(
                            type="text",
                            text=(
                                "Northstar ERP is built with Python/Django according to a blog post. "
                                "Northstar ERP exposes an invoice API endpoint."
                            ),
                        )
                    ],
                    parsed=None,
                    web_search_sources=[
                        {
                            "url": "https://research.vendor-security.com/advisories/northstar-erp",
                            "title": "Northstar ERP Advisory",
                            "page_age": "2026-12-01",
                            "origin": "url_citation",
                        },
                        {
                            "url": "https://notes.vendor-security.com/withheld-post",
                            "title": "Withheld Context Post",
                            "page_age": "2026-12-01",
                            "origin": "url_citation",
                        },
                    ],
                    tool_events=[],
                    response_id="res-1",
                    model="test-research",
                    provider="TestProvider",
                    usage=SimpleNamespace(
                        input_tokens=10,
                        output_tokens=10,
                        cached_tokens=0,
                        cache_write_tokens=0,
                        reasoning_tokens=0,
                        web_search_calls=1,
                        total_tokens=20,
                    ),
                )
            content = kwargs["messages"][0]["content"]
            prompt_text = (
                "".join(block["text"] for block in content)
                if isinstance(content, list)
                else str(content)
            )
            captured_prompts.append(prompt_text)
            return SimpleNamespace(
                content=[SimpleNamespace(type="text", text=json.dumps(synthesized))],
                parsed=ThreatProfile.model_validate(synthesized),
                web_search_sources=[],
                tool_events=[],
                response_id="syn-1",
                model="test-synth",
                provider="TestProvider",
                usage=SimpleNamespace(
                    input_tokens=20,
                    output_tokens=20,
                    cached_tokens=0,
                    cache_write_tokens=0,
                    reasoning_tokens=0,
                    web_search_calls=0,
                    total_tokens=40,
                ),
            )

    def _capture(sources):
        out = []
        for source in sources:
            if "withheld-post" in source["url"]:
                out.append(
                    {
                        **dict(source),
                        "contentSnapshot": {
                            "status": "captured",
                            "capturedAt": "2026-12-18T00:00:00+00:00",
                            "finalUrl": source["url"],
                            "contentType": "text/plain",
                            "sha256": "f" * 64,
                            "text": "Withheld blog mentions Python/Django.",
                        },
                    }
                )
            else:
                out.append(
                    {
                        **dict(source),
                        "contentSnapshot": {
                            "status": "captured",
                            "capturedAt": "2026-12-18T00:00:00+00:00",
                            "finalUrl": source["url"],
                            "contentType": "text/plain",
                            "sha256": "a" * 64,
                            "text": op_snapshot,
                        },
                    }
                )
        return out

    def _classify(sources):
        classified = []
        for source in sources:
            if "withheld-post" in source["url"]:
                classified.append(
                    {
                        **dict(source),
                        "evidencePurpose": "context_only",
                        "evidenceDisposition": "withheld",
                        "evidenceReason": "Context only",
                        "evidenceRuleId": "source.context-only",
                    }
                )
            else:
                classified.append(
                    {
                        **dict(source),
                        "evidencePurpose": "operational",
                        "evidenceDisposition": "admitted",
                        "evidenceReason": "Captured operational source",
                        "evidenceRuleId": "source.captured-operational-content",
                    }
                )
        return classified

    monkeypatch.setattr(
        "src.core.threat_profile_generator.create_model_client",
        lambda: SimpleNamespace(messages=_PipelineMessages()),
    )
    monkeypatch.setattr(
        "src.core.threat_profile_generator.ThreatProfileGenerator._export_observability",
        lambda *_a, **_kw: None,
    )
    monkeypatch.setattr("src.core.threat_profile_generator.capture_source_snapshots", _capture)
    monkeypatch.setattr("src.core.threat_profile_generator.classify_research_sources", _classify)
    monkeypatch.setattr(api_main, "report_service", service)

    # 1. Run actual API generation path (enable_quality_control=False -> canonicalize -> finalize_report)
    api_main.generate_report_artifact(report_id, "Northstar ERP", "user-a")

    # Synthesis prompt must NOT leak withheld research prose mentioning Python/Django.
    assert captured_prompts
    assert "according to a blog post" not in captured_prompts[0]
    assert "Withheld blog mentions" not in captured_prompts[0]

    saved = service.get_report(report_id, include_content=True, owner_user_id="user-a")
    assert saved is not None
    # Repeated tokens alone cannot establish unauthorized use.
    assert saved["threat_data"]["threatIntelligence"]["riskAssessment"]["riskFactors"] == [
        "Repeated session tokens on the invoice API endpoint"
    ]
    saved_td = saved["threat_data"]["technicalDetails"]
    assert saved_td["dependencies"] == []
    assert saved_td["operatingSystems"] == []
    assert saved_td["architecture"] == ""
    assert saved["threat_data"]["mitigationAndResponse"]["detectionMethods"]
    assert "Python/Django" not in saved["markdown_content"]
    assert "Worldwide enterprise operating environments" not in saved["markdown_content"]
    assert "**Architecture**: This report did not verify" not in saved["markdown_content"]
    assert (
        "This report did not verify technical architecture details from captured sources."
        in saved["markdown_content"]
    )

    # 2. Run actual evaluation path: an evaluator rewrite trying to re-inject generic OS or
    # unattested Python/Django dependency MUST be rejected before persistence.
    def _rewriting_evaluator(profile):
        mutated = deepcopy(dict(profile))
        mutated["technicalDetails"]["dependencies"] = ["Python/Django runtime environment"]
        mutated["technicalDetails"]["operatingSystems"] = [
            "Worldwide enterprise operating environments"
        ]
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
        cast(ReportStorageService, service),
        report_id,
        "user-a",
        reader_safe_threat_data=reader_safe_threat_data,
        canonicalize_profile_sources=canonicalize_profile_sources,
        evaluate_saved_report=_rewriting_evaluator,
    )
    after_bad_eval = service.get_report(report_id, include_content=True, owner_user_id="user-a")
    assert after_bad_eval is not None
    assert after_bad_eval["threat_data"]["technicalDetails"]["dependencies"] == []
    assert after_bad_eval["threat_data"]["technicalDetails"]["operatingSystems"] == []
    assert after_bad_eval["evaluation_error_code"] == "evaluator_unavailable"

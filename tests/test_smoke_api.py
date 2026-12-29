import asyncio
import logging
import math
import uuid
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

from httpx import ASGITransport, AsyncClient
import pytest
from fastapi import HTTPException, BackgroundTasks
from sqlalchemy.exc import OperationalError

from src.auth import supabase_auth
from src.api import main as api_main
from src.core.evidence_admissibility import ContentPolicyExclusion
from src.core.markdown_generator import generate_markdown
from src.domain.reports import (
    AnalystDisposition,
    EvaluationStatus,
    EvaluationVerdict,
    EvidenceAdmissibilityStatus,
    GenerationErrorCode,
    GenerationProgress,
    GenerationStage,
    ReportAnalyticsRecord,
    ReportStatus,
    ReviewStatus,
)
from src.storage.models import Report
from dev.smoke_api import run_checks

REPO_ROOT = Path(__file__).resolve().parents[1]


def read_text(relative_path: str) -> str:
    return (REPO_ROOT / relative_path).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("origin", "status"),
    [
        ("https://sentrysearch.ricomanifesto.com", 200),
        ("https://sentry-search.vercel.app", 200),
        ("https://sentrysearch.ricomanifesto.com.example.org", 400),
    ],
)
def test_production_origin_preflights(origin, status):
    async def preflight():
        async with AsyncClient(
            transport=ASGITransport(app=api_main.app), base_url="http://test"
        ) as client:
            return await client.options(
                "/api/reports",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "authorization,content-type",
                },
            )

    response = asyncio.run(preflight())
    assert response.status_code == status
    assert response.headers.get("access-control-allow-origin") == (
        origin if status == 200 else None
    )


def test_smoke_api_exercises_local_auth_boundary_without_live_services(monkeypatch, capsys):
    for env_var in (
        "SENTRYSEARCH_SOURCE_REVISION",
        "RAILWAY_GIT_COMMIT_SHA",
        "VERCEL_GIT_COMMIT_SHA",
        "GITHUB_SHA",
    ):
        monkeypatch.delenv(env_var, raising=False)
    assert asyncio.run(run_checks()) == 0
    summary = capsys.readouterr().out.splitlines()
    assert summary[:4] == [
        "SentrySearch API smoke checks passed",
        "  root: SentrySearch API unknown",
        "  health: degraded / disconnected",
        "  readiness: HTTP 503",
    ]
    assert summary[4].startswith("  create report without auth: HTTP ")


def test_health_check_redacts_internal_exception(monkeypatch, caplog):
    def fail_connection():
        raise RuntimeError("database password leaked")

    monkeypatch.setattr(api_main.report_service, "test_connection", fail_connection)

    response = asyncio.run(api_main.health_check())

    assert response.status_code == 503
    assert response.body == b'{"status":"unhealthy","error":"Health check failed"}'
    assert "database password leaked" not in caplog.text


def test_readiness_check_fails_when_database_is_disconnected(monkeypatch):
    monkeypatch.setattr(api_main.report_service, "test_connection", lambda: False)

    response = asyncio.run(api_main.readiness_check())

    assert response.status_code == 503
    assert response.body == b'{"status":"unready","database":"disconnected"}'


def test_readiness_check_passes_when_database_is_connected(monkeypatch):
    monkeypatch.setattr(api_main.report_service, "test_connection", lambda: True)
    monkeypatch.setattr(api_main.db_manager, "check_schema", lambda: True)

    response = asyncio.run(api_main.readiness_check())

    assert response == {"status": "ready", "database": "connected", "schema": "compatible"}


def test_readiness_requires_schema_not_only_connectivity(monkeypatch):
    monkeypatch.setattr(api_main.report_service, "test_connection", lambda: True)
    monkeypatch.setattr(api_main.db_manager, "check_schema", lambda: False)
    response = asyncio.run(api_main.readiness_check())
    assert response.status_code == 503
    assert response.body == b'{"status":"unready","schema":"incompatible"}'


def test_readiness_check_redacts_internal_exception(monkeypatch):
    def fail_connection():
        raise RuntimeError("readiness password leaked")

    monkeypatch.setattr(api_main.report_service, "test_connection", fail_connection)

    response = asyncio.run(api_main.readiness_check())

    assert response.status_code == 503
    assert response.body == b'{"status":"unready","error":"Readiness check failed"}'


def test_verify_jwt_token_redacts_internal_exception(monkeypatch, caplog):
    class FailingAuth:
        def get_user(self, token: str):
            raise RuntimeError(f"token backend leaked {token}")

    class FailingSupabase:
        auth = FailingAuth()

    monkeypatch.setattr(supabase_auth, "supabase", FailingSupabase())

    with caplog.at_level(logging.WARNING):
        with pytest.raises(HTTPException) as exc_info:
            asyncio.run(supabase_auth.verify_jwt_token("Bearer secret-token"))

    assert exc_info.value.status_code == 401
    assert exc_info.value.detail == "Invalid or expired token"
    assert "secret-token" not in caplog.text


def test_verify_jwt_token_uses_server_controlled_app_metadata(monkeypatch):
    class SupabaseUser:
        id = "user-1"
        email = "user@example.com"
        user_metadata = {"role": "admin"}
        app_metadata = {"role": "analyst"}

    class SupabaseResponse:
        user = SupabaseUser()

    class Auth:
        def get_user(self, token: str):
            return SupabaseResponse()

    class Supabase:
        auth = Auth()

    monkeypatch.setattr(supabase_auth, "supabase", Supabase())

    user = asyncio.run(supabase_auth.verify_jwt_token("Bearer test-token"))

    assert user.metadata == {"role": "analyst"}


def test_admin_update_categorizations_requires_auth_before_mutation(monkeypatch):
    mutation_called = False

    def update_existing_categorizations():
        nonlocal mutation_called
        mutation_called = True
        return 1

    monkeypatch.setattr(
        api_main.report_service,
        "update_existing_categorizations",
        update_existing_categorizations,
    )
    monkeypatch.setattr(
        api_main.report_service,
        "get_threat_type_stats",
        lambda: {"malware": 1},
    )

    async def request_admin_update():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/api/admin/update-categorizations")

    response = asyncio.run(request_admin_update())

    assert response.status_code in {401, 403, 503}
    assert mutation_called is False


def test_admin_update_categorizations_rejects_non_admin_before_mutation(monkeypatch):
    mutation_called = False

    def update_existing_categorizations():
        nonlocal mutation_called
        mutation_called = True
        return 1

    monkeypatch.setattr(
        api_main.report_service,
        "update_existing_categorizations",
        update_existing_categorizations,
    )

    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(api_main.update_categorizations(user))

    assert exc_info.value.status_code == 403
    assert exc_info.value.detail == "Admin privileges required"
    assert mutation_called is False


def test_list_reports_requires_auth_before_storage_read(monkeypatch):
    storage_called = False

    def list_reports(*args, **kwargs):
        nonlocal storage_called
        storage_called = True
        return []

    monkeypatch.setattr(api_main.report_service, "list_reports", list_reports)
    monkeypatch.setattr(api_main.report_service, "count_reports", lambda **kwargs: 0)

    async def request_reports():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get("/api/reports")

    response = asyncio.run(request_reports())

    assert response.status_code in {401, 403, 503}
    assert storage_called is False


def test_get_report_requires_auth_before_storage_read(monkeypatch):
    storage_called = False

    def get_report(report_id: str, include_content: bool = True):
        nonlocal storage_called
        storage_called = True
        return {"id": report_id}

    monkeypatch.setattr(api_main.report_service, "get_report", get_report)

    async def request_report():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get("/api/reports/report-1")

    response = asyncio.run(request_report())

    assert response.status_code in {401, 403, 503}
    assert storage_called is False


def test_report_model_exposes_owner_for_api_authorization():
    report = Report(
        id=uuid.uuid4(),
        tool_name="Example",
        category="malware",
        threat_type="trojan",
        created_at=datetime.now(timezone.utc),
        user_id="owner-user",
        status="generating",
        generation_stage="researching",
    )

    assert report.to_dict()["user_id"] == "owner-user"
    assert report.to_dict()["generation_stage"] == "researching"


def test_create_report_starts_background_job_without_synchronous_generation(monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "legacy")
    generation_called = False

    class Generator:
        enable_quality_control = True

        def get_threat_intelligence(self, tool_name: str, progress_callback=None):
            nonlocal generation_called
            generation_called = True
            return {"tool_name": tool_name}

    monkeypatch.setattr(api_main, "ThreatProfileGenerator", Generator)

    created = {}

    def create_pending_report(report_id, tool_name, user_id=None):
        created.update(report_id=report_id, tool_name=tool_name, user_id=user_id)
        return report_id

    monkeypatch.setattr(api_main.report_service, "create_pending_report", create_pending_report)

    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )
    background_tasks = BackgroundTasks()

    response = asyncio.run(
        api_main.create_report(
            api_main.ReportCreate(tool_name="Cobalt Strike"),
            background_tasks,
            user,
        )
    )

    assert response["status"] == "generating"
    assert response["report_id"] == created["report_id"]
    assert created["tool_name"] == "Cobalt Strike"
    assert created["user_id"] == "analyst-user"
    # Generation must be deferred to the background task, never run on the request path.
    assert generation_called is False
    assert len(background_tasks.tasks) == 1


def test_create_report_queues_runtime_dispatch_when_local_adapter_is_enabled(monkeypatch):
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "runtime")
    monkeypatch.setenv("SENTRYRUNTIME_LOCAL_URL", "http://127.0.0.1:8080")
    created = {}

    def create_pending_report(report_id, tool_name, user_id=None, runtime_dispatch=False):
        created.update(
            report_id=report_id,
            tool_name=tool_name,
            user_id=user_id,
            runtime_dispatch=runtime_dispatch,
        )
        return report_id

    monkeypatch.setattr(api_main.report_service, "create_pending_report", create_pending_report)
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )
    background_tasks = BackgroundTasks()

    response = asyncio.run(
        api_main.create_report(
            api_main.ReportCreate(tool_name="Cobalt Strike"),
            background_tasks,
            user,
        )
    )

    assert response["status"] == "generating"
    assert created["runtime_dispatch"] is True
    assert len(background_tasks.tasks) == 0


@pytest.mark.parametrize("runtime_managed", [False, True])
def test_evaluation_retry_claims_saved_report_without_restarting_generation(
    monkeypatch, runtime_managed
):
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "legacy")
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )
    monkeypatch.setattr(
        api_main.report_service,
        "get_report",
        lambda report_id, include_content=False, owner_user_id=None: {
            "id": report_id,
            "user_id": "analyst-user",
        },
    )
    claims = []
    monkeypatch.setattr(
        api_main.report_service,
        "has_runtime_dispatch",
        lambda _report_id: runtime_managed,
        raising=False,
    )
    monkeypatch.setattr(
        api_main.report_service,
        "begin_report_evaluation",
        lambda report_id, user_id: claims.append((report_id, user_id)) or True,
    )
    monkeypatch.setattr(
        api_main,
        "ThreatProfileGenerator",
        lambda: (_ for _ in ()).throw(AssertionError("generation must not restart")),
    )
    background_tasks = BackgroundTasks()

    response = asyncio.run(api_main.retry_report_evaluation("report-1", background_tasks, user))

    assert response["evaluation_status"] == "pending"
    assert claims == [("report-1", "analyst-user")]
    assert len(background_tasks.tasks) == (0 if runtime_managed else 1)


def test_analyst_disposition_endpoint_appends_current_evaluation_judgment(monkeypatch):
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )
    calls = []
    monkeypatch.setattr(
        api_main.report_service,
        "get_report",
        lambda report_id, include_content=False, owner_user_id=None: {
            "id": report_id,
            "user_id": "analyst-user",
            "tool_name": "Security event analysis",
        },
    )

    def append_report_disposition(report_id, **kwargs):
        calls.append((report_id, kwargs))
        return {
            "id": "event-1",
            "disposition": "accepted",
            "note": "Sources checked.",
            "evaluation_attempt": 2,
            "created_at": datetime(2026, 8, 14, 12, tzinfo=timezone.utc),
            "is_current": True,
        }

    monkeypatch.setattr(
        api_main.report_service,
        "append_report_disposition",
        append_report_disposition,
    )

    event = asyncio.run(
        api_main.append_report_disposition(
            "report-1",
            api_main.AnalystDispositionCreate(
                disposition="accepted",
                note=" Sources checked. ",
            ),
            user,
        )
    )

    assert event.disposition == "accepted"
    assert event.evaluation_attempt == 2
    assert calls == [
        (
            "report-1",
            {
                "disposition": "accepted",
                "note": "Sources checked.",
                "reviewer_user_id": "analyst-user",
                "owner_user_id": "analyst-user",
            },
        )
    ]


def test_evaluator_only_job_preserves_sources_and_persists_new_score(monkeypatch):
    monkeypatch.setattr(
        api_main.report_service, "claim_report_evaluation", lambda *_args, **_kwargs: "lease-1"
    )
    profile = {
        "coreMetadata": {"name": "Example", "category": "Backdoor"},
        "webSearchSources": {
            "primarySources": [
                {
                    "title": "Primary report",
                    "url": "https://example.com/report",
                    "accessDate": "2026-08-14",
                    "relevanceScore": "High",
                    "contentType": "Report",
                    "keyFindings": "Observed behavior.",
                }
            ]
        },
    }
    monkeypatch.setattr(
        api_main.report_service,
        "get_report",
        lambda report_id, include_content=False, owner_user_id=None: {
            "id": report_id,
            "user_id": "analyst-user",
            "threat_data": profile,
        },
    )
    monkeypatch.setattr(
        api_main,
        "evaluate_saved_report",
        lambda saved: SimpleNamespace(
            succeeded=True,
            profile=saved,
            quality_assessment={"overall_score": 4.25},
            evaluation_route={"used_fallback": False},
        ),
    )
    completed = {}
    monkeypatch.setattr(
        api_main.report_service,
        "complete_report_evaluation",
        lambda report_id, **kwargs: completed.update(report_id=report_id, **kwargs) or True,
    )
    monkeypatch.setattr(
        api_main.report_service,
        "fail_report_evaluation",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("successful evaluation must not enter failure state")
        ),
    )

    api_main.run_report_evaluation("report-1", "analyst-user")

    assert completed["quality_assessment"]["overall_score"] == 4.25
    assert completed["evaluation_lease"] == "lease-1"
    assert completed["threat_data"]["webSearchSources"]["primarySources"][0]["url"] == (
        "https://example.com/report"
    )
    assert (
        completed["threat_data"]["referencesAndIntelligenceSharing"]["sources"][0]["url"]
        == "https://example.com/report"
    )


@pytest.mark.parametrize(
    "path", ["/api/reports", "/api/reports/idempotency/sub_2026-12-18-abcdef123456"]
)
@pytest.mark.parametrize(
    "tool_name",
    [
        "   ",
        "x" * 256,
        "Example\nSuite",
        "Example\rSuite",
        "Example\tSuite",
        "Example\x00Suite",
        "Example\x7fSuite",
        "Example\x85Suite",
        "Example\u2028Suite",
        "Example\u2029Suite",
    ],
)
def test_create_report_rejects_invalid_targets_before_storage(monkeypatch, path, tool_name):
    storage_called = False

    async def unexpected_admission(*_args, **_kwargs):
        pytest.fail("Invalid targets must be rejected before report admission")

    monkeypatch.setattr(api_main, "_admit_report_creation", unexpected_admission)

    def create_pending_report(*_args, **_kwargs):
        nonlocal storage_called
        storage_called = True

    monkeypatch.setattr(
        api_main.report_service,
        "create_pending_report",
        create_pending_report,
    )
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    async def authenticated_user():
        return user

    async def request_report():
        api_main.app.dependency_overrides[api_main.verify_jwt_token] = authenticated_user
        try:
            transport = ASGITransport(app=api_main.app)
            async with AsyncClient(
                transport=transport,
                base_url="http://testserver",
            ) as client:
                return await client.post(
                    path,
                    json={"tool_name": tool_name},
                )
        finally:
            api_main.app.dependency_overrides.clear()

    response = asyncio.run(request_report())

    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "tool_name"]
    assert storage_called is False


@pytest.mark.parametrize("target", ["Cobalt Strike", "X", "x" * 255, 'Équipe / 東京 "C++" (v2.1)'])
def test_report_create_normalizes_target_whitespace(target):
    request = api_main.ReportCreate(tool_name=f"  {target}  ")

    assert request.tool_name == target


def test_background_generation_marks_failed_without_leaking_detail(monkeypatch):
    class FailingGenerator:
        def get_threat_intelligence(self, tool_name: str, progress_callback=None):
            return {"error": f"provider key leaked for {tool_name}"}

    monkeypatch.setattr(api_main, "ThreatProfileGenerator", FailingGenerator)

    marked = {}

    def mark_report_failed(report_id, **failure):
        marked["report_id"] = report_id
        marked.update(failure)
        return True

    def finalize_report(*args, **kwargs):
        raise AssertionError("finalize_report must not run when generation fails")

    monkeypatch.setattr(api_main.report_service, "mark_report_failed", mark_report_failed)
    monkeypatch.setattr(api_main.report_service, "finalize_report", finalize_report)

    # Must not raise, and must record the failure on the row rather than surface detail.
    api_main.run_report_generation("report-1", "SecretTool", "analyst-user")

    assert marked["report_id"] == "report-1"
    assert marked["error_code"] is GenerationErrorCode.MODEL_OUTPUT_INVALID
    assert marked["retryable"] is True
    assert marked["failure"]["schema_version"] == 1


def _generate_with_failing_evaluation(monkeypatch, error):
    marked: list[str] = []

    def evaluate(_report_id, _user_id):
        raise error

    monkeypatch.setattr(api_main, "generate_report_artifact", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(api_main, "run_report_evaluation", evaluate)
    monkeypatch.setattr(
        api_main.report_service,
        "mark_report_failed",
        lambda report_id, **_kwargs: marked.append(report_id),
    )
    api_main.run_report_generation("report-1", "Example", "analyst-user")
    assert marked == []  # The saved report stays completed.


def test_background_generation_contains_an_evaluation_error_without_logging_its_text(
    monkeypatch, caplog
):
    error = OperationalError(
        "SELECT private_statement", {"id": "private-value"}, Exception("private-database-detail")
    )
    with caplog.at_level(logging.INFO):
        _generate_with_failing_evaluation(monkeypatch, error)

    [record] = [item for item in caplog.records if item.name == "src.api.main"]
    assert record.levelno == logging.ERROR
    assert "report-1" in record.getMessage() and "OperationalError" in record.getMessage()
    assert "private" not in caplog.text


def test_background_generation_keeps_the_content_policy_result_of_an_evaluation(
    monkeypatch, caplog
):
    with caplog.at_level(logging.INFO):
        _generate_with_failing_evaluation(monkeypatch, ContentPolicyExclusion("private-title"))

    [record] = [item for item in caplog.records if item.name == "src.api.main"]
    assert record.levelno == logging.INFO
    assert record.getMessage() == (
        "Report report-1 is unavailable for generation under content policy"
    )
    assert "private" not in caplog.text


def _request_evaluation_retry(monkeypatch, loaded_reports):
    """Send a retry whose endpoint and background job each load the report once."""
    reports = Mock(get_report=Mock(side_effect=loaded_reports))
    reports.has_runtime_dispatch.return_value = False
    reports.begin_report_evaluation.return_value = True
    reports.claim_report_evaluation.return_value = "lease-1"
    user = supabase_auth.AuthenticatedUser("analyst-user", "analyst@example.com", {})
    monkeypatch.setenv("SENTRYSEARCH_EXECUTION_MODE", "legacy")
    monkeypatch.setattr(api_main, "report_service", reports)
    monkeypatch.setitem(api_main.app.dependency_overrides, api_main.verify_jwt_token, lambda: user)

    async def request():
        # The transport raises any error that escapes the background task.
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/api/reports/report-1/evaluation")

    response = asyncio.run(request())
    assert response.status_code == 200
    assert response.json()["evaluation_status"] == "pending"
    assert reports.get_report.call_count == 2
    return reports


def test_evaluation_retry_contains_an_error_without_logging_its_text(monkeypatch, caplog):
    error = OperationalError(
        "SELECT private_statement", {"id": "private-value"}, Exception("private-database-detail")
    )
    report = {"id": "report-1", "user_id": "analyst-user"}
    with caplog.at_level(logging.INFO):
        _request_evaluation_retry(monkeypatch, [report, error])

    [record] = [item for item in caplog.records if item.name == "src.api.main"]
    assert record.levelno == logging.ERROR
    assert "report-1" in record.getMessage() and "OperationalError" in record.getMessage()
    assert "private" not in caplog.text


def test_evaluation_retry_still_retires_a_report_excluded_by_content_policy(monkeypatch, caplog):
    report = {"id": "report-1", "user_id": "analyst-user"}
    excluded = {**report, "tool_name": "[Virtual Event] private-title"}
    with caplog.at_level(logging.INFO):
        reports = _request_evaluation_retry(monkeypatch, [report, excluded])

    reports.fail_report_evaluation.assert_called_once_with(
        "report-1", evaluation_lease="lease-1", error_code="content_policy_excluded"
    )
    [record] = [item for item in caplog.records if item.name.startswith("src.api")]
    assert record.levelno == logging.INFO
    assert record.getMessage() == (
        "Report report-1 is unavailable for evaluation under content policy"
    )
    assert "private" not in caplog.text


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit, asyncio.CancelledError])
def test_background_evaluation_does_not_swallow_an_interrupt(monkeypatch, error):
    monkeypatch.setattr(api_main, "run_report_evaluation", Mock(side_effect=error))
    with pytest.raises(error):
        api_main.run_background_evaluation("report-1", "analyst-user")


def test_report_artifact_generation_raises_for_runtime_without_marking_terminal(monkeypatch):
    class FailingGenerator:
        def get_threat_intelligence(self, tool_name: str, progress_callback=None):
            return {"error": f"provider detail for {tool_name}"}

    monkeypatch.setattr(api_main, "ThreatProfileGenerator", FailingGenerator)
    monkeypatch.setattr(
        api_main.report_service,
        "mark_report_failed",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("runtime decides when the report becomes terminal")
        ),
    )

    with pytest.raises(api_main.ReportGenerationExecutionError) as raised:
        api_main.generate_report_artifact("report-1", "SecretTool", "analyst-user")

    assert raised.value.generation_failure["error_code"] == "model_output_invalid"
    assert "provider detail" not in str(raised.value)


def test_background_generation_maps_profile_to_storage_schema(monkeypatch):
    profile = {
        "coreMetadata": {"name": "Cobalt Strike", "category": "Post-exploitation framework"},
        "toolOverview": {
            "description": "A dual-use post-exploitation framework used in adversary operations."
        },
        "webSearchSources": {
            "primarySources": [
                {
                    "title": "MITRE ATT&CK: Cobalt Strike",
                    "url": "https://attack.mitre.org/software/S0154/",
                    "domain": "attack.mitre.org",
                    "accessDate": "2026-08-13",
                    "relevanceScore": "0.96",
                    "contentType": "Knowledge base",
                    "keyFindings": "Maps observed behavior to ATT&CK techniques.",
                }
            ]
        },
        "_quality_assessment": {"overall_score": 4.1},
        "_processing_time_ms": 965000,
        "_research_route": {
            "requested_models": ["google/gemma-4-26b-a4b-it:free"],
            "requested_providers": ["google-ai-studio"],
            "selected_models": ["google/gemma-4-26b-a4b-it"],
            "actual_models": ["google/gemma-4-26b-a4b-it"],
            "providers": ["Google AI Studio"],
            "used_fallback": True,
            "request_count": 3,
        },
        "_synthesis_route": {
            "requested_models": ["google/gemma-4-26b-a4b-it:free"],
            "requested_providers": ["google-ai-studio"],
            "selected_models": ["google/gemma-4-26b-a4b-it"],
            "actual_models": ["google/gemma-4-26b-a4b-it"],
            "providers": ["Google AI Studio"],
            "used_fallback": True,
            "request_count": 1,
        },
        "_evaluation_route": {
            "requested_models": ["google/gemma-4-31b-it:free"],
            "requested_providers": ["google-ai-studio"],
            "selected_models": ["google/gemma-4-31b-it:free"],
            "actual_models": ["google/gemma-4-31b-it:free"],
            "providers": ["Google AI Studio"],
            "used_fallback": False,
            "request_count": 12,
        },
    }

    class Generator:
        def get_threat_intelligence(self, tool_name: str, progress_callback=None):
            if progress_callback:
                progress_callback(
                    GenerationProgress(
                        progress=0.2,
                        stage=GenerationStage.RESEARCHING,
                        message="Processing can be reworded without changing this stage.",
                    )
                )
                progress_callback(
                    GenerationProgress(
                        progress=0.7,
                        stage=GenerationStage.SYNTHESIZING,
                        message="Research wording cannot pull this stage backward.",
                    )
                )
                progress_callback(
                    GenerationProgress(
                        progress=0.75,
                        stage=GenerationStage.VALIDATING,
                        message="Checking the structured response.",
                    )
                )
                progress_callback(
                    GenerationProgress(
                        progress=1.0,
                        stage=GenerationStage.FINALIZING,
                        message="Saving the review record.",
                    )
                )
            return profile

    monkeypatch.setattr(api_main, "ThreatProfileGenerator", Generator)

    captured = {}
    captured_stages = []
    evaluation_calls = []

    def finalize_report(report_id, report_data, user_id=None, *, generation_lease=None):
        assert generation_lease is None
        captured.update(report_id=report_id, report_data=report_data, user_id=user_id)
        return report_id

    monkeypatch.setattr(api_main.report_service, "finalize_report", finalize_report)
    monkeypatch.setattr(
        api_main,
        "run_report_evaluation",
        lambda report_id, user_id: evaluation_calls.append((report_id, user_id)),
    )
    monkeypatch.setattr(
        api_main.report_service,
        "update_generation_stage",
        lambda report_id, stage, **_kwargs: captured_stages.append((report_id, stage)),
        raising=False,
    )

    api_main.run_report_generation("report-9", "Cobalt Strike", "analyst-user")

    data = captured["report_data"]
    assert captured["user_id"] == "analyst-user"
    # The raw profile is persisted as structured extraction data, plus a rendered
    # narrative, the quality score, real timing, and search tags.
    assert data["threat_data"] is not profile
    assert "_research_route" not in data["threat_data"]
    assert "_synthesis_route" not in data["threat_data"]
    assert "_evaluation_route" not in data["threat_data"]
    assert data["generation_route"] is None
    assert data["research_route"] == profile["_research_route"]
    assert data["synthesis_route"] == profile["_synthesis_route"]
    assert data["evaluation_route"] is None
    assert data["quality_score"] is None
    assert data["quality_assessment"] is None
    assert data["evaluation_status"] == "pending"
    assert data["evaluation_attempts"] == 1
    assert data["evaluated_at"] is None
    assert data["processing_time_ms"] == 965000
    assert data["category"] == "malware"
    assert data["threat_type"] == "post_exploitation_framework"
    assert data["web_sources"] == profile["webSearchSources"]["primarySources"]
    assert (
        data["threat_data"]["referencesAndIntelligenceSharing"]["sources"][0]["url"]
        == data["web_sources"][0]["url"]
    )
    assert data["content_preview"].startswith("A dual-use post-exploitation framework")
    assert "cobalt strike" in data["search_tags"]
    assert isinstance(data["markdown_content"], str) and data["markdown_content"]
    assert captured_stages == [
        ("report-9", "researching"),
        ("report-9", "synthesizing"),
        ("report-9", "validating"),
        ("report-9", "finalizing"),
    ]
    assert evaluation_calls == [("report-9", "analyst-user")]


def test_unknown_stored_generation_stage_falls_back_to_report_status():
    assert (
        api_main.get_generation_stage(
            {"status": "generating", "generation_stage": "legacy-unknown-stage"}
        )
        == api_main.GenerationStage.QUEUED
    )


def test_markdown_generation_redacts_internal_exception_detail():
    markdown = generate_markdown(
        {
            "coreMetadata": {"name": "SecretTool"},
            "_quality_assessment": {"overall_score": "secret-score"},
        }
    )

    assert markdown == (
        "# Error in Markdown Generation\n\n"
        "The report could not be rendered. Please retry generation."
    )
    assert "not supported" not in markdown
    assert "SecretTool" not in markdown


def test_report_list_omits_search_tags_the_dashboard_filter_cannot_reach(monkeypatch):
    # The dashboard finds CVE reports with query=CVE-, which searches the title, category and
    # threat type. Its matcher also reads search_tags. If list rows start carrying them, that
    # filter has to cover tags too, or reports with a CVE only in a tag lose their match.
    row = {
        "id": "tagged-report",
        "tool_name": "Example Appliance",
        "category": "appliance",
        "threat_type": "other",
        "quality_score": None,
        "created_at": datetime.now(timezone.utc),
        "status": "completed",
        "search_tags": ["cve-2026-138442"],
    }
    monkeypatch.setattr(api_main.report_service, "list_reports", lambda **kwargs: [row])
    monkeypatch.setattr(api_main.report_service, "count_reports", lambda **kwargs: 1)
    user = supabase_auth.AuthenticatedUser("analyst-user", "analyst@example.com", {})
    monkeypatch.setitem(api_main.app.dependency_overrides, api_main.verify_jwt_token, lambda: user)

    async def request_list():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get("/api/reports?limit=100")

    response = asyncio.run(request_list())

    assert response.status_code == 200
    assert [report["id"] for report in response.json()["reports"]] == ["tagged-report"]
    assert (
        "search_tags" not in response.json()["reports"][0]
    ), "List rows now carry search_tags: widen the dashboard's CVE- report query to cover them"


def test_search_reports_requires_auth_before_storage_read(monkeypatch):
    storage_called = False

    def search_reports(*args, **kwargs):
        nonlocal storage_called
        storage_called = True
        return []

    monkeypatch.setattr(api_main.report_service, "search_reports", search_reports)
    monkeypatch.setattr(api_main.report_service, "count_search_results", lambda **kwargs: 0)

    async def request_search():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.post("/api/search", json={"query": "example"})

    response = asyncio.run(request_search())

    assert response.status_code in {401, 403, 503}
    assert storage_called is False


def test_search_reports_filters_by_authenticated_non_admin(monkeypatch):
    captured_search_kwargs = {}
    captured_count_kwargs = {}

    def search_reports(**kwargs):
        captured_search_kwargs.update(kwargs)
        return []

    def count_search_results(**kwargs):
        captured_count_kwargs.update(kwargs)
        return 0

    monkeypatch.setattr(api_main.report_service, "search_reports", search_reports)
    monkeypatch.setattr(api_main.report_service, "count_search_results", count_search_results)

    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    response = asyncio.run(
        api_main.search_reports(
            api_main.SearchFilters(
                query="example",
                threat_types=["malware"],
                tags=["apt"],
                min_quality_score=3.0,
                date_range_days=30,
            ),
            api_main.PaginationParams(sort_by="quality_score", sort_order="desc"),
            user,
        )
    )

    assert response["reports"] == []
    assert captured_search_kwargs["user_id"] == "analyst-user"
    assert captured_search_kwargs["search_query"] == "example"
    assert captured_search_kwargs["threat_types"] == ["malware"]
    assert captured_search_kwargs["tags"] == ["apt"]
    assert captured_search_kwargs["min_quality_score"] == 3.0
    assert captured_search_kwargs["sort_by"] == "quality_score"
    assert captured_search_kwargs["sort_order"] == "desc"
    assert "created_after" in captured_search_kwargs
    assert captured_count_kwargs["user_id"] == "analyst-user"
    assert captured_count_kwargs["search_query"] == "example"
    assert captured_count_kwargs["threat_types"] == ["malware"]
    assert captured_count_kwargs["tags"] == ["apt"]
    assert captured_count_kwargs["min_quality_score"] == 3.0
    assert "created_after" in captured_count_kwargs


def test_search_filters_requires_auth_before_storage_read(monkeypatch):
    storage_called = False

    def get_unique_threat_types(*args, **kwargs):
        nonlocal storage_called
        storage_called = True
        return []

    monkeypatch.setattr(api_main.report_service, "get_unique_threat_types", get_unique_threat_types)
    monkeypatch.setattr(api_main.report_service, "get_unique_categories", lambda **kwargs: [])
    monkeypatch.setattr(api_main.report_service, "get_popular_tags", lambda **kwargs: [])

    async def request_filters():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get("/api/search/filters")

    response = asyncio.run(request_filters())

    assert response.status_code in {401, 403, 503}
    assert storage_called is False


def test_search_filters_scope_by_authenticated_non_admin(monkeypatch):
    captured_threat_kwargs = {}
    captured_category_kwargs = {}
    captured_tag_kwargs = {}

    def get_unique_threat_types(**kwargs):
        captured_threat_kwargs.update(kwargs)
        return []

    def get_unique_categories(**kwargs):
        captured_category_kwargs.update(kwargs)
        return []

    def get_popular_tags(**kwargs):
        captured_tag_kwargs.update(kwargs)
        return []

    monkeypatch.setattr(api_main.report_service, "get_unique_threat_types", get_unique_threat_types)
    monkeypatch.setattr(api_main.report_service, "get_unique_categories", get_unique_categories)
    monkeypatch.setattr(api_main.report_service, "get_popular_tags", get_popular_tags)

    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    response = asyncio.run(api_main.get_search_filters(user))

    assert response["threat_types"] == []
    assert captured_threat_kwargs["user_id"] == "analyst-user"
    assert captured_category_kwargs["user_id"] == "analyst-user"
    assert captured_tag_kwargs["user_id"] == "analyst-user"


def test_report_responses_default_null_quality_score(monkeypatch):
    stored_report = {
        "id": "report-1",
        "tool_name": "Example",
        "category": None,
        "threat_type": None,
        "created_at": datetime.now(timezone.utc),
        "quality_score": None,
        "processing_time_ms": None,
        "user_id": "analyst-user",
    }
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    monkeypatch.setattr(api_main.report_service, "list_reports", lambda **kwargs: [stored_report])
    monkeypatch.setattr(api_main.report_service, "count_reports", lambda **kwargs: 1)

    response = asyncio.run(api_main.list_reports(api_main.PaginationParams(), user))

    assert response["reports"][0].quality_score is None
    assert response["reports"][0].processing_time_ms == 0
    assert response["reports"][0].category == "unknown"
    assert response["reports"][0].threat_type == "unknown"
    assert response["reports"][0].eligible_for_judgment is False


def test_report_detail_defaults_null_quality_score(monkeypatch):
    stored_report = {
        "id": "report-1",
        "tool_name": "Example",
        "category": None,
        "threat_type": None,
        "created_at": datetime.now(timezone.utc),
        "quality_score": None,
        "processing_time_ms": None,
        "user_id": "analyst-user",
    }
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    monkeypatch.setattr(
        api_main.report_service, "get_report", lambda *args, **kwargs: stored_report
    )

    response = asyncio.run(api_main.get_report("report-1", True, user))

    assert response.quality_score is None
    assert response.processing_time_ms == 0
    assert response.category == "unknown"
    assert response.threat_type == "unknown"
    assert response.web_sources == []
    assert response.generation_route is None
    assert response.evaluation_route is None


def test_report_detail_exposes_a_blocking_evidence_record_without_acceptance(
    monkeypatch,
):
    stored_report = {
        "id": "report-blocked-evidence",
        "tool_name": "Noodle RAT",
        "category": "malware",
        "threat_type": "remote_access_trojan",
        "created_at": datetime.now(timezone.utc),
        "status": "completed",
        "evaluation_status": "completed",
        "quality_score": 4.4,
        "processing_time_ms": 1200,
        "user_id": "analyst-user",
        "evidence_admissibility_status": "blocked",
        "evidence_admissibility_version": "1",
        "evidence_admissibility": {
            "schemaVersion": "1",
            "status": "blocked",
            "sourceObservations": [],
            "indicatorObservations": [
                {
                    "claimField": "ips",
                    "claimIndex": 0,
                    "value": "198.51.100.87",
                    "disposition": "rejected",
                    "reason": "Documentation-only address space cannot be operational.",
                    "ruleId": "indicator.ip-documentation",
                }
            ],
            "blockingFindings": ["TEST-NET-2 address was rejected."],
            "summary": {"rejectedIndicators": 1},
        },
    }
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )
    monkeypatch.setattr(
        api_main.report_service, "get_report", lambda *args, **kwargs: stored_report
    )

    response = asyncio.run(api_main.get_report("report-blocked-evidence", True, user))

    assert response.review_status.value == "needs_attention"
    assert response.eligible_for_judgment is True
    assert response.eligible_for_acceptance is False
    assert response.eligible_for_handoff is False
    assert response.evidence_admissibility is not None
    assert response.evidence_admissibility.indicator_observations[0].value == "198.51.100.87"


def test_report_response_handoff_requires_current_acceptance_and_passed_evidence():
    fields = api_main.report_response_fields(
        {
            "id": "report-handoff-ready",
            "tool_name": "Cobalt Strike",
            "category": "malware",
            "threat_type": "post_exploitation_framework",
            "created_at": datetime.now(timezone.utc),
            "status": "completed",
            "evaluation_status": "completed",
            "quality_score": 4.2,
            "claim_attribution_version": "5",
            "evidence_admissibility_status": "passed",
            "analyst_disposition": "accepted",
            "web_sources": [{"url": "https://example.com/report"}],
        }
    )

    assert fields["eligible_for_acceptance"] is True
    assert fields["eligible_for_handoff"] is True


def test_schema_four_record_cannot_inherit_a_passed_current_safety_attestation():
    fields = api_main.report_response_fields(
        {
            "id": "retained-schema-four",
            "tool_name": "Noodle RAT",
            "category": "malware",
            "threat_type": "remote_access_trojan",
            "created_at": datetime.now(timezone.utc),
            "status": "completed",
            "evaluation_status": "completed",
            "quality_score": 4.57,
            "claim_attribution_version": "4",
            "evidence_admissibility_status": "passed",
            "analyst_disposition": "unreviewed",
            "web_sources": [{"url": "https://example.com/report"}],
        }
    )

    assert fields["evidence_admissibility_status"] == "unassessed"
    assert fields["review_status"] == "needs_attention"
    assert fields["eligible_for_acceptance"] is False


def test_report_detail_returns_persisted_model_route_provenance(monkeypatch):
    route = {
        "requested_models": ["google/gemma-4-26b-a4b-it:free"],
        "requested_providers": ["google-ai-studio"],
        "selected_models": ["google/gemma-4-26b-a4b-it"],
        "actual_models": ["google/gemma-4-26b-a4b-it"],
        "providers": ["Google AI Studio"],
        "used_fallback": True,
        "request_count": 4,
    }
    stored_report = {
        "id": "report-fallback",
        "tool_name": "Sliver",
        "category": "malware",
        "threat_type": "post_exploitation_framework",
        "created_at": datetime.now(timezone.utc),
        "quality_score": 4.0,
        "processing_time_ms": 1200,
        "user_id": "analyst-user",
        "generation_route": route,
        "evaluation_route": None,
    }
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )
    monkeypatch.setattr(
        api_main.report_service, "get_report", lambda *args, **kwargs: stored_report
    )

    response = asyncio.run(api_main.get_report("report-fallback", True, user))

    assert response.generation_route is not None
    assert response.generation_route.used_fallback is True
    assert response.generation_route.actual_models == ["google/gemma-4-26b-a4b-it"]


def test_report_detail_derives_structured_sources_from_legacy_profile(monkeypatch):
    stored_report = {
        "id": "report-legacy",
        "tool_name": "Cobalt Strike",
        "category": "malware",
        "threat_type": "post_exploitation_framework",
        "created_at": datetime.now(timezone.utc),
        "quality_score": 4.1,
        "processing_time_ms": 1200,
        "generation_stage": "validating",
        "user_id": "analyst-user",
        "threat_data": {
            "webSearchSources": {
                "primarySources": [
                    {
                        "title": "MITRE ATT&CK: Cobalt Strike",
                        "url": "https://attack.mitre.org/software/S0154/",
                        "domain": "attack.mitre.org",
                        "accessDate": "2026-08-13",
                        "relevanceScore": "0.96",
                        "contentType": "Knowledge base",
                        "keyFindings": "Maps observed behavior to ATT&CK techniques.",
                    }
                ]
            }
        },
    }
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    monkeypatch.setattr(
        api_main.report_service, "get_report", lambda *args, **kwargs: stored_report
    )

    response = asyncio.run(api_main.get_report("report-legacy", True, user))

    assert len(response.web_sources) == 1
    source = response.web_sources[0]
    assert source.title == "MITRE ATT&CK: Cobalt Strike"
    assert source.url == "https://attack.mitre.org/software/S0154/"
    assert source.access_date == "2026-08-13"
    assert source.key_findings.startswith("Maps observed behavior")
    assert response.generation_stage == "validating"


def test_search_results_default_null_quality_score(monkeypatch):
    stored_report = {
        "id": "report-1",
        "tool_name": "Example",
        "category": None,
        "threat_type": None,
        "created_at": datetime.now(timezone.utc),
        "quality_score": None,
        "processing_time_ms": None,
        "user_id": "analyst-user",
    }
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    monkeypatch.setattr(api_main.report_service, "search_reports", lambda **kwargs: [stored_report])
    monkeypatch.setattr(api_main.report_service, "count_search_results", lambda **kwargs: 1)

    response = asyncio.run(
        api_main.search_reports(
            api_main.SearchFilters(query="example"),
            api_main.PaginationParams(),
            user,
        )
    )

    assert response["reports"][0].quality_score is None
    assert response["reports"][0].processing_time_ms == 0
    assert response["reports"][0].category == "unknown"
    assert response["reports"][0].threat_type == "unknown"


def test_search_passes_canonical_review_and_generation_states_to_storage(monkeypatch):
    captured_search = {}
    captured_count = {}
    monkeypatch.setattr(
        api_main.report_service,
        "search_reports",
        lambda **kwargs: captured_search.update(kwargs) or [],
    )
    monkeypatch.setattr(
        api_main.report_service,
        "count_search_results",
        lambda **kwargs: captured_count.update(kwargs) or 0,
    )
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    asyncio.run(
        api_main.search_reports(
            api_main.SearchFilters(
                statuses=[ReportStatus.COMPLETED],
                review_statuses=[api_main.ReviewStatus.NEEDS_ATTENTION],
            ),
            api_main.PaginationParams(),
            user,
        )
    )

    assert captured_search["statuses"] == [ReportStatus.COMPLETED]
    assert captured_search["review_statuses"] == [api_main.ReviewStatus.NEEDS_ATTENTION]
    assert captured_count["statuses"] == [ReportStatus.COMPLETED]
    assert captured_count["review_statuses"] == [api_main.ReviewStatus.NEEDS_ATTENTION]


def test_analytics_requires_auth_before_storage_read(monkeypatch):
    storage_called = False

    def count_reports(**kwargs):
        nonlocal storage_called
        storage_called = True
        return 0

    monkeypatch.setattr(api_main.report_service, "count_reports", count_reports)

    async def request_analytics():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get("/api/analytics")

    response = asyncio.run(request_analytics())

    assert response.status_code in {401, 403, 503}
    assert storage_called is False


def test_dashboard_analytics_requires_auth_before_storage_read(monkeypatch):
    storage_called = False

    def count_reports(**kwargs):
        nonlocal storage_called
        storage_called = True
        return 0

    monkeypatch.setattr(api_main.report_service, "count_reports", count_reports)

    async def request_dashboard_analytics():
        transport = ASGITransport(app=api_main.app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.get("/api/analytics/dashboard")

    response = asyncio.run(request_dashboard_analytics())

    assert response.status_code in {401, 403, 503}
    assert storage_called is False


@pytest.mark.parametrize("stored_count", [0, 1])
def test_analytics_filters_report_reads_by_authenticated_non_admin(monkeypatch, stored_count):
    captured_count_kwargs = []
    captured_analytics_kwargs = {}
    captured_list_kwargs = {}

    def count_reports(**kwargs):
        captured_count_kwargs.append(kwargs)
        return stored_count

    def list_analytics_records(**kwargs):
        captured_analytics_kwargs.update(kwargs)
        return []

    def list_reports(**kwargs):
        captured_list_kwargs.update(kwargs)
        return []

    monkeypatch.setattr(api_main.report_service, "count_reports", count_reports)
    monkeypatch.setattr(api_main.report_service, "list_analytics_records", list_analytics_records)
    monkeypatch.setattr(api_main.report_service, "list_reports", list_reports)

    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    response = asyncio.run(api_main.get_analytics("30d", user))

    assert response["overview"]["total_reports"] == stored_count
    assert len(captured_count_kwargs) >= 1
    assert all(kwargs["user_id"] == "analyst-user" for kwargs in captured_count_kwargs)
    assert captured_analytics_kwargs["user_id"] == "analyst-user"
    assert "created_after" in captured_analytics_kwargs
    if stored_count:
        assert captured_list_kwargs["user_id"] == "analyst-user"
    else:
        assert captured_list_kwargs == {}


def test_analytics_trends_are_derived_from_persisted_records():
    start = datetime(2026, 8, 10, tzinfo=timezone.utc)
    records = [
        ReportAnalyticsRecord(
            created_at=start,
            quality_score=4.5,
            processing_time_ms=1000,
            status=ReportStatus.COMPLETED,
            threat_type="malware",
        ),
        ReportAnalyticsRecord(
            created_at=start + timedelta(days=1),
            quality_score=2.5,
            processing_time_ms=3000,
            status=ReportStatus.FAILED,
            threat_type="malware",
        ),
    ]

    trends = api_main.build_analytics_trends(records, start_date=start, days=1)

    assert [point["count"] for point in trends["daily_reports"]] == [1, 1]
    assert [point["avg_time_ms"] for point in trends["processing_time_trends"]] == [
        1000,
        3000,
    ]
    assert trends["threat_type_distribution"] == [
        {"threat_type": "malware", "count": 2, "percentage": 100.0}
    ]
    assert [bucket["count"] for bucket in trends["quality_score_distribution"]] == [
        1,
        0,
        1,
        0,
        0,
    ]


def test_route_performance_separates_primary_fallback_and_legacy_reports():
    start = datetime(2026, 8, 14, tzinfo=timezone.utc)
    records = [
        ReportAnalyticsRecord(
            created_at=start,
            quality_score=4.0,
            processing_time_ms=1000,
            status=ReportStatus.COMPLETED,
            threat_type="malware",
            generation_used_fallback=False,
            generation_route_scope=api_main.GenerationRouteScope.SYNTHESIS,
        ),
        ReportAnalyticsRecord(
            created_at=start,
            quality_score=3.0,
            processing_time_ms=3000,
            status=ReportStatus.COMPLETED,
            threat_type="malware",
            generation_used_fallback=True,
            generation_route_scope=api_main.GenerationRouteScope.SYNTHESIS,
        ),
        ReportAnalyticsRecord(
            created_at=start,
            quality_score=None,
            processing_time_ms=5000,
            status=ReportStatus.COMPLETED,
            threat_type="malware",
            generation_used_fallback=None,
            generation_route_scope=api_main.GenerationRouteScope.LEGACY_AGGREGATE,
        ),
        ReportAnalyticsRecord(
            created_at=start,
            quality_score=None,
            processing_time_ms=None,
            status=ReportStatus.FAILED,
            threat_type="malware",
            generation_used_fallback=None,
        ),
    ]

    comparison = api_main.build_route_performance(records)
    uncertainty_keys = (
        "quality_half_width",
        "quality_interval",
        "distinguishable_from",
        "evaluated_v2_count",
        "gate_passed_count",
        "pass_rate",
        "pass_rate_half_width",
        "pass_rate_interval",
        "pass_rate_distinguishable_from",
    )
    uncertainty = [{key: route.pop(key) for key in uncertainty_keys} for route in comparison]

    single_report_width = math.sqrt(math.log(40) / 2) * 5
    empty_v2 = {
        "evaluated_v2_count": 0,
        "gate_passed_count": 0,
        "pass_rate": None,
        "pass_rate_half_width": None,
        "pass_rate_interval": None,
        "pass_rate_distinguishable_from": [],
    }
    assert uncertainty == [
        {
            "quality_half_width": pytest.approx(single_report_width),
            "quality_interval": [0.0, 5.0],
            "distinguishable_from": [],
            **empty_v2,
        },
        {
            "quality_half_width": pytest.approx(single_report_width),
            "quality_interval": [0.0, 5.0],
            "distinguishable_from": [],
            **empty_v2,
        },
        {
            "quality_half_width": None,
            "quality_interval": None,
            "distinguishable_from": [],
            **empty_v2,
        },
        {
            "quality_half_width": None,
            "quality_interval": None,
            "distinguishable_from": [],
            **empty_v2,
        },
    ]
    assert comparison == [
        {
            "route": "primary",
            "report_count": 1,
            "scored_report_count": 1,
            "runtime_recorded_count": 1,
            "avg_quality_score": 4.0,
            "avg_processing_time_ms": 1000.0,
        },
        {
            "route": "fallback",
            "report_count": 1,
            "scored_report_count": 1,
            "runtime_recorded_count": 1,
            "avg_quality_score": 3.0,
            "avg_processing_time_ms": 3000.0,
        },
        {
            "route": "legacy_aggregate",
            "report_count": 1,
            "scored_report_count": 0,
            "runtime_recorded_count": 1,
            "avg_quality_score": None,
            "avg_processing_time_ms": 5000.0,
        },
        {
            "route": "unrecorded",
            "report_count": 0,
            "scored_report_count": 0,
            "runtime_recorded_count": 0,
            "avg_quality_score": None,
            "avg_processing_time_ms": None,
        },
    ]


def test_generation_failures_are_clustered_by_typed_cause_stage_route_and_hour():
    start = datetime(2026, 8, 14, 13, 15, tzinfo=timezone.utc)
    records = [
        ReportAnalyticsRecord(
            created_at=start,
            quality_score=None,
            processing_time_ms=None,
            status=ReportStatus.FAILED,
            threat_type="unknown",
            generation_used_fallback=True,
            generation_error_code=GenerationErrorCode.PROVIDER_UNAVAILABLE,
            generation_failure_stage=GenerationStage.SYNTHESIZING,
        ),
        ReportAnalyticsRecord(
            created_at=start + timedelta(minutes=20),
            quality_score=None,
            processing_time_ms=None,
            status=ReportStatus.FAILED,
            threat_type="unknown",
            generation_used_fallback=False,
            generation_error_code=GenerationErrorCode.PROVIDER_UNAVAILABLE,
            generation_failure_stage=GenerationStage.RESEARCHING,
        ),
    ]

    assert api_main.build_generation_failure_breakdown(records) == [
        {
            "error_code": "provider_unavailable",
            "report_count": 2,
            "stages": {"synthesizing": 1, "researching": 1},
            "routes": {"primary": 1, "fallback": 1, "unrecorded": 0},
            "utc_hours": {"13:00": 2},
        }
    ]


@pytest.mark.parametrize("stored_count", [0, 1])
def test_dashboard_analytics_filters_report_reads_by_authenticated_non_admin(
    monkeypatch, stored_count
):
    captured_count_kwargs = []
    captured_quality_kwargs = {}
    captured_threat_kwargs = {}
    captured_list_kwargs = {}
    captured_analytics_kwargs = {}

    def count_reports(**kwargs):
        captured_count_kwargs.append(kwargs)
        return stored_count

    def get_quality_score_distribution(**kwargs):
        captured_quality_kwargs.update(kwargs)
        return {"average": None, "distribution": [], "total_scored": 0}

    def get_threat_type_stats(**kwargs):
        captured_threat_kwargs.update(kwargs)
        return {}

    def list_reports(**kwargs):
        captured_list_kwargs.update(kwargs)
        return []

    monkeypatch.setattr(api_main.report_service, "count_reports", count_reports)
    monkeypatch.setattr(
        api_main.report_service,
        "get_quality_score_distribution",
        get_quality_score_distribution,
    )
    monkeypatch.setattr(api_main.report_service, "get_threat_type_stats", get_threat_type_stats)
    monkeypatch.setattr(api_main.report_service, "list_reports", list_reports)

    def list_analytics_records(**kwargs):
        captured_analytics_kwargs.update(kwargs)
        return []

    monkeypatch.setattr(api_main.report_service, "list_analytics_records", list_analytics_records)

    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    response = asyncio.run(api_main.get_dashboard_analytics(user))

    assert response["summary"]["total_reports"] == stored_count
    assert response["summary"]["avg_quality_score"] is None
    assert len(captured_count_kwargs) >= 1
    assert all(kwargs["user_id"] == "analyst-user" for kwargs in captured_count_kwargs)
    assert captured_quality_kwargs["user_id"] == "analyst-user"
    assert captured_threat_kwargs["user_id"] == "analyst-user"
    if stored_count:
        assert captured_list_kwargs["user_id"] == "analyst-user"
    else:
        assert captured_list_kwargs == {}
    assert captured_analytics_kwargs["user_id"] == "analyst-user"


def test_dashboard_weekly_counts_separate_completed_reports_from_failed_runs(monkeypatch):
    observed_counts = []

    def count_reports(**kwargs):
        observed_counts.append(kwargs)
        statuses = kwargs.get("statuses")
        if statuses == [ReportStatus.COMPLETED]:
            return 3
        if statuses == [ReportStatus.FAILED]:
            return 2
        return 5 if "created_after" in kwargs else 9

    monkeypatch.setattr(api_main.report_service, "count_reports", count_reports)
    monkeypatch.setattr(api_main.report_service, "get_threat_type_stats", lambda **kwargs: {})
    monkeypatch.setattr(
        api_main.report_service,
        "get_quality_score_distribution",
        lambda **kwargs: {"average": None, "distribution": [], "total_scored": 0},
    )
    monkeypatch.setattr(api_main.report_service, "list_analytics_records", lambda **kwargs: [])
    monkeypatch.setattr(api_main.report_service, "list_reports", lambda **kwargs: [])
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    response = asyncio.run(api_main.get_dashboard_analytics(user))

    assert response["summary"]["runs_this_week"] == 5
    assert response["summary"]["completed_reports_this_week"] == 3
    assert response["summary"]["failed_reports_this_week"] == 2
    assert "reports_this_week" not in response["summary"]


def test_public_docs_do_not_reference_private_workflow_sources():
    public_text = "\n".join(
        read_text(path)
        for path in [
            "README.md",
            "dev/check_local_setup.py",
            "tests/test_smoke_api.py",
        ]
    )

    private_markers = [
        "irr" + "-fai",
        "eval" + "-harness",
        "/".join(["", "Users", "michaelrico", "Projects", "irr" + "-fai"]),
    ]
    for marker in private_markers:
        assert marker not in public_text


def test_frontend_supabase_client_is_build_safe_without_preview_env():
    supabase_client = read_text("frontend/src/lib/supabase.ts")
    api_client = read_text("frontend/src/lib/api.ts")
    auth_context = read_text("frontend/src/contexts/auth-context.tsx")

    assert "function hasSupabaseConfig()" in supabase_client
    assert "Supabase configuration is missing" in supabase_client
    assert "private supabase = createClient()" not in api_client
    assert "private getSupabase()" in api_client
    assert "return config;" in api_client
    assert "hasSupabaseConfig() ? createClient() : null" in auth_context
    assert "Authentication is not configured" in auth_context


def test_report_response_and_filters_expose_v2_evaluation_verdict_contract(monkeypatch):
    v2_report = {
        "id": "report-v2-pass",
        "tool_name": "Havoc",
        "category": "malware",
        "threat_type": "post_exploitation_framework",
        "created_at": datetime(2026, 11, 22, 12, tzinfo=timezone.utc),
        "status": "completed",
        "evaluation_status": "completed",
        "quality_score": None,
        "quality_assessment": {
            "evaluation_schema_version": 2,
            "verdict": "pass",
            "overall_score": None,
            "checks_passed": 18,
            "checks_total": 18,
            "blocking_failures": 0,
            "advisory_failures": 0,
            "summary": {"passed_sections": 5, "failed_sections": 0, "unavailable_sections": 0},
        },
        "claim_attribution_version": "5",
        "evidence_admissibility_status": "passed",
        "analyst_disposition": "accepted",
        "web_sources": [{"url": "https://example.test/advisory"}],
        "user_id": "analyst-user",
    }
    captured_list = {}
    captured_count = {}
    monkeypatch.setattr(
        api_main.report_service,
        "list_reports",
        lambda **kwargs: captured_list.update(kwargs) or [v2_report],
    )
    monkeypatch.setattr(
        api_main.report_service,
        "count_reports",
        lambda **kwargs: captured_count.update(kwargs) or 1,
    )
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    response = asyncio.run(
        api_main.list_reports(
            api_main.PaginationParams(sort_by="evaluation_verdict", sort_order="desc"),
            user,
            evaluation_verdict=[EvaluationVerdict.PASS],
        )
    )

    assert captured_list["evaluation_verdicts"] == [EvaluationVerdict.PASS]
    assert captured_count["evaluation_verdicts"] == [EvaluationVerdict.PASS]
    assert response["filters"]["evaluation_verdict"] == [EvaluationVerdict.PASS]
    projected = response["reports"][0]
    assert projected.quality_score is None
    assert projected.evaluation_verdict is EvaluationVerdict.PASS
    assert projected.evaluation_schema_version == 2
    assert projected.checks_passed == 18
    assert projected.checks_total == 18
    assert projected.blocking_failures == 0
    assert projected.advisory_failures == 0
    assert projected.review_status is ReviewStatus.REVIEWABLE
    assert projected.eligible_for_judgment is True
    assert projected.eligible_for_acceptance is True
    assert projected.eligible_for_handoff is True

    async def request_filtered_http():
        api_main.app.dependency_overrides[api_main.verify_jwt_token] = lambda: user
        try:
            transport = ASGITransport(app=api_main.app)
            async with AsyncClient(transport=transport, base_url="http://testserver") as client:
                return await client.get(
                    "/api/reports",
                    params=[
                        ("evaluation_verdict", "pass"),
                        ("evaluation_verdict", "legacy_likert"),
                        ("sort_by", "evaluation_verdict"),
                        ("sort_order", "desc"),
                    ],
                )
        finally:
            api_main.app.dependency_overrides.clear()

    http_response = asyncio.run(request_filtered_http())
    assert http_response.status_code == 200
    body = http_response.json()
    assert body["filters"]["evaluation_verdict"] == ["pass", "legacy_likert"]
    assert body["reports"][0]["evaluation_verdict"] == "pass"
    assert body["reports"][0]["evaluation_schema_version"] == 2
    assert body["reports"][0]["checks_passed"] == 18
    assert body["reports"][0]["checks_total"] == 18


def test_search_and_filter_options_expose_evaluation_verdict_contract(monkeypatch):
    captured_search = {}
    captured_count = {}
    monkeypatch.setattr(
        api_main.report_service,
        "search_reports",
        lambda **kwargs: captured_search.update(kwargs) or [],
    )
    monkeypatch.setattr(
        api_main.report_service,
        "count_search_results",
        lambda **kwargs: captured_count.update(kwargs) or 0,
    )
    monkeypatch.setattr(api_main.report_service, "get_unique_threat_types", lambda **kwargs: [])
    monkeypatch.setattr(api_main.report_service, "get_unique_categories", lambda **kwargs: [])
    monkeypatch.setattr(api_main.report_service, "get_popular_tags", lambda **kwargs: [])
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    search_response = asyncio.run(
        api_main.search_reports(
            api_main.SearchFilters(
                evaluation_verdicts=[EvaluationVerdict.PASS, EvaluationVerdict.LEGACY_LIKERT]
            ),
            api_main.PaginationParams(sort_by="evaluation_verdict"),
            user,
        )
    )
    assert captured_search["evaluation_verdicts"] == [
        EvaluationVerdict.PASS,
        EvaluationVerdict.LEGACY_LIKERT,
    ]
    assert captured_count["evaluation_verdicts"] == [
        EvaluationVerdict.PASS,
        EvaluationVerdict.LEGACY_LIKERT,
    ]
    assert search_response["search_params"]["evaluation_verdicts"] == [
        EvaluationVerdict.PASS,
        EvaluationVerdict.LEGACY_LIKERT,
    ]

    filter_options = asyncio.run(api_main.get_search_filters(user))
    assert filter_options["evaluation_verdict_options"] == [
        "pass",
        "needs_enhancement",
        "fail",
        "legacy_likert",
        "unrecorded",
    ]


def test_analytics_and_dashboard_expose_v2_verdicts_and_judge_calibration(monkeypatch):
    now = datetime.now(timezone.utc)
    v2_pass = {
        "evaluation_schema_version": 2,
        "verdict": "pass",
        "overall_score": None,
        "checks_passed": 16,
        "checks_total": 16,
        "blocking_failures": 0,
        "advisory_failures": 0,
        "summary": {"passed_sections": 4, "failed_sections": 0, "unavailable_sections": 0},
    }
    v2_fail = {
        "evaluation_schema_version": 2,
        "verdict": "fail",
        "overall_score": None,
        "checks_passed": 10,
        "checks_total": 16,
        "blocking_failures": 2,
        "advisory_failures": 1,
        "summary": {"passed_sections": 2, "failed_sections": 2, "unavailable_sections": 0},
    }
    records = [
        ReportAnalyticsRecord(
            created_at=now,
            quality_score=None,
            processing_time_ms=1200,
            status=ReportStatus.COMPLETED,
            threat_type="remote_access_trojan",
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_assessment=v2_pass,
            source_count=2,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            review_status=ReviewStatus.REVIEWABLE,
            analyst_disposition=AnalystDisposition.ACCEPTED,
        ),
        ReportAnalyticsRecord(
            created_at=now,
            quality_score=None,
            processing_time_ms=1500,
            status=ReportStatus.COMPLETED,
            threat_type="remote_access_trojan",
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_assessment=v2_fail,
            source_count=2,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            review_status=ReviewStatus.NEEDS_ATTENTION,
            analyst_disposition=AnalystDisposition.REJECTED,
        ),
        ReportAnalyticsRecord(
            created_at=now,
            quality_score=4.4,
            processing_time_ms=2000,
            status=ReportStatus.COMPLETED,
            threat_type="malware",
            evaluation_status=EvaluationStatus.COMPLETED,
            quality_assessment={"overall_score": 4.4, "summary": {"passed_sections": 4}},
            source_count=1,
            evidence_admissibility_status=EvidenceAdmissibilityStatus.PASSED,
            review_status=ReviewStatus.REVIEWABLE,
            analyst_disposition=AnalystDisposition.UNREVIEWED,
        ),
    ]
    recent_row = {
        "id": "report-recent-v2",
        "tool_name": "Noodle RAT",
        "category": "malware",
        "threat_type": "remote_access_trojan",
        "created_at": now,
        "status": "completed",
        "evaluation_status": "completed",
        "quality_score": None,
        "quality_assessment": v2_pass,
        "claim_attribution_version": "5",
        "evidence_admissibility_status": "passed",
        "analyst_disposition": "accepted",
        "web_sources": [{"url": "https://example.test/advisory"}],
        "user_id": "analyst-user",
    }

    monkeypatch.setattr(api_main.report_service, "count_reports", lambda **kwargs: 3)
    monkeypatch.setattr(api_main.report_service, "list_analytics_records", lambda **kwargs: records)
    monkeypatch.setattr(api_main.report_service, "list_reports", lambda **kwargs: [recent_row])
    monkeypatch.setattr(api_main.report_service, "get_threat_type_stats", lambda **kwargs: {})
    monkeypatch.setattr(
        api_main.report_service,
        "get_quality_score_distribution",
        lambda **kwargs: {"average": 4.4, "distribution": {}, "total_scored": 1},
    )
    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )

    analytics = asyncio.run(api_main.get_analytics("30d", user))
    assert analytics["overview"]["evaluated_v2_reports"] == 2
    assert analytics["overview"]["gate_passed_reports"] == 1
    assert analytics["overview"]["gate_needs_enhancement_reports"] == 0
    assert analytics["overview"]["gate_failed_reports"] == 1
    assert analytics["overview"]["legacy_likert_reports"] == 1
    assert analytics["overview"]["rubric_pass_rate"] == pytest.approx(0.5)
    assert [
        (item["verdict"], item["count"])
        for item in analytics["trends"]["evaluation_verdict_distribution"]
    ] == [
        ("pass", 1),
        ("needs_enhancement", 0),
        ("fail", 1),
        ("legacy_likert", 1),
        ("unrecorded", 0),
    ]
    assert analytics["judge_calibration"]["calibrated_count"] == 2
    assert analytics["judge_calibration"]["uncalibrated_evaluated_count"] == 1
    assert analytics["judge_calibration"]["true_pass_count"] == 1
    assert analytics["judge_calibration"]["true_flag_count"] == 1
    assert analytics["judge_calibration"]["false_pass_count"] == 0
    assert analytics["judge_calibration"]["false_flag_count"] == 0
    assert analytics["judge_calibration"]["agreement_rate"] == pytest.approx(1.0)
    assert analytics["judge_calibration"]["false_pass_rate"] == pytest.approx(0.0)
    assert analytics["recent_activity"][0]["evaluation_verdict"] is EvaluationVerdict.PASS
    assert analytics["recent_activity"][0]["checks_passed"] == 16
    assert analytics["recent_activity"][0]["checks_total"] == 16
    assert analytics["recent_activity"][0]["blocking_failures"] == 0

    dashboard = asyncio.run(api_main.get_dashboard_analytics(user))
    assert dashboard["summary"]["evaluated_v2_reports"] == 2
    assert dashboard["summary"]["gate_passed_reports"] == 1
    assert dashboard["summary"]["gate_needs_enhancement_reports"] == 0
    assert dashboard["summary"]["gate_failed_reports"] == 1
    assert dashboard["summary"]["legacy_likert_reports"] == 1
    assert dashboard["summary"]["rubric_pass_rate"] == pytest.approx(0.5)
    assert dashboard["recent_activity"][0]["evaluation_verdict"] is EvaluationVerdict.PASS
    assert dashboard["recent_activity"][0]["checks_passed"] == 16
    assert dashboard["recent_activity"][0]["checks_total"] == 16
    assert dashboard["recent_activity"][0]["blocking_failures"] == 0


def test_analytics_time_range_rejects_unsupported_values_with_422(monkeypatch):
    import httpx
    from src.api.analytics import ReportAnalytics

    user = supabase_auth.AuthenticatedUser(
        user_id="analyst-user",
        email="analyst@example.com",
        metadata={"role": "analyst"},
    )
    monkeypatch.setattr(api_main.report_service, "count_reports", lambda **_kwargs: 0)
    monkeypatch.setattr(api_main.report_service, "list_analytics_records", lambda **_kwargs: [])
    monkeypatch.setattr(api_main.report_service, "list_reports", lambda **_kwargs: [])
    api_main.app.dependency_overrides[supabase_auth.verify_jwt_token] = lambda: user

    async def exercise():
        transport = httpx.ASGITransport(app=api_main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            invalid = await client.get("/api/analytics", params={"time_range": "365d"})
            assert invalid.status_code == 422
            for valid_range in ("7d", "30d", "90d"):
                ok = await client.get("/api/analytics", params={"time_range": valid_range})
                assert ok.status_code == 200

    try:
        asyncio.run(exercise())
    finally:
        api_main.app.dependency_overrides.pop(supabase_auth.verify_jwt_token, None)

    analytics = ReportAnalytics(api_main.report_service, api_main._project_report_collection)
    with pytest.raises(ValueError, match="Unsupported analytics time_range"):
        analytics.overview(user_id="analyst-user", time_range="365d")

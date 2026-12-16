# SentrySearch architecture

A report moves through admission, generation, evaluation and analyst review.
Each step has a separate failure state. A completed report can still need review
or be ineligible for export.

## Follow a request

1. The Next.js application in [frontend/src/app](../frontend/src/app) presents
   public sample pages and the authenticated workspace. Its [API client](../frontend/src/lib/api.ts)
   attaches the current Supabase access token to protected requests.
2. [FastAPI](../src/api/main.py) uses the [authentication adapter](../src/auth/supabase_auth.py)
   to establish the user. The API and [report service](../src/storage/report_service.py)
   scope report access to that identity. Search queries the saved PostgreSQL records.
3. For `POST /api/reports`, the API checks the configured execution mode.
   Paused admission returns 503 before creating a report. In runtime mode,
   the database transaction records the pending report and dispatch intent together.
   The [admission rules](runtime-admission.md) cover limits and the transitional legacy mode.
4. The [dispatcher](../src/execution/dispatcher.py) submits work to SentryRuntime.
   The [worker](../src/execution/worker.py) runs generation under a lease.
   SentryRuntime owns the execution ledger. SentrySearch owns the report.
5. The [generator](../src/core/threat_profile_generator.py) calls model providers
   through the [OpenRouter client](../src/core/openrouter_client.py).
   The [source ledger](../src/core/source_ledger.py) links high-risk claims to
   supporting excerpts. The [evidence checks](../src/core/evidence_admissibility.py)
   determine which sources and indicators qualify for operational use.
6. PostgreSQL holds searchable report data, lifecycle state, judgments and artifact
   references. S3 holds Markdown and trace objects. A replacement worker registers
   its lease before publishing. [Recovery rules](runtime-consistency.md) explain
   how publication can reject a stale writer even after it uploads an object.
7. The [evaluator](../src/core/report_evaluator.py) assesses the saved evidence.
   Analysts can request another evaluation without repeating research. Their
   dispositions refer to a specific evaluation. Export requires a current,
   eligible report and an acceptance for that evaluation.

## Change a boundary

- For HTTP changes, compare the generated [OpenAPI contract](../contracts/openapi.json)
  with the browser client and exercise the affected routes in both test suites.
- For database changes, append a migration and preserve existing SQL checksums.
  Follow the [storage release order](storage-release.md) before upgrading writers.
- For process changes, check the [API, worker and migration roles](service-images.md).
  The API exposes `/api/health` for connectivity and `/api/ready` for readiness.
  Worker probes run on its separate loopback listener.

See the [decision records](decisions.md) for the reasons behind these boundaries.

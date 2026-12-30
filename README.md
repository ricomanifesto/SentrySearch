# SentrySearch

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-lockup-dark.png">
    <img src="docs/assets/logo-lockup-light.png" alt="SentrySearch" width="440">
  </picture>
</div>

SentrySearch researches a malware family, attack tool, or exposed technology and saves the result as a source-backed threat profile.

**[Open SentrySearch](https://sentrysearch.ricomanifesto.com)**

## What You Can Do

- Generate a report with threat context, detection guidance, mitigations, and source evidence.
- Gate source purpose, every high-risk claim, and operational indicators before a report can be accepted for reuse.
- Search saved reports by target, category, threat type, date, tags, and evaluation gate verdict.
- Record append-only analyst dispositions against an evaluation vintage and re-run evaluation without repeating research.
- Export only currently evidence-safe, evaluated, accepted records with their evidence, evaluation check counts, route provenance, disposition, and judgment history.
- Review report volume, binary evaluation gate pass rates, judge–analyst calibration, unresolved work, threat distribution, and authoring-route pass-rate intervals.
- Export selected reports as evidence packages.

Reports and analytics are private to the signed-in account.

## How Generation Works

The three parallel searches, structured report synthesis and section authoring default to `google/gemini-3.5-flash-lite`. Set `SENTRYSEARCH_SYNTHESIS_MODEL=google/gemini-helium` to use Helium for report and section authoring while keeping the research model unchanged. Both models use high reasoning through OpenRouter’s Chat Completions API, pinned to Google AI Studio with provider fallback disabled. Research and section authoring start at 16,384 tokens for reasoning and output. Full synthesis uses the 65,536-token ceiling. Evidence-only correction uses 8,192 tokens with minimal reasoning on Gemini.

**Paid recovery is on by default.** Both `SENTRYSEARCH_RESEARCH_FALLBACK_MODEL` and `SENTRYSEARCH_SYNTHESIS_FALLBACK_MODEL` default to `deepseek/deepseek-v4.1-flash-1214` when unset or blank. Each request starts on the primary. Only an HTTP 429 or 503 with a matching rejection code and no conflicting signals, completion or usage permits recovery. A timeout, refusal, ambiguous response or invalid output stops that request. A model call times out after three minutes of silence. A reply that is kept open without finishing also times out: after three minutes for short answers, and after up to about 12 minutes for a search or full synthesis on the default models. Slower and custom models get longer.

Each report allows **one paid backup for research and one for synthesis**, including corrections and section revisions. Each has a $0.20 ceiling ($0.40 combined), independent of primary, search and evaluation fees. The canonical OpenRouter API must route to DigitalOcean with zero data retention, data collection denied, no provider fallback and no request or image charges. The price ceilings are $0.15 per million input tokens and $0.60 per million output tokens. Reserving 1,048,576 input and up to 65,536 output tokens costs at most $0.196608. Report metrics use validated backup charges and estimate other generation costs from usage. Missing or inconsistent receipts prevent use of the response. A valid invoice still counts when the answer is truncated or invalid. An unverified backup charge leaves the total unknown.

The paid route sends text and the requested output format without tools, session identifiers or cache directives. After the parallel searches finish, one or more rejected searches can share a single request to select passages captured and admitted from the other searches. The application renders those passages from the source catalog and retains the missing coverage. Without admitted passages, generation stops. Section updates that require new searches cannot use the paid backup. Synthesis retains its local schema and evidence checks before persistence.

Set either variable to `off` to restore primary-only retries or choose an explicit `vendor/model:free` ID. The free-model route retains the original output format, session and token limit, zero model price caps and up to three Exa queries at $0.007 each per search request. These overrides apply independently, including to Helium. Custom primary models retain their own routing.

Evaluation defaults to `google/gemma-4-31b-it:free`. If that route is unavailable, SentrySearch retries the paid version of the same judge without the Google AI Studio pin, so OpenRouter may select another provider.

New reports focus on observed behavior, protocols, artifacts, detection, and mitigation. The prompts exclude target-operation commands and offensive procedures and allow defensive detection rules and read-only hunting queries. The generator clears the legacy `commandAndControl.commonCommands` field in new reports. Ordinary product communications are described from evidence without inventing command-and-control activity.

For Technical Details, synthesis looks for a component, what it does and what an analyst can observe. A source can describe that behavior even when it leaves the software stack unspecified. Generation and section revisions check explicit architecture and capability relationships against individual passages, preserving conditions and identifier case. A summary can omit a parenthetical list of example field names. Versioned systems and dependencies need the product and version together in the source. These checks can reject valid paraphrases and miss relationships expressed as short labels. Missing architecture and capabilities appear in the evidence gaps and still count against required coverage.

For each high-risk claim, synthesis selects a complete passage from each cited source. SentrySearch verifies the selections against captured text and saves the excerpts and snapshot hashes in claim-attribution schema 5. The prompt suggests at most eight high-risk items across the initial report to leave room for corrections. Larger valid reports keep every verified item. Before evaluation, one correction can address up to 12 targets. Each rejected item counts once, as does each missing evidence class without a rejected item of its own. SentrySearch skips the correction if the total exceeds 12. Generic mitigation advice can be labeled as general practice.

The [evidence gate](docs/evidence-admissibility-decision-2026-08-15.md) records incomplete coverage separately from unsafe evidence. Training and context-only sources stay in the audit trail. Documentation and special-use addresses remain blocked, and internal addresses require context. A dotted software build in prose needs an explicit product and matching evidence. This rule leaves structured indicator checks unchanged. Retained reports are never backfilled by inference.

Evaluation replaces 0–5 Likert ratings with a binary criterion evaluation gate (`pass`, `needs_enhancement`, or `fail`) combining deterministic pre-judge step checks with structured pass/fail rubric criteria per section and across cross-section consistency. When a section fails advisory or blocking checks, targeted enhancement is accepted only under monotonic check dominance—strictly increasing passed checks without introducing blocking regressions. On `/analytics`, automated review readiness is calibrated against append-only analyst dispositions (`accepted`, `needs_revision`, `rejected`) via a 2×2 judge–analyst calibration matrix reporting agreement rate intervals, false passes, false flags, and uncalibrated backlog, alongside `[0%, 100%]` Hoeffding pass-rate intervals per authoring route. Retained historical reports evaluated under the retired 0–5 scale remain honestly labeled as `legacy_likert` and can be upgraded to binary checks by re-running evaluation without repeating web research.

The generation form and authenticated report creation API accept `methodology` and `depth`. The default `threat_profile` connects behavior to impact. Choose `dfir` for timelines and artifact preservation, `detection_coverage` for telemetry and blind spots, `actor_dossier` for campaign attribution, or `technology_risk` for affected versions and fixes. Each method changes the three research questions, synthesis priorities and section order. Older requests keep their existing defaults and idempotency keys. The legacy `analysis_type` label does not select a depth.

All depths start three parallel research requests. `brief` prioritizes immediate decisions with up to six capture attempts. `standard` balances historical and current evidence with up to twelve. `deep` uses the same ceiling and looks for a second host per focus, conflicting reports and dependent sources. Follow-up uses untried candidates from those searches, with failed captures counting against the limit. Search usage, model retries and processing costs can vary.

Saved `threat_data.researchPlan` records the selected method, questions, capture attempts, admitted and cited counts, represented searches and source coverage gaps. Host counts use snapshot destinations and discount duplicate content. Host diversity is a proxy for independent reporting. A source returned by multiple searches can represent several focuses without resolving their questions. In question order, \`questionSignals\` counts distinct snapshots with topical terms near the target name in affirmative passages. Missing terms prompt follow-up when candidates remain. When topical coverage looks complete but no selectable passage suggests a reported observation or a standalone indicator, one reserved attempt may inspect a relevant lead from a new host that passed the initial URL and title checks. These lexical signals can miss aliases and cannot establish that a question was answered. Claims still require the same evidence checks.

For incident searches, a distinct name followed by a term such as “compromise” can also match the full entity name in a sentence. The report flags these approximate cues. A matching final HTTPS domain and a relevant statement in admitted text prompt synthesis to consider the original account first. This ranking cannot establish ownership. Coverage gaps identify possible first-party statements left uncited by the retained claims.

For some observations, the generator suggests two passages to compare when the event and scope match across different hosts. It recognizes a few active and passive phrasings and skips obvious copies. Different hosts cannot establish independence. Each citation still needs evidence for the whole claim.

New source findings quote up to two distinct cited passages per source, capped at 600 characters in total. The generator checks material details such as numbers, capitalized names, dates and selected qualifiers against the cited text. These lexical checks can miss changes in meaning and reject valid paraphrases. The original excerpts remain available for review.

The generator can use OpenRouter's hosted web search. Its output must contain the required threat-profile fields defined with Pydantic before it is saved. Each new report records research, report-authoring, and evaluation routes separately: the model requested by the app, the route selected for the request, and the model reported by the provider. Retained reports from before that split keep an explicitly labeled aggregate generation route. The report page shows when a fallback route was used.

## Run It Locally

You need Python 3.11, [`uv`](https://docs.astral.sh/uv/), Node.js 22.23.4 (see [`.nvmrc`](.nvmrc)), npm, PostgreSQL, and Supabase project credentials.

Start the FastAPI backend:

```bash
uv sync --locked
cp .env.example .env
# Configure the database, then run migrations with the schema-owner role.
uv run python -m dev.migrate_storage
# Use the application's restricted DB role for checks and serving.
uv run python -m dev.migrate_storage --check
uv run python run_api.py
```

Start the Next.js frontend in a second terminal:

```bash
cd frontend
npm ci
cp .env.example .env.local
npm run dev
```

The API listens on `http://localhost:8001`; the frontend listens on `http://localhost:3000`. Keep `NEXT_PUBLIC_API_URL=http://localhost:8001` in both environment files.

The example files list every required variable. OpenRouter is needed for live generation, Supabase for authentication, PostgreSQL for report metadata and search, and S3 for report files and exports.

API and worker startup now require a compatible product schema and never run DDL
or reader-state backfills. Existing databases need the explicit release command
before starting this version. Remote databases require `DB_SSLMODE=verify-full`
and `DB_SSLROOTCERT`; artifact clients use the SDK credential chain, including
session tokens and workload roles. See [storage release and credentials](docs/storage-release.md)
for role separation, upgrade order, configuration, and local proof limits.

### Execution admission and durable generation

New report creation and manual evaluation retries now default to **paused**.
Set `SENTRYSEARCH_EXECUTION_MODE=runtime` for the durable adapter, or explicitly
set `legacy` for the transitional in-process path. Paused requests return 503
before reserving work; reads remain available. Invalid runtime settings never
select legacy execution. Existing installations must select a mode before new
work will be accepted.

For the local demo, start the runtime on `127.0.0.1:8080`, set
`SENTRYRUNTIME_LOCAL_URL=http://127.0.0.1:8080` in both API and worker environments,
set the API's execution mode to `runtime`, and run the worker in another terminal:

```bash
uv run python -m dev.run_runtime_worker --health-port 8081
```

With runtime admission selected, creating a report commits the pending report and its
runtime-dispatch intent together. Authenticated clients can also submit keyed report
creations through `POST /api/reports/idempotency/{idempotency_key}` (or an optional
`Idempotency-Key` header on `POST /api/reports`) and reconcile interrupted responses
read-only via `GET /api/reports/idempotency/{idempotency_key}` (`Cache-Control: no-store`).
Keyed reservations are account-scoped, serialized under the per-user admission lock,
replay the retained report without a second quota charge or worker, and reject payload
mismatches with `409`; unkeyed `POST /api/reports` requests remain supported and never
deduplicate by target name. The worker retries runtime submission using the
report ID as its idempotency key, claims only `sentrysearch/generate_report/v1`,
heartbeats the lease while generation runs, and keeps report artifacts in
SentrySearch storage. Each attempt registers a product-side write fence; uploads
use content-addressed keys and only the current writer can publish references.
Evaluation remains a product-owned follow-up with its existing retry endpoint.
The worker also reconciles terminal runs and reclaims interrupted evaluations.
Use `--once` for one reconciliation, dispatch, claim, and recovery cycle.
The supervisor serves loopback-only `/healthz`, `/readyz`, and `/status` probes.
SIGTERM/SIGINT drain current work; phase or drain deadlines terminate the owned
worker process and leave durable leases for recovery. Generation and evaluation
default to 30-minute and 10-minute budgets. Runtime-managed manual evaluation
retries queue for this worker instead of bypassing it through the API process.

For a runtime started in token mode, set both `SENTRYRUNTIME_PRODUCER_TOKEN` and
`SENTRYRUNTIME_WORKER_TOKEN` in the worker environment. Configure matching token
digests in SentryRuntime with separate `producer` and `worker` roles, each scoped
to `sentrysearch/generate_report/v1`. The dispatcher uses the producer token; the
execution worker uses the worker token. A 401/403 during dispatch, claim, or final
acknowledgment stops the process for operator correction; it is not retried as an
outage. Leave both unset for the unauthenticated loopback demo.

For explicit HTTPS transport, set `SENTRYRUNTIME_URL` instead of
`SENTRYRUNTIME_LOCAL_URL`. The worker requires both distinct scoped tokens and
verifies the server CA and hostname. Set `SENTRYRUNTIME_CA_FILE` for a custom PEM
trust bundle; otherwise HTTPX uses its default CA bundle. Environment proxies
and ambient trust overrides are ignored, and redirects are rejected. These are
locally tested capabilities, not authorization or evidence of deployed cutover.
See [admission and transport configuration](docs/runtime-admission.md).

The API, worker, and product release job can also run as separate services from
one non-root backend image. See [backend service images](docs/service-images.md)
for build inputs, role commands, credential separation, probes, signal behavior,
and the local container proof. The image is not published or deployed by this
repository, and the existing Railway build is unchanged.

Local PostgreSQL/HTTP and HTTPS tests cover overlapping
writers, immutable artifact references, terminal-state reconciliation, and
bounded evaluation recovery. Local process tests cover probes, drain, deadlines,
and supervisor loss. Protected deployed transport, target-platform lifecycle and
monitoring, migration/drain planning, and a controlled canary remain
release gates. See [runtime consistency and recovery](docs/runtime-consistency.md)
for the proof command, exact ownership boundary, and remaining limitations.

## Validation Without Live Services

Use Make, Python 3.11, uv, Node.js 22.23.4 and npm. From the repository root,
install the locked dependencies and run the same application checks as CI.

```bash
make setup
make check
```

Run `make setup` again after dependency changes. It needs package registry access
or a populated cache. The checks use fixtures and local processes. You can leave
the environment files unconfigured. The frontend build uses placeholder settings
for validation only.

- `make check-backend` runs the Python setup checks, API smoke tests, OpenAPI
  comparison, standalone rule evaluator checks, and first-party agentic task
  harness checks. Ruff, Black, ty, strict mypy on the domain layer and task
  harness, Vulture and Bandit run alongside pytest. The tests use all available
  cores. Statement coverage across `src/` must reach 86%.
- `make check-frontend` runs the [surface checks, experience tests and coverage](frontend/README.md#checks),
  ESLint, formatting checks, TypeScript, dead code and duplication checks,
  and the production build.

CI runs the parts of `make check` at the same time. The backend tests, the frontend
tests and the production build each have their own job, separate from the static checks.

### Regenerate the social preview

Only the optional `social-preview` group builds Pillow from source. Install a C
compiler, Python headers, JPEG, zlib and FreeType development libraries, and a
font such as DejaVu Sans. To replace `frontend/public/social-preview.png`, run

```bash
uv run --locked --group social-preview python dev/generate_social_preview.py
```

## Agentic Evaluations

Offline, container-specified agentic evaluation tasks live under `evals/tasks/`
and are linted, executed, and regraded by [`evals/task_harness.py`](evals/task_harness.py):

- `evals/tasks/detection-rule-fp-traps/`: Offline Windows/IIS detection-rule
  synthesis and IP admissibility task graded against `src.core.detection_traps`
  enterprise false-positive traps and `src.core.evidence_admissibility` rules.
- `evals/tasks/monotonic-profile-repair/`: Two-step threat profile diagnosis and
  repair task enforcing monotonic check dominance (`is_monotonic_improvement`)
  and `derive_profile_gate_verdict` with exact source-excerpt binding.

Each task package declares digest-pinned Dockerfiles, a non-root `agent` user
and a separate `no-network` verifier for a container runtime. `lint` checks
those declarations, but the harness never builds or starts a container. `oracle`
and `regrade` run the package's own scripts directly on your machine, as your
user and with its network access. The agent and the verifier get separate
temporary directories, and only artifacts that pass `tarfile.data_filter` move
between them. Run only packages you trust.

The harness also records 3-axis assembly fingerprints (`context_sha256`,
`tools_sha256`, `model_route`), regrades saved `artifacts/manifest.json` without
rerunning the agent, and supports `tests/.evalignore` negative-control verifier
self-tests.

```bash
uv run --locked python evals/task_harness.py lint evals/tasks/detection-rule-fp-traps
uv run --locked python evals/task_harness.py lint evals/tasks/monotonic-profile-repair
```

For an intentional API change, run `uv run python -m dev.openapi --write`,
review the [contract diff](contracts/openapi.json) and rerun `make check`.

CI runs once for each pull request update and once for each push to `main`.
Run the CI workflow by hand to check a branch that has no pull request.

CI checks the canonical portfolio contracts, workflow syntax, Lean proofs and
[Terraform configuration](terraform/README.md#local-validation) separately.
Run `make check-terraform` with Terraform 1.9.8 and ShellCheck to install the
locked providers and check mocked plans without AWS credentials.

## Architecture

[Follow a report through the system](docs/architecture.md) or read the
[architecture decisions](docs/decisions.md). For vulnerability reports, use
the [private reporting instructions](SECURITY.md).

- **Web app:** Next.js 16, React 19, TypeScript, and Tailwind CSS on Vercel.
- **API:** FastAPI, SQLAlchemy, and Pydantic on Railway.
- **Authentication:** Supabase verifies users and scopes every report query to the authenticated user.
- **Storage:** PostgreSQL holds report metadata, search fields, source records, and lifecycle state. S3 holds Markdown reports and trace files.
- **Durable execution:** An opt-in local adapter records transactional dispatch intents and delegates generation leases, retries, and recovery to the runtime while SentrySearch retains report ownership.
- **Model access:** A small OpenRouter client handles generation, web search, evaluation, retry rules, error mapping, and route records.

The legacy experimental retrieval modules have been removed. Search in the current product means authenticated search over saved PostgreSQL report records.

## Related Projects

- [SentryDigest](https://github.com/ricomanifesto/SentryDigest) collects and archives security news.
- [SentryInsight](https://github.com/ricomanifesto/SentryInsight) publishes exploitation-focused reports from that news.

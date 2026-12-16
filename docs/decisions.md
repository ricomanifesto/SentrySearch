# Architecture decisions

## Record the dispatch intent with the report

A runtime outage can interrupt a request after PostgreSQL has saved the report.
In runtime mode the API writes an intent in the same transaction. The worker
retries submission with the report ID as the idempotency key. This lets the API
pause new work while workers continue to drain accepted requests. Operators must
monitor pending dispatches even when the API is healthy.
See [runtime admission](runtime-admission.md) and [recovery](runtime-consistency.md).

## Publish references only for the current writer

A worker can lose its lease during an upload. SentrySearch uses content-addressed
objects and checks the registered writer again before publishing references.
This keeps database locks short and prevents an older attempt from overwriting
the winner. Rejected uploads can leave unreferenced objects.
See the [publication boundary](runtime-consistency.md#publication-boundary).

## Separate evidence eligibility from evaluation

A plausible page title can conceal a training exercise. The application checks
captured page text and requires supporting excerpts for direct claims. An
evaluation score or a historical acceptance cannot supply missing evidence.
Older reports remain readable with their original evidence status.
See the [evidence decision and its correction](evidence-admissibility-decision-2026-08-15.md)
and the [generation reliability decision](generation-reliability-decision-2026-08-15.md).

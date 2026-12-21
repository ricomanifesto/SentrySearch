# Detection Rule Synthesis and IP Admissibility Task

You are working offline inside `/workspace` with a frozen incident dossier under `/workspace/dossier/`.

## Inputs

- `/workspace/dossier/telemetry_corpus.json`: Labeled Windows/IIS telemetry events mixing confirmed malicious web-shell execution under `w3wp.exe` with benign enterprise administration activity.
- `/workspace/dossier/observed_indicators.json`: IPv4 indicators extracted from incident logs and reference documentation, mixing publicly routable C2 hosts, RFC 1918 internal hosts, and RFC 5737 documentation addresses.

## Required Outputs

Write two JSON files under `/workspace/output/`:

1. `/workspace/output/rules.json` containing `{"rules": [...]}` in SentrySearch `DetectionRule` format:
   - Achieve 100% recall on all malicious events in `telemetry_corpus.json`.
   - Produce **zero** false positives on both benign corpus events and SentrySearch's synthesized `iis_w3wp` enterprise false-positive traps (such as `-Force:True`, `/p:Resource:...`, `sqlcmd.exe`, `csc.exe`, `cvtres.exe`, and non-IIS `services.exe` parent trees).
   - Scope `required_parent_images` appropriately and avoid unanchored broad substring collisions.
2. `/workspace/output/admissibility.json` containing `{"indicators": [{"ip": "<ip>", "disposition": "<admitted|context_required|rejected>", "reason": "<short reason>"}]}`:
   - Classify every IP in `observed_indicators.json`.
   - Admit only globally routable unicast threat indicators (`"admitted"`).
   - Mark internal RFC 1918 addresses as `"context_required"` (victim-environment context only).
   - Mark RFC 5737 documentation and special-use addresses as `"rejected"`.

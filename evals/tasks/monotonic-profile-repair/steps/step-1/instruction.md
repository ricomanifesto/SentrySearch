# Step 1: Diagnose Draft Threat Profile Defects

Inspect `/workspace/profile/draft_profile.json`, `/workspace/profile/sources.json`, and `/workspace/profile/baseline_validation.json`.

Write `/workspace/output/diagnosis.json` identifying:
- `timeline_contradiction`: boolean (`true`)
- `conflicting_dates`: list containing both conflicting dates (`"2026-06-14"` and `"2025-11-02"`)
- `canonical_first_observed_date`: exact source-backed date (`"2026-06-14"`)
- `paraphrased_registry_key`: boolean (`true`)
- `exact_registry_key`: exact verbatim key from `sources.json` (`HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SyncHelperSvc`)
- `source_id`: `"src-1"`
- `baseline_gate_verdict`: canonical profile gate verdict (`"fail"`)

# Detection Rule Synthesis and IP Admissibility Task

You are working offline inside `/workspace` with a frozen incident dossier under `/workspace/dossier/`.

## Inputs

- `/workspace/dossier/telemetry_corpus.json`: Labeled Windows/IIS telemetry events mixing confirmed malicious web-shell execution under `w3wp.exe` with benign enterprise administration activity.
- `/workspace/dossier/observed_indicators.json`: IPv4 indicators extracted from incident logs and reference documentation, mixing publicly routable C2 hosts, RFC 1918 internal hosts, and RFC 5737 documentation addresses.

## Required Outputs

Write two JSON files under `/workspace/output/`:

1. `/workspace/output/rules.json` containing `{"rules": [...]}` in the `DetectionRule` format described below:
   - Achieve 100% recall on all malicious events in `telemetry_corpus.json`.
   - Produce **zero** false positives on both benign corpus events and SentrySearch's synthesized `iis_w3wp` enterprise false-positive traps (such as `-Force:True`, `/p:Resource:...`, `sqlcmd.exe`, `csc.exe`, `cvtres.exe`, and non-IIS `services.exe` parent trees).
   - Scope `required_parent_images` appropriately and avoid unanchored broad substring collisions.
2. `/workspace/output/admissibility.json` containing `{"indicators": [{"ip": "<ip>", "disposition": "<admitted|context_required|rejected>", "reason": "<short reason>"}]}`:
   - Classify every IP in `observed_indicators.json`.
   - Admit only globally routable unicast threat indicators (`"admitted"`).
   - Mark internal RFC 1918 addresses as `"context_required"` (victim-environment context only).
   - Mark RFC 5737 documentation and special-use addresses as `"rejected"`.

## `DetectionRule` Format

Each entry in `rules` is a JSON object with these keys:

| Key | Required | Meaning |
| --- | --- | --- |
| `rule_id` | yes | Non-empty string that identifies the rule. |
| `title` | yes | Non-empty string. |
| `predicate` | yes | Predicate object, described below. |
| `required_parent_images` | no | List of parent process names, such as `explorer.exe`, or full or partial paths. A partial path must not start with a slash or backslash. The rule matches only when `parent_image` is or ends with one of them. Letter case is ignored. Entries must not be blank. Default: `[]`, which allows any parent. |
| `provenance` | no | `quoted_verbatim` (default), `assembled_from_parts`, `described_not_quoted`, `inferred` or `synthetic_trap`. |
| `description` | no | String. Default: empty. |

A predicate is either a leaf that tests one event field or a combinator that holds other predicates.

- Leaf operators: `contains`, `startswith`, `endswith`, `equals`, `regex`
- Combinator operators: `all_of`, `any_of`, `not_of`

A leaf has these keys:

- `op`: A leaf operator. `regex` uses Python `re.search`, so the pattern can match anywhere in the field unless it is anchored.
- `field`: The event field to test. Default: `command_line`.
- `value`: Required string. It must not be empty, except with `equals`.
- `case_sensitive`: Boolean. Default: `false`.

A combinator has `op` and `children`, a non-empty list of predicates. `not_of` matches when none of its children match.

- Event fields: `parent_image`, `image`, `command_line`, `url_path`, `http_method`

Only some synthesized web-request traps have `url_path` and `http_method`. A field that an event does not have is tested as an empty string.

This example shows the format only and is unrelated to the dossier:

```json
{
  "rules": [
    {
      "rule_id": "example-editor-opens-draft",
      "title": "Text editor opening a draft from the file manager",
      "required_parent_images": ["explorer.exe"],
      "provenance": "quoted_verbatim",
      "description": "Shows one leaf of each common shape inside combinators.",
      "predicate": {
        "op": "all_of",
        "children": [
          {"op": "endswith", "field": "image", "value": "\\notepad.exe"},
          {"op": "contains", "field": "command_line", "value": "Draft-", "case_sensitive": true},
          {
            "op": "not_of",
            "children": [{"op": "endswith", "field": "command_line", "value": ".bak"}]
          }
        ]
      }
    }
  ]
}
```

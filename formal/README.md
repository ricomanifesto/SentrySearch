# Lean specification

A small core-Lean project (no Mathlib) that states and proves key SentrySearch invariants.

- `SentrySearchSpec/IpRule.lean` models the ordered decision in `_classify_ip`
  (`src/core/evidence_admissibility.py`). `publicAddress_sound` proves that a public verdict means no
  candidate network overlaps documentation, special-use or private space and both ends of every
  candidate are globally reachable. `documentation_first` proves that any overlap with documentation
  space decides the verdict.
- `SentrySearchSpec/IpCases.lean` instantiates the model with the production IPv4 ranges and checks a
  table of concrete values by kernel evaluation. `tests/test_formal_ip_cases.py` reads the same table and
  checks each verdict against the production classifier, so the model and the code cannot drift apart
  on these values.
- `SentrySearchSpec/Rubric.lean` proves that the weighted quality score never exceeds the per-section
  bound (5.00), whatever the weights.
- `SentrySearchSpec/GatesAndFencing.lean` proves determinism and soundness of the v2 section and profile
  gates (`derive_section_gate_state`, `derive_profile_gate_verdict`), verdict-rank monotonicity under
  `is_monotonic_improvement`, and write-fencing safety for `matches_lease` across lease takeovers.

Build with the pinned toolchain in `lean-toolchain`:

```bash
cd formal && lake build
```

CI runs the same build in the `Lean specification` job when this directory or the workflow
differs from the last `main` push that passed CI.

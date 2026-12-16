/-!
# v2 Deterministic Gate Soundness, Monotonic Repair Acceptance & Lease Fencing

Core Lean 4 specification modeling:
1. `derive_section_gate_state` and `derive_profile_gate_verdict` (`src/core/section_validator.py`),
   proving that a `.pass` verdict requires positive evaluated sections with zero blocking,
   consistency, advisory, enhancement, and unavailable faults, and that any blocking failure
   forces `.fail`.
2. `is_monotonic_improvement` (`src/core/section_validator.py`), proving that accepted section
   repairs never decrease the section verdict rank (`fail < needsEnhancement < pass`).
3. `matches_lease` and lease takeover (`src/domain/state_machines.py`), proving that once a
   takeover installs a fresh authoritative lease token `t2 ≠ t1`, a stale worker holding `t1`
   is rejected regardless of wall-clock time and no two distinct tokens can simultaneously pass
   the write fence.
-/

namespace SentrySearchSpec.GatesAndFencing

private theorem eq_zero_of_not_gt_zero {n : Nat} (h : ¬(n > 0)) : n = 0 := by
  cases n with
  | zero => rfl
  | succ k => exact False.elim (h (Nat.succ_pos k))

private theorem gt_zero_of_ne_zero {n : Nat} (h : ¬(n = 0)) : n > 0 := by
  cases n with
  | zero => exact False.elim (h rfl)
  | succ k => exact Nat.succ_pos k

private theorem ne_zero_of_gt_zero {n : Nat} (h : n > 0) : n ≠ 0 := by
  cases n with
  | zero => exact False.elim (Nat.not_lt_zero 0 h)
  | succ _ => exact Nat.succ_ne_zero _

private theorem eq_zero_of_le_zero {n : Nat} (h : n ≤ 0) : n = 0 := by
  cases n with
  | zero => rfl
  | succ _ => cases h

-- ---------------------------------------------------------------------------
-- 1. v2 Deterministic Section & Profile Gates
-- ---------------------------------------------------------------------------

inductive SectionGateVerdict where
  | unavailable
  | fail
  | needsEnhancement
  | pass
deriving DecidableEq, Repr

inductive SectionRecommendationAction where
  | unavailable
  | rewrite
  | enhance
  | pass
deriving DecidableEq, Repr

def verdictRank : SectionGateVerdict → Nat
  | .unavailable => 0
  | .fail => 1
  | .needsEnhancement => 2
  | .pass => 3

/-- Canonical section verdict and action (`derive_section_gate_state`). -/
def deriveSectionGateState
    (wasEvaluated : Bool) (blockingFailures advisoryFailures : Nat) :
    SectionGateVerdict × SectionRecommendationAction :=
  if wasEvaluated = false then (.unavailable, .unavailable)
  else if blockingFailures > 0 then (.fail, .rewrite)
  else if advisoryFailures > 0 then (.needsEnhancement, .enhance)
  else (.pass, .pass)

/-- Canonical profile-level gate verdict (`derive_profile_gate_verdict`). -/
def deriveProfileGateVerdict
    (evaluatedSections totalBlocking failedSections : Nat)
    (consistencyFailed : Bool)
    (totalAdvisory enhanceSections unavailableSections : Nat) :
    SectionGateVerdict :=
  if evaluatedSections = 0 then .unavailable
  else if totalBlocking > 0 ∨ failedSections > 0 ∨ consistencyFailed = true then .fail
  else if totalAdvisory > 0 ∨ enhanceSections > 0 ∨ unavailableSections > 0 then .needsEnhancement
  else .pass

/-- A section passes iff it was evaluated with zero blocking and zero advisory failures. -/
theorem sectionGateState_pass_iff
    (wasEvaluated : Bool) (blockingFailures advisoryFailures : Nat) :
    (deriveSectionGateState wasEvaluated blockingFailures advisoryFailures).1 = .pass ↔
    (wasEvaluated = true ∧ blockingFailures = 0 ∧ advisoryFailures = 0) := by
  unfold deriveSectionGateState
  constructor
  · intro h
    cases wasEvaluated with
    | false => simp at h
    | true =>
      by_cases hb : blockingFailures > 0
      · simp [hb] at h
      by_cases ha : advisoryFailures > 0
      · simp [hb, ha] at h
      exact ⟨rfl, eq_zero_of_not_gt_zero hb, eq_zero_of_not_gt_zero ha⟩
  · intro h
    rcases h with ⟨he, hb, ha⟩
    simp [he, hb, ha]

/-- Any blocking failure on an evaluated section forces `(.fail, .rewrite)`. -/
theorem sectionGateState_blocking_forces_fail
    (blockingFailures advisoryFailures : Nat) (hb : blockingFailures > 0) :
    deriveSectionGateState true blockingFailures advisoryFailures = (.fail, .rewrite) := by
  unfold deriveSectionGateState
  simp [hb]

/-- Profile gate determinism and soundness: `.pass` holds iff every gate obligation is clear. -/
theorem profileGateVerdict_pass_iff
    (evaluatedSections totalBlocking failedSections : Nat)
    (consistencyFailed : Bool)
    (totalAdvisory enhanceSections unavailableSections : Nat) :
    deriveProfileGateVerdict evaluatedSections totalBlocking failedSections
      consistencyFailed totalAdvisory enhanceSections unavailableSections = .pass ↔
    (evaluatedSections > 0 ∧ totalBlocking = 0 ∧ failedSections = 0 ∧
      consistencyFailed = false ∧ totalAdvisory = 0 ∧
      enhanceSections = 0 ∧ unavailableSections = 0) := by
  unfold deriveProfileGateVerdict
  constructor
  · intro h
    by_cases he : evaluatedSections = 0
    · simp [he] at h
    by_cases hfail : totalBlocking > 0 ∨ failedSections > 0 ∨ consistencyFailed = true
    · simp [he, hfail] at h
    by_cases henh : totalAdvisory > 0 ∨ enhanceSections > 0 ∨ unavailableSections > 0
    · simp [he, hfail, henh] at h
    have he_pos : evaluatedSections > 0 := gt_zero_of_ne_zero he
    have htb : totalBlocking = 0 := eq_zero_of_not_gt_zero (fun hp => hfail (Or.inl hp))
    have hfs : failedSections = 0 := eq_zero_of_not_gt_zero (fun hp => hfail (Or.inr (Or.inl hp)))
    have hcf : consistencyFailed = false := by
      cases consistencyFailed with
      | false => rfl
      | true => exact False.elim (hfail (Or.inr (Or.inr rfl)))
    have hta : totalAdvisory = 0 := eq_zero_of_not_gt_zero (fun hp => henh (Or.inl hp))
    have hes : enhanceSections = 0 := eq_zero_of_not_gt_zero (fun hp => henh (Or.inr (Or.inl hp)))
    have hus : unavailableSections = 0 := eq_zero_of_not_gt_zero (fun hp => henh (Or.inr (Or.inr hp)))
    exact ⟨he_pos, htb, hfs, hcf, hta, hes, hus⟩
  · intro h
    rcases h with ⟨he, htb, hfs, hcf, hta, hes, hus⟩
    have he0 : evaluatedSections ≠ 0 := ne_zero_of_gt_zero he
    simp [he0, htb, hfs, hcf, hta, hes, hus]

/-- Any blocking failure on an evaluated profile forces `.fail`. -/
theorem profileGateVerdict_blocking_forces_fail
    (evaluatedSections totalBlocking failedSections : Nat)
    (consistencyFailed : Bool)
    (totalAdvisory enhanceSections unavailableSections : Nat)
    (he : evaluatedSections > 0)
    (hb : totalBlocking > 0) :
    deriveProfileGateVerdict evaluatedSections totalBlocking failedSections
      consistencyFailed totalAdvisory enhanceSections unavailableSections = .fail := by
  unfold deriveProfileGateVerdict
  have he0 : evaluatedSections ≠ 0 := ne_zero_of_gt_zero he
  simp [he0, hb]

-- ---------------------------------------------------------------------------
-- 2. Monotonic Repair Acceptance
-- ---------------------------------------------------------------------------

structure SectionGateCounts where
  wasEvaluated : Bool
  blockingFailures : Nat
  advisoryFailures : Nat
deriving DecidableEq, Repr

def sectionVerdict (s : SectionGateCounts) : SectionGateVerdict :=
  (deriveSectionGateState s.wasEvaluated s.blockingFailures s.advisoryFailures).1

/-- Monotonic repair condition: both evaluations succeeded, blocking failures do not increase,
and either total failures strictly decrease or blocking failures strictly decrease without
advisory regressions. -/
def isMonotonicImprovement (prev cand : SectionGateCounts) : Prop :=
  prev.wasEvaluated = true ∧
  cand.wasEvaluated = true ∧
  cand.blockingFailures ≤ prev.blockingFailures ∧
  (cand.blockingFailures + cand.advisoryFailures < prev.blockingFailures + prev.advisoryFailures ∨
    (cand.blockingFailures < prev.blockingFailures ∧ cand.advisoryFailures ≤ prev.advisoryFailures))

/-- Under `isMonotonicImprovement`, section verdict rank (`fail < needsEnhancement < pass`)
never decreases. -/
theorem monotonic_improvement_preserves_or_improves_verdict_rank
    {prev cand : SectionGateCounts}
    (h : isMonotonicImprovement prev cand) :
    verdictRank (sectionVerdict prev) ≤ verdictRank (sectionVerdict cand) := by
  rcases h with ⟨hprev_eval, hcand_eval, hblock_le, hstrict⟩
  unfold sectionVerdict deriveSectionGateState
  by_cases hpb : prev.blockingFailures > 0
  · by_cases hcb : cand.blockingFailures > 0
    · simp [hprev_eval, hcand_eval, hpb, hcb, verdictRank] <;> decide
    · by_cases hca : cand.advisoryFailures > 0
      · simp [hprev_eval, hcand_eval, hpb, hcb, hca, verdictRank] <;> decide
      · simp [hprev_eval, hcand_eval, hpb, hcb, hca, verdictRank] <;> decide
  · have hpb0 : prev.blockingFailures = 0 := eq_zero_of_not_gt_zero hpb
    have hcb0 : cand.blockingFailures = 0 := eq_zero_of_le_zero (hpb0 ▸ hblock_le)
    by_cases hpa : prev.advisoryFailures > 0
    · by_cases hca : cand.advisoryFailures > 0
      · simp [hprev_eval, hcand_eval, hpb0, hcb0, hpa, hca, verdictRank] <;> decide
      · simp [hprev_eval, hcand_eval, hpb0, hcb0, hpa, hca, verdictRank] <;> decide
    · have hpa0 : prev.advisoryFailures = 0 := eq_zero_of_not_gt_zero hpa
      rcases hstrict with hsum | ⟨hblt, _⟩
      · simp [hpb0, hpa0] at hsum
      · simp [hpb0] at hblt

-- ---------------------------------------------------------------------------
-- 3. Evaluation Lease Write-Fencing Safety
-- ---------------------------------------------------------------------------

inductive ReportLifecycleStatus where
  | generating
  | completed
  | failed
deriving DecidableEq, Repr

inductive EvaluationLifecycleStatus where
  | unrecorded
  | pending
  | completed
  | failed
deriving DecidableEq, Repr

structure EvaluationLeaseState where
  reportStatus : ReportLifecycleStatus
  evaluationStatus : EvaluationLifecycleStatus
  leaseToken : Option Nat
  leaseExpiresAt : Nat
deriving DecidableEq, Repr

/-- Wall-clock active lease check used only for claim/recovery admission. -/
def hasActiveLease (state : EvaluationLeaseState) (now : Nat) : Bool :=
  decide (state.evaluationStatus = .pending) &&
  state.leaseToken.isSome &&
  decide (now < state.leaseExpiresAt)

/-- Lease takeover after expiry installs a fresh authoritative token `newToken`. -/
def takeoverLease
    (state : EvaluationLeaseState) (newToken now leaseDuration : Nat) :
    EvaluationLeaseState :=
  { state with
    leaseToken := some newToken
    leaseExpiresAt := now + leaseDuration }

/-- Authoritative token equality write fence (`EvaluationLifecycleState.matches_lease`). -/
def matchesLease (state : EvaluationLeaseState) (callerToken : Option Nat) : Bool :=
  match callerToken, state.leaseToken with
  | some caller, some active =>
    decide (state.reportStatus = .completed) &&
    decide (state.evaluationStatus = .pending) &&
    decide (active = caller)
  | _, _ => false

/-- Once lease takeover installs a distinct authoritative token `t2`, a stale writer holding
`t1 ≠ t2` is rejected by `matchesLease` regardless of wall-clock time `now`. -/
theorem stale_token_rejected_after_takeover
    (state : EvaluationLeaseState) (t1 t2 now leaseDuration : Nat)
    (hneq : t1 ≠ t2) :
    matchesLease (takeoverLease state t2 now leaseDuration) (some t1) = false := by
  unfold matchesLease takeoverLease
  have hneq' : t2 ≠ t1 := fun h => hneq h.symm
  simp [hneq']

/-- Mutual exclusion: two workers holding distinct tokens cannot both pass `matchesLease`. -/
theorem matchesLease_unique_writer
    (state : EvaluationLeaseState) (t1 t2 : Nat)
    (h1 : matchesLease state (some t1) = true)
    (h2 : matchesLease state (some t2) = true) :
    t1 = t2 := by
  unfold matchesLease at h1 h2
  cases htok : state.leaseToken with
  | none => simp [htok] at h1
  | some active =>
    by_cases h1eq : active = t1
    · by_cases h2eq : active = t2
      · exact h1eq.symm.trans h2eq
      · simp [htok, h2eq] at h2
    · simp [htok, h1eq] at h1

/-- Write fencing depends solely on authoritative token equality, never wall-clock expiry. -/
theorem matchesLease_independent_of_expiry
    (rs : ReportLifecycleStatus) (es : EvaluationLifecycleStatus)
    (tok caller : Option Nat) (exp1 exp2 : Nat) :
    matchesLease ⟨rs, es, tok, exp1⟩ caller = matchesLease ⟨rs, es, tok, exp2⟩ caller := by
  rfl

/-- Lease takeover grants write authority to the new owner `t2` on a completed pending report. -/
theorem takeover_admits_new_owner
    (state : EvaluationLeaseState) (t2 now leaseDuration : Nat)
    (hr : state.reportStatus = .completed)
    (he : state.evaluationStatus = .pending) :
    matchesLease (takeoverLease state t2 now leaseDuration) (some t2) = true := by
  unfold matchesLease takeoverLease
  simp [hr, he]

/-- Lease takeover with a positive lease duration restores an active lease at `now`. -/
theorem takeover_restores_active_lease
    (state : EvaluationLeaseState) (t2 now leaseDuration : Nat)
    (he : state.evaluationStatus = .pending)
    (hd : leaseDuration > 0) :
    hasActiveLease (takeoverLease state t2 now leaseDuration) now = true := by
  unfold hasActiveLease takeoverLease
  have hlt : now < now + leaseDuration := by
    have h0 : now + 0 < now + leaseDuration := Nat.add_lt_add_left hd now
    rw [Nat.add_zero] at h0
    exact h0
  simp [he, hlt]

end SentrySearchSpec.GatesAndFencing

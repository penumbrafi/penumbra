/-
  Formal Verification of Decentralized Compute OpenRouter
  (`crates/bin/pcli/src/command/pq/compute/gateway.rs` and
   `crates/bin/pd/src/compute_provider.rs`):
  1. `bpe_token_bound_caps_overbilling`:
     `billableUnits claimed bound = Nat.min claimed bound ≤ bound`
  2. `failover_terminates_within_budget`:
     bounded failover recursion over `candidates` visits at most
     `Nat.min maxAttempts candidates.length` providers
  3. `inflight_guard_release_conserves`:
     releasing a reserved slot `r` restores `inFlight` exactly (`(inFlight + r) - r = inFlight`)
  4. `inflight_guard_settle_conserves_cap`:
     settling `used ≤ r` after reserving `r` satisfies `consumed + used ≤ paid`
     (and preserves `consumed' + inFlight' ≤ paid`) whenever `consumed + inFlight + r ≤ paid`

  Uses zero `sorry`s and standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`).
-/

namespace PenumbraV2.ComputeOpenRouter

/-- Byte-level BPE overbilling cap: each token represents at least one UTF-8 byte,
    so the gateway caps billable units at the derived `bound`. -/
def billableUnits (claimed bound : Nat) : Nat :=
  Nat.min claimed bound

/-- Overbilling cap soundness: whatever token count a provider reports, the gateway
    caps billing at `Nat.min claimed bound`, which never exceeds `bound`. -/
theorem bpe_token_bound_caps_overbilling (claimed bound : Nat) :
    billableUnits claimed bound = Nat.min claimed bound ∧
    billableUnits claimed bound ≤ bound := by
  exact ⟨rfl, Nat.min_le_right claimed bound⟩

/-- Result of a bounded failover attempt across ranked provider candidates. -/
structure FailoverResult (α : Type) where
  chosen : Option α
  visited : Nat
  deriving DecidableEq, Repr

/-- Bounded failover recursion over `candidates`: visits each candidate at most once,
    stopping immediately on success, candidate exhaustion, or budget exhaustion. -/
def failover {α : Type} (tryProvider : α → Bool) : Nat → List α → FailoverResult α
  | 0, _ => { chosen := none, visited := 0 }
  | _, [] => { chosen := none, visited := 0 }
  | remaining + 1, c :: cs =>
    if tryProvider c then
      { chosen := some c, visited := 1 }
    else
      let rest := failover tryProvider remaining cs
      { chosen := rest.chosen, visited := rest.visited + 1 }

/-- Bounded failover always terminates and visits at most `Nat.min maxAttempts candidates.length`
    providers. -/
theorem failover_terminates_within_budget {α : Type}
    (tryProvider : α → Bool) (maxAttempts : Nat) (candidates : List α) :
    (failover tryProvider maxAttempts candidates).visited ≤
      Nat.min maxAttempts candidates.length := by
  induction maxAttempts generalizing candidates with
  | zero =>
    simp [failover]
  | succ m ih =>
    cases candidates with
    | nil =>
      simp [failover]
    | cons c cs =>
      simp only [failover, List.length_cons]
      split
      · dsimp only
        rw [Nat.le_min]
        exact ⟨Nat.succ_le_succ (Nat.zero_le _), Nat.succ_le_succ (Nat.zero_le _)⟩
      · dsimp only
        have h := ih cs
        rw [Nat.le_min] at h ⊢
        exact ⟨Nat.succ_le_succ h.1, Nat.succ_le_succ h.2⟩

/-- Provider-side channel budget tracked under the `pd compute-provider` mutex. -/
structure ChannelBudget where
  consumed : Nat
  inFlight : Nat
  paid : Nat
  credits : Nat
  deriving DecidableEq, Repr

/-- Reserve `r` prepaid units for an in-flight upstream inference request. -/
def reserveSlot (s : ChannelBudget) (r : Nat) : ChannelBudget :=
  { s with inFlight := s.inFlight + r }

/-- RAII `InFlightGuard::drop` release path (error, timeout, or cancellation before commit). -/
def releaseSlot (s : ChannelBudget) (r : Nat) : ChannelBudget :=
  { s with inFlight := s.inFlight - r }

/-- Normal completion path: release reserved slot `r` and charge `used` units. -/
def settleSlot (s : ChannelBudget) (r used : Nat) : ChannelBudget :=
  { s with
    consumed := s.consumed + used
    inFlight := s.inFlight - r }

/-- Releasing a reserved slot `r` restores `inFlight` exactly: `(inFlight + r) - r = inFlight`. -/
theorem inflight_guard_release_conserves (s : ChannelBudget) (r : Nat) :
    (releaseSlot (reserveSlot s r) r).inFlight = s.inFlight := by
  simp [releaseSlot, reserveSlot]

/-- Settling `used ≤ r` after reserving `r` satisfies `consumed + used ≤ paid`
    (and preserves the full concurrent cap `consumed' + inFlight' ≤ paid`)
    whenever `consumed + inFlight + r ≤ paid`. -/
theorem inflight_guard_settle_conserves_cap
    (s : ChannelBudget) (r used : Nat)
    (hused : used ≤ r)
    (hcap : s.consumed + s.inFlight + r ≤ s.paid) :
    let s' := settleSlot (reserveSlot s r) r used
    s'.consumed = s.consumed + used ∧
    s.consumed + used ≤ s.paid ∧
    s'.consumed + s'.inFlight ≤ s.paid := by
  simp only [settleSlot, reserveSlot, true_and]
  exact ⟨by omega, by omega⟩

end PenumbraV2.ComputeOpenRouter

namespace PenumbraV2.EddyV2EpochLifecycle

def canAdvance (current next : Nat) : Bool :=
  next > current

def admitReveal (activeEpoch shareEpoch : Nat) : Bool :=
  shareEpoch == activeEpoch

def activeDealers (all disqualified : List Nat) : List Nat :=
  all.filter (fun d => !disqualified.contains d)

/-- Accepted epoch transitions are strictly monotonic. -/
theorem epoch_transition_strictly_monotonic (current next : Nat)
    (h : canAdvance current next = true) :
    current < next := by
  unfold canAdvance at h
  simp only [decide_eq_true_eq] at h
  exact h

/-- Any share from a stale epoch is rejected once the active epoch advances. -/
theorem stale_epoch_share_rejected (active share : Nat) (h : share < active) :
    admitReveal active share = false := by
  unfold admitReveal
  have hne : share ≠ active := by omega
  simp [hne]

/-- Disqualified Byzantine dealers are excluded from the active committee list. -/
theorem disqualified_dealer_excluded_from_active_committee
    (all disqualified : List Nat) (d : Nat)
    (hdisq : d ∈ disqualified) :
    d ∉ activeDealers all disqualified := by
  unfold activeDealers
  intro hmem
  rw [List.mem_filter] at hmem
  have hnot : disqualified.contains d = false := by
    simpa using hmem.2
  have htrue : disqualified.contains d = true := by
    simpa [List.contains_iff_mem] using hdisq
  rw [htrue] at hnot
  cases hnot

end PenumbraV2.EddyV2EpochLifecycle

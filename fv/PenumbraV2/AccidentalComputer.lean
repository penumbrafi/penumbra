import PenumbraV2.Field
import PenumbraV2.Gadgets
import PenumbraV2.CrossCheck

namespace PenumbraV2.AccidentalComputer

-- ============================================================================
-- 1. Parallel GF(2^32) XOR-reduction equals sequential scalar fold (`zoda.rs`)
-- ============================================================================

/-- `GF(2^32)` field element represented as `BitVec 32` (matching `BinaryElem32`).
    Addition in `GF(2^32)` is exact bitwise XOR (`^^^`). -/
abbrev GF32 := BitVec 32

def gf32Zero : GF32 := 0#32
def gf32Add (a b : GF32) : GF32 := a ^^^ b

theorem gf32Add_comm (a b : GF32) : gf32Add a b = gf32Add b a := by
  unfold gf32Add; exact BitVec.xor_comm a b

theorem gf32Add_assoc (a b c : GF32) :
    gf32Add (gf32Add a b) c = gf32Add a (gf32Add b c) := by
  unfold gf32Add; exact BitVec.xor_assoc a b c

theorem gf32Add_zero (a : GF32) : gf32Add a gf32Zero = a := by
  unfold gf32Add gf32Zero; simp

theorem gf32Zero_add (a : GF32) : gf32Add gf32Zero a = a := by
  unfold gf32Add gf32Zero; simp

theorem gf32Add_self (a : GF32) : gf32Add a a = gf32Zero := by
  unfold gf32Add gf32Zero; simp

/-- Sequential XOR fold matching the scalar check-poly accumulator loop in `zoda.rs`. -/
def xorFold (xs : List GF32) : GF32 :=
  xs.foldl gf32Add gf32Zero

private theorem foldl_gf32Add_init (init : GF32) (xs : List GF32) :
    xs.foldl gf32Add init = gf32Add init (xorFold xs) := by
  induction xs generalizing init with
  | nil =>
    simp [xorFold, gf32Add_zero]
  | cons x xs ih =>
    unfold xorFold
    simp only [List.foldl_cons]
    rw [ih (gf32Add init x), ih (gf32Add gf32Zero x), gf32Zero_add, gf32Add_assoc]

theorem xorFold_append (xs ys : List GF32) :
    xorFold (xs ++ ys) = gf32Add (xorFold xs) (xorFold ys) := by
  show (xs ++ ys).foldl gf32Add gf32Zero = gf32Add (xs.foldl gf32Add gf32Zero) (xorFold ys)
  rw [List.foldl_append, foldl_gf32Add_init]

/-- **Theorem 1 (`zoda_parallel_xor_reduction_eq_scalar`):**
    For any partition of `GF(2^32)` check-polynomial terms into worker chunks
    `chunks : List (List GF32)`, reducing each chunk in parallel with `xorFold`
    and XOR-reducing the partial accumulators equals the sequential scalar fold
    `xorFold chunks.flatten` (and XOR is associative, commutative, and self-inverse). -/
theorem zoda_parallel_xor_reduction_eq_scalar (chunks : List (List GF32)) :
    (∀ a b c : GF32, gf32Add (gf32Add a b) c = gf32Add a (gf32Add b c)) ∧
    (∀ a b : GF32, gf32Add a b = gf32Add b a) ∧
    xorFold (chunks.map xorFold) = xorFold chunks.flatten := by
  refine ⟨gf32Add_assoc, gf32Add_comm, ?_⟩
  induction chunks with
  | nil =>
    simp [xorFold]
  | cons c cs ih =>
    rw [List.map_cons, List.flatten_cons, xorFold_append]
    calc xorFold (xorFold c :: cs.map xorFold)
        = (cs.map xorFold).foldl gf32Add (gf32Add gf32Zero (xorFold c)) := rfl
      _ = gf32Add (gf32Add gf32Zero (xorFold c)) (xorFold (cs.map xorFold)) :=
          foldl_gf32Add_init _ _
      _ = gf32Add (xorFold c) (xorFold cs.flatten) := by rw [gf32Zero_add, ih]

/-- Vectorized companion matching `q_sys[j]` in `zoda.rs::encode_block_da`:
    for every lane `j < k`, reducing chunk-partial `j`-th accumulators equals
    the scalar XOR fold over lane `j` of all chunks. -/
theorem zoda_parallel_xor_reduction_lane_eq_scalar (chunks : List (List (Nat → GF32))) (j : Nat) :
    xorFold (chunks.map (fun c => xorFold (c.map (fun row => row j)))) =
      xorFold (chunks.flatten.map (fun row => row j)) := by
  have h := (zoda_parallel_xor_reduction_eq_scalar (chunks.map (fun c => c.map (fun row => row j)))).2.2
  rw [List.map_map] at h
  have hflat : (chunks.map (fun c => c.map (fun row => row j))).flatten =
      chunks.flatten.map (fun row => row j) := by
    induction chunks with
    | nil => rfl
    | cons c cs _ =>
      simp [List.map_append]
  rw [hflat] at h
  exact h

-- ============================================================================
-- 2. `verify_shard_for_config` / `reconstruct_and_verify_for_config` (`zoda.rs`)
-- ============================================================================

abbrev Hash32 := Nat

structure ZodaConfig where
  k : Nat
  n : Nat
  deriving DecidableEq, Repr

structure ZodaShard where
  index : Nat
  originalLen : Nat
  k : Nat
  n : Nat
  wordsLen : Nat
  merkleRoot : Hash32
  checkPolys : List (List GF32)
  deriving DecidableEq, Repr

def MAX_ZODA_SHARDS : Nat := 1024
def MAX_ZODA_PAYLOAD_BYTES : Nat := 64 * 1024 * 1024
def ZODA_CHECK_POLY_COUNT : Nat := 4

def ZodaConfig.valid (cfg : ZodaConfig) : Bool :=
  (cfg.k > 0) && (cfg.k ≤ cfg.n) && (cfg.n ≤ MAX_ZODA_SHARDS)

/-- Model of `zoda::verify_shard_for_config` (`zoda.rs:367-373`):
    `shard.k == expected_cfg.k && shard.n == expected_cfg.n && verify_shard(zoda_root, shard)`. -/
def verifyShardForConfig
    (verifyShard : Hash32 → ZodaShard → Bool)
    (zodaRoot : Hash32) (shard : ZodaShard) (expectedCfg : ZodaConfig) : Bool :=
  (shard.k == expectedCfg.k) && (shard.n == expectedCfg.n) && verifyShard zodaRoot shard

/-- Shard-filtering phase of `zoda::reconstruct_and_verify_inner` when `expected_cfg = Some cfg`. -/
def reconstructAcceptedShards
    (verifyShard : Hash32 → ZodaShard → Bool)
    (zodaRoot : Hash32) (shards : List ZodaShard) (expectedCfg : ZodaConfig) : List ZodaShard :=
  shards.filter (fun s => verifyShardForConfig verifyShard zodaRoot s expectedCfg)

/-- **Theorem 2 (`reconstruct_for_config_rejects_mismatched_kn`):**
    `verifyShardForConfig` strictly rejects ANY shard whose `(k, n) ≠ (expectedCfg.k, expectedCfg.n)`,
    and consequently every shard accepted by `reconstructAcceptedShards` matches `expectedCfg`
    exactly. -/
theorem reconstruct_for_config_rejects_mismatched_kn
    (verifyShard : Hash32 → ZodaShard → Bool)
    (zodaRoot : Hash32) (shards : List ZodaShard) (expectedCfg : ZodaConfig) :
    (∀ s : ZodaShard,
      (s.k, s.n) ≠ (expectedCfg.k, expectedCfg.n) →
      verifyShardForConfig verifyShard zodaRoot s expectedCfg = false) ∧
    (∀ s ∈ reconstructAcceptedShards verifyShard zodaRoot shards expectedCfg,
      s.k = expectedCfg.k ∧ s.n = expectedCfg.n) := by
  constructor
  · intro s hne
    unfold verifyShardForConfig
    by_cases hk : s.k = expectedCfg.k
    · have hn : s.n ≠ expectedCfg.n := fun hn => hne (by rw [hk, hn])
      have hnb : (s.n == expectedCfg.n) = false := beq_false_of_ne hn
      simp [hnb]
    · have hkb : (s.k == expectedCfg.k) = false := beq_false_of_ne hk
      simp [hkb]
  · intro s hs
    unfold reconstructAcceptedShards at hs
    rw [List.mem_filter] at hs
    have hok := hs.2
    unfold verifyShardForConfig at hok
    simp only [Bool.and_eq_true, beq_iff_eq] at hok
    exact ⟨hok.1.1, hok.1.2⟩

-- ============================================================================
-- 3. Accidental Computer codeword-swap rejection (`accidental_computer.rs`)
-- ============================================================================

structure ZodaTranscriptBinding where
  k : Nat
  n : Nat
  originalLen : Nat
  merkleRoot : Hash32
  metaRoot : Hash32
  checkPolysDigest : Hash32
  zodaRoot : Hash32
  deriving DecidableEq, Repr

structure SimplexBlockHeader where
  height : Nat
  view : Nat
  parentHash : Hash32
  appStateRoot : Hash32
  zodaRoot : Hash32
  daPayloadBytes : Nat
  txCount : Nat
  deriving DecidableEq, Repr

inductive AcPostStateMode where
  | provisionalCommitment
  | fullExecutionProof
  deriving DecidableEq, Repr

def acPostStateModeTag : AcPostStateMode → Nat
  | .provisionalCommitment => 0
  | .fullExecutionProof => 1

def verifyAcPostStateMode (actual required : AcPostStateMode) : Bool :=
  match actual, required with
  | .provisionalCommitment, .fullExecutionProof => false
  | _, _ => true

/-- Unified Accidental Computer statement (matching `AccidentalComputerStatement` in
    `accidental_computer.rs`, including chain ID, the 4 `LigeritoPqBatchV1` batch
    commitment fields, and `postStateMode` bound into `penumbra2-ac-statement-v3`). -/
structure AcUnifiedStatement where
  chainIdHash : Nat
  parentHash : Nat
  headerDigest : Nat
  zodaRoot : Nat
  prevAppHash : Nat
  postAppHash : Nat
  stateDiffRoot : Nat
  pqTxsRoot : Nat
  height : Nat
  view : Nat
  slotTimeMs : Nat
  txCount : Nat
  pqTxCount : Nat
  batchVisionRoot0 : Nat
  batchVisionRoot1 : Nat
  totalFees : Nat
  postStateMode : AcPostStateMode
  deriving DecidableEq, Repr

abbrev AccidentalComputerStatement := AcUnifiedStatement

structure AccidentalComputerProof where
  statement : AccidentalComputerStatement
  zodaBinding : ZodaTranscriptBinding
  proofValid : Bool
  deriving DecidableEq, Repr

inductive AccidentalComputerError where
  | postStateModeDowngrade
  | unsupportedPostStateMode
  | chainIdMismatch
  | daPayloadLengthMismatch
  | daPayloadDecodeFailed
  | shardVerificationFailed
  | invalidShardParams
  | zodaRootMismatch
  | zodaBindingMismatch
  | headerHeightMismatch
  | headerViewMismatch
  | headerDigestMismatch
  | headerZodaRootMismatch
  | parentHashMismatch
  | prevAppHashMismatch
  | headerAppStateRootMismatch
  | slotTimeMismatch
  | txCountMismatch
  | pqTxCountMismatch
  | pqTxsRootMismatch
  | batchVisionRootMismatch
  | totalFeesMismatch
  | proofVerificationFailed
  | stateDiffRootMismatch
  deriving DecidableEq, Repr

/-- Hash-oracle bundle modeling BLAKE3 domain-separated functions in `zoda.rs` and
    `accidental_computer.rs`. -/
structure AcHashModel where
  zodaMetaRoot : Nat → Nat → Nat → Hash32 → Hash32
  zodaDaRoot : Hash32 → List (List GF32) → Hash32
  checkPolysDigest : List (List GF32) → Hash32
  headerDigest : SimplexBlockHeader → Hash32
  zodaDaRoot_injective : ∀ m1 c1 m2 c2, zodaDaRoot m1 c1 = zodaDaRoot m2 c2 → m1 = m2 ∧ c1 = c2

def bindingFromShard (H : AcHashModel) (shard : ZodaShard) (zodaRoot : Hash32) :
    Except AccidentalComputerError ZodaTranscriptBinding :=
  if shard.k == 0 || shard.k > shard.n || shard.n > MAX_ZODA_SHARDS ||
      shard.originalLen > MAX_ZODA_PAYLOAD_BYTES ||
      shard.checkPolys.length != ZODA_CHECK_POLY_COUNT ||
      shard.checkPolys.any (fun p => p.length != shard.k) then
    .error .invalidShardParams
  else
    let metaRoot := H.zodaMetaRoot shard.k shard.n shard.originalLen shard.merkleRoot
    if H.zodaDaRoot metaRoot shard.checkPolys != zodaRoot then
      .error .zodaRootMismatch
    else
      .ok {
        k := shard.k
        n := shard.n
        originalLen := shard.originalLen
        merkleRoot := shard.merkleRoot
        metaRoot := metaRoot
        checkPolysDigest := H.checkPolysDigest shard.checkPolys
        zodaRoot := zodaRoot
      }

/-- Model of `verify_accidental_computer_fast_path` (`accidental_computer.rs:829-909`) composed
    with `verify_accidental_computer` (`accidental_computer.rs:752-756`):
    - Enforces `verifyAcPostStateMode` first (rejecting downgrade),
    - Enforces `chainIdHash`, `shard.originalLen`, caller-side DA re-encode when
      `skipDaReencode = false` (matching `replicated.rs:5172`), shard verification,
      ZODA transcript binding, and all header/batch/fee fields,
    - Then checks `postStateMode == .provisionalCommitment` (`unsupportedPostStateMode`),
      `zodaRoot`, and `proofValid` inside `verify_accidental_computer`. -/
def verifyAccidentalComputerFastPath
    (H : AcHashModel)
    (verifyShard : Hash32 → ZodaShard → Bool)
    (expectedChainIdHash : Hash32)
    (header : SimplexBlockHeader)
    (shard : ZodaShard)
    (expectedCfg : ZodaConfig)
    (proof : AccidentalComputerProof)
    (expectedPrevAppHash expectedParentHash : Hash32)
    (expectedSlotTimeMs : Nat)
    (expectedPqTxCount : Nat)
    (expectedPqTxsRoot : Hash32)
    (expectedBatchVisionRoot0 expectedBatchVisionRoot1 : Nat)
    (expectedTotalFees : Nat)
    (requiredPostStateMode : AcPostStateMode)
    (skipDaReencode : Bool)
    (zodaPayloadDecodesTo : Bool) :
    Except AccidentalComputerError Hash32 :=
  if !verifyAcPostStateMode proof.statement.postStateMode requiredPostStateMode then
    .error .postStateModeDowngrade
  else if proof.statement.chainIdHash != expectedChainIdHash then
    .error .chainIdMismatch
  else if shard.originalLen != header.daPayloadBytes then
    .error .daPayloadLengthMismatch
  else if !skipDaReencode && !zodaPayloadDecodesTo then
    .error .daPayloadDecodeFailed
  else if !verifyShardForConfig verifyShard header.zodaRoot shard expectedCfg then
    .error .shardVerificationFailed
  else
    match bindingFromShard H shard header.zodaRoot with
    | .error e => .error e
    | .ok binding =>
      if binding != proof.zodaBinding then
        .error .zodaBindingMismatch
      else if header.height != proof.statement.height then
        .error .headerHeightMismatch
      else if header.view != proof.statement.view then
        .error .headerViewMismatch
      else if H.headerDigest header != proof.statement.headerDigest then
        .error .headerDigestMismatch
      else if header.zodaRoot != proof.statement.zodaRoot then
        .error .headerZodaRootMismatch
      else if header.parentHash != expectedParentHash ||
              proof.statement.parentHash != expectedParentHash then
        .error .parentHashMismatch
      else if proof.statement.prevAppHash != expectedPrevAppHash then
        .error .prevAppHashMismatch
      else if header.appStateRoot != expectedPrevAppHash then
        .error .headerAppStateRootMismatch
      else if proof.statement.slotTimeMs != expectedSlotTimeMs then
        .error .slotTimeMismatch
      else if proof.statement.txCount != header.txCount then
        .error .txCountMismatch
      else if proof.statement.pqTxCount != expectedPqTxCount then
        .error .pqTxCountMismatch
      else if proof.statement.pqTxsRoot != expectedPqTxsRoot then
        .error .pqTxsRootMismatch
      else if proof.statement.batchVisionRoot0 != expectedBatchVisionRoot0 ||
              proof.statement.batchVisionRoot1 != expectedBatchVisionRoot1 then
        .error .batchVisionRootMismatch
      else if proof.statement.totalFees != expectedTotalFees then
        .error .totalFeesMismatch
      else if proof.statement.postStateMode != .provisionalCommitment then
        .error .unsupportedPostStateMode
      else if proof.statement.zodaRoot != proof.zodaBinding.zodaRoot then
        .error .zodaRootMismatch
      else if !proof.proofValid then
        .error .proofVerificationFailed
      else
        .ok proof.statement.postAppHash

/-- Helper: whenever `bindingFromShard` succeeds, its `zodaRoot` equals the recomputed
    `H.zodaDaRoot` over `(metaRoot, shard.checkPolys)` and the input `zodaRoot`. -/
theorem bindingFromShard_ok_root
    (H : AcHashModel) (shard : ZodaShard) (zodaRoot : Hash32)
    (b : ZodaTranscriptBinding)
    (h : bindingFromShard H shard zodaRoot = .ok b) :
    b.zodaRoot = zodaRoot ∧
    H.zodaDaRoot (H.zodaMetaRoot shard.k shard.n shard.originalLen shard.merkleRoot)
      shard.checkPolys = zodaRoot := by
  unfold bindingFromShard at h
  split at h
  · cases h
  · dsimp only at h
    split at h
    · cases h
    · next hne =>
      cases h
      have heq : H.zodaDaRoot (H.zodaMetaRoot shard.k shard.n shard.originalLen shard.merkleRoot)
          shard.checkPolys = zodaRoot := by
        simpa [bne_iff_ne] using hne
      exact ⟨rfl, heq⟩

/-- When `skipDaReencode = false` (matching `replicated.rs:5172`), `verifyAccidentalComputerFastPath`
    strictly rejects any proposal whose DA payload fails re-encode/decode validation. -/
theorem ac_fast_path_requires_da_reencode_when_not_skipped
    (H : AcHashModel)
    (verifyShard : Hash32 → ZodaShard → Bool)
    (expectedChainIdHash : Hash32)
    (header : SimplexBlockHeader)
    (shard : ZodaShard)
    (expectedCfg : ZodaConfig)
    (proof : AccidentalComputerProof)
    (expectedPrevAppHash expectedParentHash : Hash32)
    (expectedSlotTimeMs expectedPqTxCount : Nat)
    (expectedPqTxsRoot : Hash32)
    (expectedBatchVisionRoot0 expectedBatchVisionRoot1 expectedTotalFees : Nat)
    (requiredPostStateMode : AcPostStateMode)
    (h_mode : verifyAcPostStateMode proof.statement.postStateMode requiredPostStateMode = true)
    (h_chain : proof.statement.chainIdHash = expectedChainIdHash)
    (h_len : shard.originalLen = header.daPayloadBytes) :
    verifyAccidentalComputerFastPath H verifyShard expectedChainIdHash header shard expectedCfg proof
      expectedPrevAppHash expectedParentHash expectedSlotTimeMs expectedPqTxCount expectedPqTxsRoot
      expectedBatchVisionRoot0 expectedBatchVisionRoot1 expectedTotalFees requiredPostStateMode
      false false =
      .error .daPayloadDecodeFailed := by
  unfold verifyAccidentalComputerFastPath
  rw [h_mode]
  simp [h_chain, h_len]

/-- **Theorem 3 (`ac_binding_rejects_codeword_swap`):**
    Under an injective `zodaDaRoot` hash model, pairing a shard committed to codeword A
    (`zodaRootA`) with an Accidental Computer proof committed to codeword B (`zodaRootB`,
    where codeword A ≠ codeword B, hence `zodaRootA ≠ zodaRootB`) is ALWAYS rejected by
    `verifyAccidentalComputerFastPath` — whether the proposer attaches `headerA`
    (`ZodaBindingMismatch`) or lies with `headerB` (`ZodaRootMismatch`). -/
theorem ac_binding_rejects_codeword_swap
    (H : AcHashModel)
    (verifyShard : Hash32 → ZodaShard → Bool)
    (expectedChainIdHash : Hash32)
    (header : SimplexBlockHeader)
    (shardA : ZodaShard)
    (expectedCfg : ZodaConfig)
    (proofB : AccidentalComputerProof)
    (expectedPrevAppHash expectedParentHash : Hash32)
    (expectedSlotTimeMs expectedPqTxCount : Nat)
    (expectedPqTxsRoot : Hash32)
    (expectedBatchVisionRoot0 expectedBatchVisionRoot1 expectedTotalFees : Nat)
    (requiredPostStateMode : AcPostStateMode)
    (skipDaReencode zodaPayloadDecodesTo : Bool)
    (metaA metaB : Hash32) (checkA checkB : List (List GF32))
    (h_shardA_meta : H.zodaMetaRoot shardA.k shardA.n shardA.originalLen shardA.merkleRoot = metaA)
    (h_shardA_check : shardA.checkPolys = checkA)
    (h_proofB_root : proofB.zodaBinding.zodaRoot = H.zodaDaRoot metaB checkB)
    (h_cw_distinct : (metaA, checkA) ≠ (metaB, checkB)) :
    verifyAccidentalComputerFastPath H verifyShard expectedChainIdHash header shardA expectedCfg proofB
      expectedPrevAppHash expectedParentHash expectedSlotTimeMs expectedPqTxCount expectedPqTxsRoot
      expectedBatchVisionRoot0 expectedBatchVisionRoot1 expectedTotalFees requiredPostStateMode
      skipDaReencode zodaPayloadDecodesTo ≠ .ok proofB.statement.postAppHash := by
  intro hok
  have hroot_ne : H.zodaDaRoot metaA checkA ≠ H.zodaDaRoot metaB checkB := by
    intro heq
    obtain ⟨hm, hc⟩ := H.zodaDaRoot_injective metaA checkA metaB checkB heq
    exact h_cw_distinct (by rw [hm, hc])
  unfold verifyAccidentalComputerFastPath at hok
  cases hmd : (!verifyAcPostStateMode proofB.statement.postStateMode requiredPostStateMode)
  · simp only [hmd, Bool.false_eq_true, ↓reduceIte] at hok
    cases hc : (proofB.statement.chainIdHash != expectedChainIdHash)
    · simp only [hc, Bool.false_eq_true, ↓reduceIte] at hok
      cases hl : (shardA.originalLen != header.daPayloadBytes)
      · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hok
        cases hd : (!skipDaReencode && !zodaPayloadDecodesTo)
        · simp only [hd, Bool.false_eq_true, ↓reduceIte] at hok
          cases hv : (!verifyShardForConfig verifyShard header.zodaRoot shardA expectedCfg)
          · simp only [hv, Bool.false_eq_true, ↓reduceIte] at hok
            cases hbind : bindingFromShard H shardA header.zodaRoot with
            | error e => rw [hbind] at hok; cases hok
            | ok binding =>
              rw [hbind] at hok
              dsimp only at hok
              have ⟨hbr, hrecomp⟩ := bindingFromShard_ok_root H shardA header.zodaRoot binding hbind
              rw [h_shardA_meta, h_shardA_check] at hrecomp
              cases hbeq : (binding != proofB.zodaBinding)
              · have hb_eq : binding = proofB.zodaBinding := by simpa using hbeq
                have hzr : H.zodaDaRoot metaA checkA = H.zodaDaRoot metaB checkB := by
                  calc H.zodaDaRoot metaA checkA
                      = header.zodaRoot := hrecomp
                    _ = binding.zodaRoot := hbr.symm
                    _ = proofB.zodaBinding.zodaRoot := by rw [hb_eq]
                    _ = H.zodaDaRoot metaB checkB := h_proofB_root
                exact hroot_ne hzr
              · rw [hbeq] at hok; cases hok
          · simp only [hv, ↓reduceIte] at hok; cases hok
        · simp only [hd, ↓reduceIte] at hok; cases hok
      · simp only [hl, ↓reduceIte] at hok; cases hok
    · simp only [hc, ↓reduceIte] at hok; cases hok
  · simp only [hmd, ↓reduceIte] at hok; cases hok

-- ============================================================================
-- 4. Forged / reordered tx IDs rejected even without sidecar (`replicated.rs`)
-- ============================================================================

/-- Canonical structured encoding matching `replicated.rs::build_ac_state_diff_bytes`
    `(height, view, zoda_root, v1_tx_ids.len(), pq_tx_ids.len(), v1_tx_ids, pq_tx_ids)`. -/
structure AcStateDiffPayload where
  height : Nat
  view : Nat
  zodaRoot : Hash32
  v1Len : Nat
  pqLen : Nat
  v1TxIds : List Hash32
  pqTxIds : List Hash32
  deriving DecidableEq, Repr

/-- Length-prefixed canonical byte-word representation matching `build_ac_state_diff_bytes`. -/
def buildAcStateDiffBytes
    (height view : Nat) (zodaRoot : Hash32)
    (v1TxIds pqTxIds : List Hash32) : List Nat :=
  [height, view, zodaRoot, v1TxIds.length, pqTxIds.length] ++ v1TxIds ++ pqTxIds

private theorem append_eq_of_length_eq {α : Type} {a b c d : List α}
    (hlen : a.length = c.length) (h : a ++ b = c ++ d) : a = c ∧ b = d := by
  induction a generalizing c with
  | nil =>
    cases c with
    | nil => exact ⟨rfl, h⟩
    | cons _ _ => cases hlen
  | cons x xs ih =>
    cases c with
    | nil => cases hlen
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at h
      have ⟨hxs, hbd⟩ := ih (Nat.succ.inj hlen) h.2
      exact ⟨by rw [h.1, hxs], hbd⟩

/-- Exact injectivity of `buildAcStateDiffBytes`: changing or reordering ANY field —
    including swapping two elements inside `v1TxIds` or `pqTxIds` — produces distinct bytes. -/
theorem buildAcStateDiffBytes_injective
    {h1 h2 v1 v2 : Nat} {z1 z2 : Hash32} {u1 u2 p1 p2 : List Hash32}
    (heq : buildAcStateDiffBytes h1 v1 z1 u1 p1 = buildAcStateDiffBytes h2 v2 z2 u2 p2) :
    h1 = h2 ∧ v1 = v2 ∧ z1 = z2 ∧ u1 = u2 ∧ p1 = p2 := by
  unfold buildAcStateDiffBytes at heq
  simp only [List.cons_append, List.nil_append, List.cons.injEq] at heq
  obtain ⟨hh, hv, hz, hulen, hplen, hrest⟩ := heq
  obtain ⟨hu, hp⟩ := append_eq_of_length_eq hulen hrest
  exact ⟨hh, hv, hz, hu, hp⟩

/-- Model of `accidental_computer::verify_state_diff_sidecar` (`accidental_computer.rs:68-78`):
    returns `ok` when `sidecar = none`, and enforces `stateDiffRoot bytes == expectedRoot`
    when `sidecar = some bytes`. -/
def verifyStateDiffSidecar (stateDiffRoot : List Nat → Hash32)
    (expectedRoot : Hash32) (sidecar : Option (List Nat)) :
    Except AccidentalComputerError Unit :=
  match sidecar with
  | none => .ok ()
  | some bytes =>
    if stateDiffRoot bytes == expectedRoot then .ok ()
    else .error .stateDiffRootMismatch

/-- Model of the tx-ID binding + sidecar verification path in
    `replicated.rs::handle_propose_accidental_computer` (lines 4602-4660). -/
def verifyAcProposalTxIds
    (stateDiffRoot : List Nat → Hash32)
    (height view : Nat) (zodaRoot : Hash32)
    (v1TxIds pqTxIds : List Hash32)
    (proofStateDiffRoot : Hash32)
    (stateDiffBytes : Option (List Nat))
    (_skipDaReencode : Bool) :
    Except AccidentalComputerError Unit :=
  let expectedSd := buildAcStateDiffBytes height view zodaRoot v1TxIds pqTxIds
  if stateDiffRoot expectedSd != proofStateDiffRoot then
    .error .stateDiffRootMismatch
  else
    verifyStateDiffSidecar stateDiffRoot proofStateDiffRoot stateDiffBytes

/-- **Theorem 4 (`ac_forged_tx_ids_rejected_even_without_sidecar`):**
    Under an injective `stateDiffRoot` hash model, even when `stateDiffBytes = none`
    (so `verifyStateDiffSidecar` trivially returns `.ok ()`) and `skipDaReencode = true`,
    substituting forged OR reordered `(v1TxIds', pqTxIds') ≠ (v1TxIds, pqTxIds)` is
    STRICTLY rejected with `stateDiffRootMismatch`. -/
theorem ac_forged_tx_ids_rejected_even_without_sidecar
    (stateDiffRoot : List Nat → Hash32)
    (h_inj : Function.Injective stateDiffRoot)
    (height view : Nat) (zodaRoot : Hash32)
    (v1TxIds pqTxIds v1TxIds' pqTxIds' : List Hash32)
    (h_forged : (v1TxIds', pqTxIds') ≠ (v1TxIds, pqTxIds)) :
    let proofStateDiffRoot :=
      stateDiffRoot (buildAcStateDiffBytes height view zodaRoot v1TxIds pqTxIds)
    verifyStateDiffSidecar stateDiffRoot proofStateDiffRoot none = .ok () ∧
    verifyAcProposalTxIds stateDiffRoot height view zodaRoot
      v1TxIds' pqTxIds' proofStateDiffRoot none true = .error .stateDiffRootMismatch := by
  refine ⟨rfl, ?_⟩
  unfold verifyAcProposalTxIds
  have hne_bytes :
      buildAcStateDiffBytes height view zodaRoot v1TxIds' pqTxIds' ≠
      buildAcStateDiffBytes height view zodaRoot v1TxIds pqTxIds := by
    intro heq
    obtain ⟨_, _, _, hu, hp⟩ := buildAcStateDiffBytes_injective heq
    exact h_forged (by rw [hu, hp])
  have hne_root :
      stateDiffRoot (buildAcStateDiffBytes height view zodaRoot v1TxIds' pqTxIds') ≠
      stateDiffRoot (buildAcStateDiffBytes height view zodaRoot v1TxIds pqTxIds) :=
    fun heq => hne_bytes (h_inj heq)
  simp [bne_iff_ne, hne_root]

-- ============================================================================
-- 5. Deterministic epoch activation & safe fallback (`accidental_computer.rs`)
-- ============================================================================

structure AccidentalComputerEpochConfig where
  activationEpoch : Option Nat
  proveBudgetMs : Nat
  maxPqTxs : Nat
  deriving DecidableEq, Repr

def defaultEpochConfig : AccidentalComputerEpochConfig :=
  { activationEpoch := none, proveBudgetMs := 800, maxPqTxs := 64 }

def isActiveAtEpoch (cfg : AccidentalComputerEpochConfig) (epoch : Nat) : Bool :=
  match cfg.activationEpoch with
  | none => false
  | some act => decide (epoch ≥ act)

def shouldProveBlock (cfg : AccidentalComputerEpochConfig) (epoch pqTxCount : Nat) : Bool :=
  isActiveAtEpoch cfg epoch && decide (pqTxCount ≤ cfg.maxPqTxs)

inductive ProposeFallbackOutcome where
  | useAccidentalComputer
  | fallbackCompact (reason : String)
  deriving DecidableEq, Repr

def decideProposeMode
    (cfg : AccidentalComputerEpochConfig)
    (epoch pqTxCount elapsedMs : Nat) : ProposeFallbackOutcome :=
  if !isActiveAtEpoch cfg epoch then
    .fallbackCompact "accidental_computer_inactive_for_epoch"
  else if pqTxCount > cfg.maxPqTxs then
    .fallbackCompact "block_pq_tx_count_exceeds_limit"
  else if elapsedMs ≥ cfg.proveBudgetMs then
    .fallbackCompact "prove_budget_exceeded"
  else
    .useAccidentalComputer

def isFallbackCompact : ProposeFallbackOutcome → Bool
  | .useAccidentalComputer => false
  | .fallbackCompact _ => true

/-- **Theorem 5 (`ac_epoch_activation_split_free_and_fallback_safe`):**
    1. Default config is disabled at every epoch (`activationEpoch = none`).
    2. Deterministic `isActiveAtEpoch` agrees identically across ALL honest validators
       sharing the chain `cfg` and `viewsPerEpoch` at every view `v` (split-free).
    3. `decideProposeMode` ALWAYS falls back to compact mode when inactive,
       oversize (`pqTxCount > cfg.maxPqTxs`), or over budget (`elapsedMs ≥ cfg.proveBudgetMs`),
       and selects `useAccidentalComputer` if and only if all three guards pass. -/
theorem ac_epoch_activation_split_free_and_fallback_safe
    (cfg : AccidentalComputerEpochConfig)
    (viewsPerEpoch : Nat)
    (validatorViewA validatorViewB : Nat → Nat)
    (h_same_view : ∀ v, validatorViewA v = v ∧ validatorViewB v = v) :
    (∀ e, isActiveAtEpoch defaultEpochConfig e = false) ∧
    (∀ v, isActiveAtEpoch cfg (validatorViewA v / viewsPerEpoch) =
          isActiveAtEpoch cfg (validatorViewB v / viewsPerEpoch)) ∧
    (∀ epoch pqTxCount elapsedMs,
      isActiveAtEpoch cfg epoch = false →
      isFallbackCompact (decideProposeMode cfg epoch pqTxCount elapsedMs) = true) ∧
    (∀ epoch pqTxCount elapsedMs,
      pqTxCount > cfg.maxPqTxs →
      isFallbackCompact (decideProposeMode cfg epoch pqTxCount elapsedMs) = true) ∧
    (∀ epoch pqTxCount elapsedMs,
      elapsedMs ≥ cfg.proveBudgetMs →
      isFallbackCompact (decideProposeMode cfg epoch pqTxCount elapsedMs) = true) ∧
    (∀ epoch pqTxCount elapsedMs,
      decideProposeMode cfg epoch pqTxCount elapsedMs = .useAccidentalComputer ↔
      (isActiveAtEpoch cfg epoch = true ∧ pqTxCount ≤ cfg.maxPqTxs ∧ elapsedMs < cfg.proveBudgetMs)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro e; rfl
  · intro v
    obtain ⟨ha, hb⟩ := h_same_view v
    rw [ha, hb]
  · intro epoch pqTxCount elapsedMs hinact
    simp [decideProposeMode, hinact, isFallbackCompact]
  · intro epoch pqTxCount elapsedMs hover
    unfold decideProposeMode
    split <;> simp_all [isFallbackCompact]
  · intro epoch pqTxCount elapsedMs hbudget
    unfold decideProposeMode
    split
    · rfl
    · split
      · rfl
      · simp [isFallbackCompact]
  · intro epoch pqTxCount elapsedMs
    unfold decideProposeMode
    cases hact : isActiveAtEpoch cfg epoch
    · simp
    · by_cases hsz : pqTxCount > cfg.maxPqTxs
      · simp [hsz]; omega
      · by_cases hbd : elapsedMs ≥ cfg.proveBudgetMs
        · simp [hsz, hbd]
        · simp [hsz, hbd]; omega

-- ============================================================================
-- 6. 72-bit fee sum accumulator never overflows (`block_proof_prover.rs`)
-- ============================================================================

def FEE_ACC_BITS : Nat := 72
def U64_MAX : Nat := 2 ^ 64 - 1

theorem max_block_pq_txs_fee_bound :
    PenumbraV2.CrossCheck.MAX_BLOCK_PQ_TXS * U64_MAX < 2 ^ 70 ∧ 2 ^ 70 < 2 ^ FEE_ACC_BITS := by
  unfold PenumbraV2.CrossCheck.MAX_BLOCK_PQ_TXS U64_MAX FEE_ACC_BITS
  decide

private theorem list_sum_le_length_mul {xs : List Nat} {m : Nat} (h : ∀ x ∈ xs, x ≤ m) :
    xs.sum ≤ xs.length * m := by
  induction xs with
  | nil => simp
  | cons x xs ih =>
    simp only [List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
    have hx := h x (by simp)
    have hxs := ih (fun y hy => h y (by simp [hy]))
    omega

/-- **Theorem 6 (`block_fee_sum_72bit_no_overflow`):**
    For any block with at most `MAX_BLOCK_PQ_TXS = 64` PQ transactions whose individual fees fit
    in `u64` (`≤ 2^64 - 1`):
    1. `fees.sum ≤ 64 * (2^64 - 1) < 2^70 < 2^72`,
    2. For ANY two 72-bit little-endian bit vectors `accBits`, `feeBits` representing a running
       fee sum and next `u64` fee with `bitsNat accBits + bitsNat feeBits < 2^72`, the
       ripple-carry adder `addBitsSpec false accBits feeBits` (matching `gadgets::add_bits`
       in `LigeritoPqBatchV1Backend`) has carry-out bit strictly equal to `false` (`0`),
       so `cs.enforce_eq(next_sum[72], Lc::zero())` is always satisfied without overflow. -/
theorem block_fee_sum_72bit_no_overflow (fees : List Nat)
    (hlen : fees.length ≤ PenumbraV2.CrossCheck.MAX_BLOCK_PQ_TXS)
    (hfees : ∀ f ∈ fees, f ≤ U64_MAX) :
    fees.sum ≤ 64 * (2 ^ 64 - 1) ∧
    64 * (2 ^ 64 - 1) < 2 ^ 70 ∧
    2 ^ 70 < 2 ^ 72 ∧
    (∀ (accBits feeBits : List Bool),
      accBits.length = 72 →
      feeBits.length = 72 →
      GF128.bitsNat accBits + GF128.bitsNat feeBits ≤ 64 * (2 ^ 64 - 1) →
      (addBitsSpec false accBits feeBits).2 = false) := by
  have hsum_le : fees.sum ≤ fees.length * U64_MAX := list_sum_le_length_mul hfees
  have hmul_le : fees.length * U64_MAX ≤ 64 * U64_MAX :=
    Nat.mul_le_mul_right U64_MAX hlen
  have hbounds := max_block_pq_txs_fee_bound
  refine ⟨Nat.le_trans hsum_le hmul_le,
          hbounds.1,
          hbounds.2, ?_⟩
  intro accBits feeBits hacc hfee htot
  have hsound := addBitsSpec_sound false accBits feeBits (by rw [hacc, hfee])
  rw [hacc] at hsound
  simp only [bitNat, Bool.false_eq_true, ↓reduceIte, Nat.add_zero] at hsound
  have hlt : GF128.bitsNat accBits + GF128.bitsNat feeBits < 2 ^ 72 := by
    have h64 : 64 * (2 ^ 64 - 1) < 2 ^ 70 := by
      unfold PenumbraV2.CrossCheck.MAX_BLOCK_PQ_TXS U64_MAX at hbounds
      exact hbounds.1
    have h70 : 2 ^ 70 < 2 ^ 72 := by
      unfold FEE_ACC_BITS at hbounds
      exact hbounds.2
    omega
  cases hcout : (addBitsSpec false accBits feeBits).2
  · rfl
  · exfalso
    rw [hcout] at hsound
    simp only [↓reduceIte, Nat.mul_one] at hsound
    omega

/-- Canonical tuple projection committed by `penumbra2-ac-statement-v3`. -/
def acStatementFields (s : AcUnifiedStatement) : List Nat :=
  [ s.chainIdHash, s.parentHash, s.headerDigest, s.zodaRoot
  , s.prevAppHash, s.postAppHash, s.stateDiffRoot, s.pqTxsRoot
  , s.height, s.view, s.slotTimeMs, s.txCount
  , s.pqTxCount, s.batchVisionRoot0, s.batchVisionRoot1, s.totalFees
  , acPostStateModeTag s.postStateMode ]

def acStatementDigest (hash : List Nat → Nat) (s : AcUnifiedStatement) : Nat :=
  hash (acStatementFields s)

/-- 96-byte Fiat-Shamir context binding `(statementDigest, bindingDigest, stateDiffRoot)`. -/
def acFiatShamirContext (hash : List Nat → Nat) (s : AcUnifiedStatement) (bindingDigest : Nat) :
    List Nat :=
  [acStatementDigest hash s, bindingDigest, s.stateDiffRoot]

private theorem acPostStateModeTag_injective : Function.Injective acPostStateModeTag := by
  intro a b h
  cases a <;> cases b <;> simp [acPostStateModeTag] at h ⊢

/-- Under a collision-resistant (injective) digest function, mutating any unified
    `LigeritoPqBatchV1` field (`pqTxCount`, `pqTxsRoot`, `batchVisionRoot0/1`, `totalFees`),
    `postStateMode`, or any consensus header/state field strictly changes `acStatementDigest`. -/
theorem ac_unified_statement_digest_binds_batch_fields
    (hash : List Nat → Nat)
    (hinj : Function.Injective hash)
    (s1 s2 : AcUnifiedStatement)
    (hdigest : acStatementDigest hash s1 = acStatementDigest hash s2) :
    s1.pqTxCount = s2.pqTxCount ∧
    s1.pqTxsRoot = s2.pqTxsRoot ∧
    s1.batchVisionRoot0 = s2.batchVisionRoot0 ∧
    s1.batchVisionRoot1 = s2.batchVisionRoot1 ∧
    s1.totalFees = s2.totalFees ∧
    s1 = s2 := by
  have hfields : acStatementFields s1 = acStatementFields s2 := hinj hdigest
  cases s1; cases s2
  simp only [acStatementFields, List.cons.injEq, and_true] at hfields
  rcases hfields with ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, h17⟩
  have hmode := acPostStateModeTag_injective h17
  subst h1; subst h2; subst h3; subst h4; subst h5; subst h6; subst h7; subst h8
  subst h9; subst h10; subst h11; subst h12; subst h13; subst h14; subst h15; subst h16
  subst hmode
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Changing `postStateMode` always changes `acFiatShamirContext` under an injective hash. -/
theorem ac_fiat_shamir_context_binds_post_state_mode
    (hash : List Nat → Nat)
    (hinj : Function.Injective hash)
    (s1 s2 : AcUnifiedStatement)
    (bd1 bd2 : Nat)
    (hctx : acFiatShamirContext hash s1 bd1 = acFiatShamirContext hash s2 bd2) :
    s1.postStateMode = s2.postStateMode := by
  simp only [acFiatShamirContext, List.cons.injEq, and_true] at hctx
  have h := (ac_unified_statement_digest_binds_batch_fields hash hinj s1 s2 hctx.1).2.2.2.2.2
  rw [h]

/-- A provisional commitment can NEVER satisfy a verifier requiring full execution validity. -/
theorem ac_post_state_mode_cannot_downgrade :
    verifyAcPostStateMode .provisionalCommitment .fullExecutionProof = false := by
  rfl

/-- `verifyAccidentalComputerFastPath` strictly rejects `fullExecutionProof` inside
    `verify_accidental_computer` (matching `accidental_computer.rs:752-756, 907`) until an
    in-circuit execution proof exists. -/
theorem ac_fast_path_rejects_full_execution_mode
    (H : AcHashModel)
    (verifyShard : Hash32 → ZodaShard → Bool)
    (expectedChainIdHash : Hash32)
    (header : SimplexBlockHeader)
    (shard : ZodaShard)
    (expectedCfg : ZodaConfig)
    (proof : AccidentalComputerProof)
    (expectedPrevAppHash expectedParentHash : Hash32)
    (expectedSlotTimeMs expectedPqTxCount : Nat)
    (expectedPqTxsRoot : Hash32)
    (expectedBatchVisionRoot0 expectedBatchVisionRoot1 expectedTotalFees : Nat)
    (h_full : proof.statement.postStateMode = .fullExecutionProof)
    (h_chain : proof.statement.chainIdHash = expectedChainIdHash)
    (h_len : shard.originalLen = header.daPayloadBytes)
    (h_shard : verifyShardForConfig verifyShard header.zodaRoot shard expectedCfg = true)
    (h_bind : bindingFromShard H shard header.zodaRoot = .ok proof.zodaBinding)
    (h_height : header.height = proof.statement.height)
    (h_view : header.view = proof.statement.view)
    (h_digest : H.headerDigest header = proof.statement.headerDigest)
    (h_zoda : header.zodaRoot = proof.statement.zodaRoot)
    (h_hparent : header.parentHash = expectedParentHash)
    (h_pparent : proof.statement.parentHash = expectedParentHash)
    (h_prev : proof.statement.prevAppHash = expectedPrevAppHash)
    (h_hprev : header.appStateRoot = expectedPrevAppHash)
    (h_slot : proof.statement.slotTimeMs = expectedSlotTimeMs)
    (h_txc : proof.statement.txCount = header.txCount)
    (h_pqtxc : proof.statement.pqTxCount = expectedPqTxCount)
    (h_pqr : proof.statement.pqTxsRoot = expectedPqTxsRoot)
    (h_bvr0 : proof.statement.batchVisionRoot0 = expectedBatchVisionRoot0)
    (h_bvr1 : proof.statement.batchVisionRoot1 = expectedBatchVisionRoot1)
    (h_fees : proof.statement.totalFees = expectedTotalFees) :
    verifyAccidentalComputerFastPath H verifyShard expectedChainIdHash header shard expectedCfg proof
      expectedPrevAppHash expectedParentHash expectedSlotTimeMs expectedPqTxCount expectedPqTxsRoot
      expectedBatchVisionRoot0 expectedBatchVisionRoot1 expectedTotalFees
      .provisionalCommitment false true =
      .error .unsupportedPostStateMode := by
  unfold verifyAccidentalComputerFastPath
  simp [h_full, verifyAcPostStateMode, h_chain, h_len, ← h_zoda, h_shard, h_bind,
        h_height, h_view, h_digest, h_hparent, h_pparent, h_prev,
        h_hprev, h_slot, h_txc, h_pqtxc, h_pqr, h_bvr0, h_bvr1, h_fees]

/-- Distinct chain ID or height always yields distinct unified statement digests under injective hash. -/
theorem ac_statement_replay_resistance
    (hash : List Nat → Nat)
    (hinj : Function.Injective hash)
    (s1 s2 : AcUnifiedStatement)
    (hdiff : s1.chainIdHash ≠ s2.chainIdHash ∨ s1.height ≠ s2.height) :
    acStatementDigest hash s1 ≠ acStatementDigest hash s2 := by
  intro heq
  have h := (ac_unified_statement_digest_binds_batch_fields hash hinj s1 s2 heq).2.2.2.2.2
  cases h
  cases hdiff with
  | inl hc => exact hc rfl
  | inr hh => exact hh rfl

end PenumbraV2.AccidentalComputer

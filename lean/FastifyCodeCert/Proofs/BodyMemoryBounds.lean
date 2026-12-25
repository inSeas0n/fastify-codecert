/-
  FastifyCodeCert.Proofs.BodyMemoryBounds — Pillar P2 Universal Safety Proofs (FY03 & M1)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec
import FastifyCodeCert.Spec.BodyMemoryBounds

namespace FastifyCodeCert.Proofs.P2

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P2
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Strengthened invariant for `rawBody` over arbitrary sequences of tiny chunks (`chunkLen < 16384`). -/
def fcRawBodyInv (s : H3RawBodyState) : Prop :=
  s.pendingChunks < fcRawBodyMaxChunks ∧
  s.batchLength ≤ s.pendingChunks * (fcRawBodyMaxAvgChunkSize - 1) ∧
  (s.bodyLimit < s.receivedLength → s.bodyAccepted = false)

private theorem batch_lt_avg_mul_of_le (pend batch chunkLen : Nat)
    (hbatch : batch ≤ pend * (fcRawBodyMaxAvgChunkSize - 1))
    (htiny : chunkLen < fcRawBodyMaxAvgChunkSize) :
    batch + chunkLen < fcRawBodyMaxAvgChunkSize * (pend + 1) := by
  have hcle : chunkLen ≤ fcRawBodyMaxAvgChunkSize - 1 := Nat.le_pred_of_lt htiny
  have hsum : batch + chunkLen ≤ pend * (fcRawBodyMaxAvgChunkSize - 1) + (fcRawBodyMaxAvgChunkSize - 1) :=
    Nat.add_le_add hbatch hcle
  have hmul : pend * (fcRawBodyMaxAvgChunkSize - 1) + (fcRawBodyMaxAvgChunkSize - 1) =
      (pend + 1) * (fcRawBodyMaxAvgChunkSize - 1) := by
    rw [Nat.succ_mul]
  have hle1 : batch + chunkLen ≤ (pend + 1) * (fcRawBodyMaxAvgChunkSize - 1) := by
    rw [hmul] at hsum
    exact hsum
  have hpos : 0 < pend + 1 := Nat.succ_pos pend
  have hstrict : (pend + 1) * (fcRawBodyMaxAvgChunkSize - 1) < (pend + 1) * fcRawBodyMaxAvgChunkSize :=
    Nat.mul_lt_mul_of_pos_left (by decide : fcRawBodyMaxAvgChunkSize - 1 < fcRawBodyMaxAvgChunkSize) hpos
  have hcomm : (pend + 1) * fcRawBodyMaxAvgChunkSize = fcRawBodyMaxAvgChunkSize * (pend + 1) :=
    Nat.mul_comm (pend + 1) fcRawBodyMaxAvgChunkSize
  rw [hcomm] at hstrict
  exact Nat.lt_of_le_of_lt hle1 hstrict

private theorem batch_le_next (pend batch chunkLen : Nat)
    (hbatch : batch ≤ pend * (fcRawBodyMaxAvgChunkSize - 1))
    (htiny : chunkLen < fcRawBodyMaxAvgChunkSize) :
    batch + chunkLen ≤ (pend + 1) * (fcRawBodyMaxAvgChunkSize - 1) := by
  have hcle : chunkLen ≤ fcRawBodyMaxAvgChunkSize - 1 := Nat.le_pred_of_lt htiny
  have hsum : batch + chunkLen ≤ pend * (fcRawBodyMaxAvgChunkSize - 1) + (fcRawBodyMaxAvgChunkSize - 1) :=
    Nat.add_le_add hbatch hcle
  rw [Nat.succ_mul]
  exact hsum

/-- Core single-step preservation lemma: receiving any tiny chunk (`chunkLen < 16384`) preserves
    `pendingChunks < 256`, `batchLength ≤ pendingChunks * 16383`, and `bodyLimit < receivedLength → bodyAccepted = false`. -/
theorem fcRawBodyStepFnClean_preserves_inv (s : H3RawBodyState) (chunkLen : Nat)
    (hinv : fcRawBodyInv s) (htiny : chunkLen < fcRawBodyMaxAvgChunkSize) :
    fcRawBodyInv (fcRawBodyStepFnClean s chunkLen) := by
  rcases hinv with ⟨hpend, hbatch, hlim⟩
  dsimp only [fcRawBodyStepFnClean]
  cases hacc : s.bodyAccepted with
  | false =>
    exact ⟨hpend, hbatch, fun _ => hacc⟩
  | true =>
    cases hex : decide (s.bodyLimit < s.receivedLength + chunkLen) with
    | true =>
      exact ⟨hpend, hbatch, fun _ => rfl⟩
    | false =>
      have hnotEx : ¬ (s.bodyLimit < s.receivedLength + chunkLen) := of_decide_eq_false hex
      cases hcoal : decide (fcRawBodyMaxChunks ≤ s.pendingChunks + 1 ∧
                            s.batchLength + chunkLen < fcRawBodyMaxAvgChunkSize * (s.pendingChunks + 1)) with
      | true =>
        have hzeroLt : 0 < fcRawBodyMaxChunks := by decide
        exact ⟨hzeroLt, Nat.zero_le _, fun hgt => False.elim (hnotEx hgt)⟩
      | false =>
        have hnotCoal : ¬ (fcRawBodyMaxChunks ≤ s.pendingChunks + 1 ∧
                           s.batchLength + chunkLen < fcRawBodyMaxAvgChunkSize * (s.pendingChunks + 1)) :=
          of_decide_eq_false hcoal
        have havgLt : s.batchLength + chunkLen < fcRawBodyMaxAvgChunkSize * (s.pendingChunks + 1) :=
          batch_lt_avg_mul_of_le s.pendingChunks s.batchLength chunkLen hbatch htiny
        have hnotGe : ¬ (fcRawBodyMaxChunks ≤ s.pendingChunks + 1) :=
          fun hge => hnotCoal ⟨hge, havgLt⟩
        have hltNext : s.pendingChunks + 1 < fcRawBodyMaxChunks :=
          Nat.lt_of_not_le hnotGe
        exact ⟨hltNext,
               batch_le_next s.pendingChunks s.batchLength chunkLen hbatch htiny,
               fun hgt => False.elim (hnotEx hgt)⟩

private theorem fcRawBodyViol_false_of_inv (s : H3RawBodyState) (hinv : fcRawBodyInv s) :
    fcRawBodyViol s = false := by
  rcases hinv with ⟨hpend, _, hlim⟩
  dsimp only [fcRawBodyViol]
  have h1 : decide (fcRawBodyMaxChunks ≤ s.pendingChunks) = false :=
    decide_eq_false (Nat.not_le_of_gt hpend)
  rw [h1]
  cases hgt : decide (s.bodyLimit < s.receivedLength) with
  | false => rfl
  | true =>
    have hacc : s.bodyAccepted = false := hlim (of_decide_eq_true hgt)
    rw [hacc]
    rfl

/-- List-level predicate asserting all chunks in a stream are tiny (`< 16384` bytes). -/
def fcAllTinyChunks : List Nat → Prop
  | [] => True
  | c :: cs => c < fcRawBodyMaxAvgChunkSize ∧ fcAllTinyChunks cs

private theorem fcRunRawBodyCleanAux_preserves_inv (chunks : List Nat) :
    ∀ s, fcRawBodyInv s → fcAllTinyChunks chunks → fcRawBodyInv (fcRunRawBodyCleanAux s chunks) := by
  induction chunks with
  | nil =>
    intro s hinv _
    exact hinv
  | cons c cs ih =>
    intro s hinv hall
    exact ih (fcRawBodyStepFnClean s c)
      (fcRawBodyStepFnClean_preserves_inv s c hinv hall.1) hall.2

/-- FY03 Main Executable Theorem: Running `fcRunRawBodyClean` on ANY tiny-chunk stream satisfies
    Tier-1 `H3BodyChunkCoalesceSpec` (`pendingChunks < 256` and `bodyLimit < receivedLength → bodyAccepted = false`). -/
theorem h3_exec_clean_satisfies_spec (bodyLimit : Nat) (chunks : List Nat)
    (htiny : fcAllTinyChunks chunks) :
    let o := fcRunRawBodyClean bodyLimit chunks
    H3BodyChunkCoalesceSpec fcRawBodyMaxChunks o.bodyLimit o.pendingChunks o.receivedLength o.bodyAccepted := by
  have hzeroLt : 0 < fcRawBodyMaxChunks := by decide
  have hinit : fcRawBodyInv (fcRawBodyInitState bodyLimit) :=
    ⟨hzeroLt, Nat.zero_le _, fun h => False.elim (Nat.not_lt_zero bodyLimit h)⟩
  have hfin : fcRawBodyInv (fcRunRawBodyClean bodyLimit chunks) :=
    fcRunRawBodyCleanAux_preserves_inv chunks (fcRawBodyInitState bodyLimit) hinit htiny
  exact ⟨hfin.1, hfin.2.2⟩

/-- Monotonicity of `receivedLength` along `fcRawBodySysClean` consuming `ConstellationCore.Protocol.EpochMono`. -/
theorem h3_clean_received_epoch_mono (bodyLimit : Nat) :
    EpochMono (fcRawBodySysClean bodyLimit) (fun st => st.core.receivedLength) := by
  intro st st' hstep
  cases st with
  | mk s v =>
    cases st' with
    | mk s' v' =>
      rcases hstep with ⟨hraw, _⟩
      dsimp only at hraw ⊢
      cases hraw with
      | recvTinyChunk c htiny =>
        dsimp only [fcRawBodyStepFnClean]
        cases s.bodyAccepted with
        | false => exact Nat.le_refl s.receivedLength
        | true =>
          cases decide (s.bodyLimit < s.receivedLength + c) with
          | true => exact Nat.le_add_right s.receivedLength c
          | false =>
            cases decide (fcRawBodyMaxChunks ≤ s.pendingChunks + 1 ∧
                          s.batchLength + c < fcRawBodyMaxAvgChunkSize * (s.pendingChunks + 1)) with
            | true => exact Nat.le_add_right s.receivedLength c
            | false => exact Nat.le_add_right s.receivedLength c

/-- Operational `ConstellationCore.Protocol.TransSys` safety proof for `fcRawBodySysClean`. -/
def fcRawBodyStrongObsInv (st : ObsState H3RawBodyState) : Prop :=
  st.violated = false ∧ fcRawBodyInv st.core

private theorem h3_clean_strong_obs_all (bodyLimit : Nat) :
    ∀ st, Reachable (fcRawBodySysClean bodyLimit) st → fcRawBodyStrongObsInv st := by
  refine inv_holds_all_reachable (fcRawBodySysClean bodyLimit) fcRawBodyStrongObsInv ⟨?_, ?_⟩
  · intro st hst
    have hzeroLt : 0 < fcRawBodyMaxChunks := by decide
    have hinv : fcRawBodyInv st.core := by
      rw [hst.1]
      exact ⟨hzeroLt, Nat.zero_le _, fun h => False.elim (Nat.not_lt_zero bodyLimit h)⟩
    have hv : st.violated = false := by
      rw [hst.2]
      exact fcRawBodyViol_false_of_inv st.core hinv
    exact ⟨hv, hinv⟩
  · intro st st' hinv hstep
    cases st with
    | mk s v =>
      cases st' with
      | mk s' v' =>
        rcases hinv with ⟨hv0, hcoreInv⟩
        rcases hstep with ⟨hraw, hvStep⟩
        dsimp only at hv0 hcoreInv hraw hvStep
        cases hraw with
        | recvTinyChunk c htiny =>
          have hnextInv : fcRawBodyInv (fcRawBodyStepFnClean s c) :=
            fcRawBodyStepFnClean_preserves_inv s c hcoreInv htiny
          have hvNext : fcRawBodyViol (fcRawBodyStepFnClean s c) = false :=
            fcRawBodyViol_false_of_inv (fcRawBodyStepFnClean s c) hnextInv
          refine ⟨?_, hnextInv⟩
          show v' = false
          rw [hvStep, hv0, hvNext]
          rfl

theorem h3_clean_obs_safe (bodyLimit : Nat) :
    ∀ st, Reachable (fcRawBodySysClean bodyLimit) st → noViolation st := fun st hr =>
  (h3_clean_strong_obs_all bodyLimit st hr).1

theorem h3_clean_reachable_satisfies_spec (bodyLimit : Nat) :
    ∀ st, Reachable (fcRawBodySysClean bodyLimit) st →
      H3BodyChunkCoalesceSpec fcRawBodyMaxChunks st.core.bodyLimit
        st.core.pendingChunks st.core.receivedLength st.core.bodyAccepted := by
  intro st hr
  have hinv := (h3_clean_strong_obs_all bodyLimit st hr).2
  exact ⟨hinv.1, hinv.2.2⟩

/-- Exact algebraic characterization of `fcRunRawBodyCleanAux` over `n` 1-byte chunks before
    coalescing (`pending + n < 256` and `received + n ≤ limit`): avoids deep unary kernel unfolding. -/
theorem fcRunRawBodyCleanAux_repeat1_pre_coalesce (n : Nat) :
    ∀ (s : H3RawBodyState),
      s.bodyAccepted = true →
      s.receivedLength + n ≤ s.bodyLimit →
      s.pendingChunks + n < fcRawBodyMaxChunks →
      fcRunRawBodyCleanAux s (fcRepeatChunk n 1) =
        { bodyLimit := s.bodyLimit
          receivedLength := s.receivedLength + n
          pendingChunks := s.pendingChunks + n
          batchLength := s.batchLength + n
          mergedChunks := s.mergedChunks
          bodyAccepted := true } := by
  induction n with
  | zero =>
    intro s hacc _ _
    cases s with
    | mk lim rec pend bat mrg acc =>
      dsimp only at hacc
      rw [hacc]
      rfl
  | succ k ih =>
    intro s hacc hlim hpend
    have hstepLim : ¬ (s.bodyLimit < s.receivedLength + 1) := by
      have hle : s.receivedLength + 1 ≤ s.bodyLimit :=
        Nat.le_trans (Nat.add_le_add_left (Nat.succ_le_succ (Nat.zero_le k)) s.receivedLength) hlim
      exact Nat.not_lt_of_ge hle
    have hstepPendLt : s.pendingChunks + 1 < fcRawBodyMaxChunks :=
      Nat.lt_of_le_of_lt
        (Nat.add_le_add_left (Nat.succ_le_succ (Nat.zero_le k)) s.pendingChunks) hpend
    have hstepNoCoal : ¬ (fcRawBodyMaxChunks ≤ s.pendingChunks + 1 ∧
        s.batchLength + 1 < fcRawBodyMaxAvgChunkSize * (s.pendingChunks + 1)) :=
      fun h => Nat.not_le_of_gt hstepPendLt h.1
    have hstepEq : fcRawBodyStepFnClean s 1 =
        { bodyLimit := s.bodyLimit
          receivedLength := s.receivedLength + 1
          pendingChunks := s.pendingChunks + 1
          batchLength := s.batchLength + 1
          mergedChunks := s.mergedChunks
          bodyAccepted := true } := by
      dsimp only [fcRawBodyStepFnClean]
      rw [hacc, decide_eq_false hstepLim, decide_eq_false hstepNoCoal]
    have hsuccR : (s.receivedLength + 1) + k = s.receivedLength + (k + 1) := by
      rw [Nat.add_assoc, Nat.add_comm 1 k]
    have hsuccP : (s.pendingChunks + 1) + k = s.pendingChunks + (k + 1) := by
      rw [Nat.add_assoc, Nat.add_comm 1 k]
    have hsuccB : (s.batchLength + 1) + k = s.batchLength + (k + 1) := by
      rw [Nat.add_assoc, Nat.add_comm 1 k]
    show fcRunRawBodyCleanAux (fcRawBodyStepFnClean s 1) (fcRepeatChunk k 1) = _
    rw [hstepEq]
    rw [ih _ rfl (by rw [hsuccR]; exact hlim) (by rw [hsuccP]; exact hpend)]
    rw [hsuccR, hsuccP, hsuccB]

/-- Exact algebraic characterization of `fcRunRawBodyBuggyH3Aux` over `n` 1-byte chunks within
    `bodyLimit`: proves `pendingChunks` grows linearly to `pendingChunks + n` without coalescing. -/
theorem fcRunRawBodyBuggyH3Aux_repeat1 (n : Nat) :
    ∀ (s : H3RawBodyState),
      s.bodyAccepted = true →
      s.receivedLength + n ≤ s.bodyLimit →
      fcRunRawBodyBuggyH3Aux s (fcRepeatChunk n 1) =
        { bodyLimit := s.bodyLimit
          receivedLength := s.receivedLength + n
          pendingChunks := s.pendingChunks + n
          batchLength := s.batchLength + n
          mergedChunks := s.mergedChunks
          bodyAccepted := true } := by
  induction n with
  | zero =>
    intro s hacc _
    cases s with
    | mk lim rec pend bat mrg acc =>
      dsimp only at hacc
      rw [hacc]
      rfl
  | succ k ih =>
    intro s hacc hlim
    have hstepLim : ¬ (s.bodyLimit < s.receivedLength + 1) := by
      have hle : s.receivedLength + 1 ≤ s.bodyLimit :=
        Nat.le_trans (Nat.add_le_add_left (Nat.succ_le_succ (Nat.zero_le k)) s.receivedLength) hlim
      exact Nat.not_lt_of_ge hle
    have hstepEq : fcRawBodyStepFnBuggyH3 s 1 =
        { bodyLimit := s.bodyLimit
          receivedLength := s.receivedLength + 1
          pendingChunks := s.pendingChunks + 1
          batchLength := s.batchLength + 1
          mergedChunks := s.mergedChunks
          bodyAccepted := true } := by
      dsimp only [fcRawBodyStepFnBuggyH3]
      rw [hacc, decide_eq_false hstepLim]
    have hsuccR : (s.receivedLength + 1) + k = s.receivedLength + (k + 1) := by
      rw [Nat.add_assoc, Nat.add_comm 1 k]
    have hsuccP : (s.pendingChunks + 1) + k = s.pendingChunks + (k + 1) := by
      rw [Nat.add_assoc, Nat.add_comm 1 k]
    have hsuccB : (s.batchLength + 1) + k = s.batchLength + (k + 1) := by
      rw [Nat.add_assoc, Nat.add_comm 1 k]
    show fcRunRawBodyBuggyH3Aux (fcRawBodyStepFnBuggyH3 s 1) (fcRepeatChunk k 1) = _
    rw [hstepEq]
    rw [ih _ rfl (by rw [hsuccR]; exact hlim)]
    rw [hsuccR, hsuccP, hsuccB]

theorem fcRunRawBodyCleanAux_append (xs ys : List Nat) :
    ∀ s, fcRunRawBodyCleanAux s (xs ++ ys) =
      fcRunRawBodyCleanAux (fcRunRawBodyCleanAux s xs) ys := by
  induction xs with
  | nil => intro s; rfl
  | cons x tl ih => intro s; exact ih (fcRawBodyStepFnClean s x)

theorem fcRepeatChunk_add (a b sz : Nat) :
    fcRepeatChunk (a + b) sz = fcRepeatChunk a sz ++ fcRepeatChunk b sz := by
  induction a with
  | zero =>
    show fcRepeatChunk (0 + b) sz = fcRepeatChunk b sz
    rw [Nat.zero_add]
  | succ k ih =>
    have h : (k + 1) + b = (k + b) + 1 := Nat.succ_add k b
    rw [h]
    show sz :: fcRepeatChunk (k + b) sz = sz :: (fcRepeatChunk k sz ++ fcRepeatChunk b sz)
    rw [ih]

/-- Coalescing trigger boundary check: 256 1-byte chunks coalesce into 1 merged chunk with 0 pending. -/
theorem h3_clean_256_one_byte_chunks_coalesced :
    let o := fcRunRawBodyClean 1024 (fcRepeatChunk 256 1)
    o.pendingChunks = 0 ∧ o.mergedChunks = 1 ∧ o.receivedLength = 256 ∧ o.bodyAccepted = true := by
  have h256 : fcRepeatChunk 256 1 = fcRepeatChunk 255 1 ++ fcRepeatChunk 1 1 :=
    fcRepeatChunk_add 255 1 1
  have hpre : fcRunRawBodyCleanAux (fcRawBodyInitState 1024) (fcRepeatChunk 255 1) =
      { bodyLimit := 1024, receivedLength := 255, pendingChunks := 255,
        batchLength := 255, mergedChunks := 0, bodyAccepted := true } :=
    fcRunRawBodyCleanAux_repeat1_pre_coalesce 255 (fcRawBodyInitState 1024) rfl (by decide) (by decide)
  have hall : fcRunRawBodyClean 1024 (fcRepeatChunk 256 1) =
      { bodyLimit := 1024, receivedLength := 256, pendingChunks := 0,
        batchLength := 0, mergedChunks := 1, bodyAccepted := true } := by
    dsimp only [fcRunRawBodyClean]
    rw [h256, fcRunRawBodyCleanAux_append, hpre]
    rfl
  rw [hall]
  exact ⟨rfl, rfl, rfl, rfl⟩

/-- `bodyLimit` rejection boundary check: 65 bytes against limit 64 is rejected. -/
theorem m1_clean_rejects_oversized_chunked_body :
    (fcRunRawBodyClean 64 [32, 33]).bodyAccepted = false :=
  rfl

end FastifyCodeCert.Proofs.P2

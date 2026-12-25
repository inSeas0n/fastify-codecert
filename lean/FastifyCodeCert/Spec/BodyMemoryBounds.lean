/-
  FastifyCodeCert.Spec.BodyMemoryBounds — Pillar P2 Tier-2 Models (H3 & M1)
  Models `lib/content-type-parser.js` `rawBody()`:
  - H3 (`CVE-2026-135218` / `GHSA-5jx6-q7gq-p2vm`, commit `3f090ce5e9c0`):
    `RAW_BODY_MAX_CHUNKS = 256`, `RAW_BODY_MAX_AVG_CHUNK_SIZE = 16384` coalescing tiny chunks
    into `mergedChunks` so uncoalesced buffer count stays strictly `< 256`.
  - M1 (Structural Mutant): disables `receivedLength > limit` check inside `onData` for
    chunked streams without `Content-Length`.
  Consumes `ConstellationCore.Protocol` (`TransSys`, `Reachable`, `EpochMono`) and
  `ConstellationCore.BugCert.obsSys` with symmetric violation observers.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec

namespace FastifyCodeCert.Spec.P2

open FastifyCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Exact upstream constants from `third_party/fastify/lib/content-type-parser.js`. -/
def fcRawBodyMaxChunks : Nat := 256
def fcRawBodyMaxAvgChunkSize : Nat := 16384

structure H3RawBodyState where
  bodyLimit : Nat
  receivedLength : Nat
  pendingChunks : Nat
  batchLength : Nat
  mergedChunks : Nat
  bodyAccepted : Bool
  deriving DecidableEq, Repr

/-- Clean single-chunk transition matching `rawBody` `onData` in `lib/content-type-parser.js`. -/
def fcRawBodyStepFnClean (st : H3RawBodyState) (chunkLen : Nat) : H3RawBodyState :=
  match st.bodyAccepted with
  | false => st
  | true =>
      let recv' := st.receivedLength + chunkLen
      match decide (st.bodyLimit < recv') with
      | true =>
          { st with receivedLength := recv', bodyAccepted := false }
      | false =>
          let pend' := st.pendingChunks + 1
          let batch' := st.batchLength + chunkLen
          match decide (fcRawBodyMaxChunks ≤ pend' ∧ batch' < fcRawBodyMaxAvgChunkSize * pend') with
          | true =>
              { bodyLimit := st.bodyLimit
                receivedLength := recv'
                pendingChunks := 0
                batchLength := 0
                mergedChunks := st.mergedChunks + 1
                bodyAccepted := true }
          | false =>
              { bodyLimit := st.bodyLimit
                receivedLength := recv'
                pendingChunks := pend'
                batchLength := batch'
                mergedChunks := st.mergedChunks
                bodyAccepted := true }

/-- Reverted pre-`v5.12.9` `rawBody` (`CVE-2026-135218`): omits chunk coalescing, retaining
    every incoming chunk buffer in `chunks[]` regardless of how many tiny chunks arrive. -/
def fcRawBodyStepFnBuggyH3 (st : H3RawBodyState) (chunkLen : Nat) : H3RawBodyState :=
  match st.bodyAccepted with
  | false => st
  | true =>
      let recv' := st.receivedLength + chunkLen
      match decide (st.bodyLimit < recv') with
      | true =>
          { st with receivedLength := recv', bodyAccepted := false }
      | false =>
          { bodyLimit := st.bodyLimit
            receivedLength := recv'
            pendingChunks := st.pendingChunks + 1
            batchLength := st.batchLength + chunkLen
            mergedChunks := st.mergedChunks
            bodyAccepted := true }

/-- Structural Mutant M1: omits `receivedLength > limit` check on streaming chunks without
    `Content-Length`, allowing an oversized body to remain accepted. -/
def fcRawBodyStepFnBuggyM1 (st : H3RawBodyState) (chunkLen : Nat) : H3RawBodyState :=
  match st.bodyAccepted with
  | false => st
  | true =>
      let recv' := st.receivedLength + chunkLen
      let pend' := st.pendingChunks + 1
      let batch' := st.batchLength + chunkLen
      match decide (fcRawBodyMaxChunks ≤ pend' ∧ batch' < fcRawBodyMaxAvgChunkSize * pend') with
      | true =>
          { bodyLimit := st.bodyLimit
            receivedLength := recv'
            pendingChunks := 0
            batchLength := 0
            mergedChunks := st.mergedChunks + 1
            bodyAccepted := true }
      | false =>
          { bodyLimit := st.bodyLimit
            receivedLength := recv'
            pendingChunks := pend'
            batchLength := batch'
            mergedChunks := st.mergedChunks
            bodyAccepted := true }

def fcRawBodyInitState (bodyLimit : Nat) : H3RawBodyState :=
  { bodyLimit := bodyLimit, receivedLength := 0, pendingChunks := 0,
    batchLength := 0, mergedChunks := 0, bodyAccepted := true }

def fcRunRawBodyCleanAux (st : H3RawBodyState) : List Nat → H3RawBodyState
  | [] => st
  | c :: cs => fcRunRawBodyCleanAux (fcRawBodyStepFnClean st c) cs

def fcRunRawBodyBuggyH3Aux (st : H3RawBodyState) : List Nat → H3RawBodyState
  | [] => st
  | c :: cs => fcRunRawBodyBuggyH3Aux (fcRawBodyStepFnBuggyH3 st c) cs

def fcRunRawBodyBuggyM1Aux (st : H3RawBodyState) : List Nat → H3RawBodyState
  | [] => st
  | c :: cs => fcRunRawBodyBuggyM1Aux (fcRawBodyStepFnBuggyM1 st c) cs

def fcRunRawBodyClean (bodyLimit : Nat) (chunks : List Nat) : H3RawBodyState :=
  fcRunRawBodyCleanAux (fcRawBodyInitState bodyLimit) chunks

def fcRunRawBodyBuggyH3 (bodyLimit : Nat) (chunks : List Nat) : H3RawBodyState :=
  fcRunRawBodyBuggyH3Aux (fcRawBodyInitState bodyLimit) chunks

def fcRunRawBodyBuggyM1 (bodyLimit : Nat) (chunks : List Nat) : H3RawBodyState :=
  fcRunRawBodyBuggyM1Aux (fcRawBodyInitState bodyLimit) chunks

/-- Shared symmetric violation observer for H3 & M1: flags either uncoalesced chunk pile-up
    (`pendingChunks ≥ 256`) or accepting a body whose received length exceeds `bodyLimit`. -/
def fcRawBodyViol (s : H3RawBodyState) : Bool :=
  decide (fcRawBodyMaxChunks ≤ s.pendingChunks) ||
  (decide (s.bodyLimit < s.receivedLength) && s.bodyAccepted)

def fcRawBodyInit (bodyLimit : Nat) (s : H3RawBodyState) : Prop :=
  s = fcRawBodyInitState bodyLimit

/-- Operational tiny-chunk transition relation (`chunkLen < 16384`) for clean `v5.12.10`. -/
inductive fcRawBodyStepClean : H3RawBodyState → H3RawBodyState → Prop where
  | recvTinyChunk (s : H3RawBodyState) (chunkLen : Nat)
      (htiny : chunkLen < fcRawBodyMaxAvgChunkSize) :
      fcRawBodyStepClean s (fcRawBodyStepFnClean s chunkLen)

inductive fcRawBodyStepBuggyH3 : H3RawBodyState → H3RawBodyState → Prop where
  | recvTinyChunk (s : H3RawBodyState) (chunkLen : Nat)
      (htiny : chunkLen < fcRawBodyMaxAvgChunkSize) :
      fcRawBodyStepBuggyH3 s (fcRawBodyStepFnBuggyH3 s chunkLen)

inductive fcRawBodyStepBuggyM1 : H3RawBodyState → H3RawBodyState → Prop where
  | recvTinyChunk (s : H3RawBodyState) (chunkLen : Nat)
      (htiny : chunkLen < fcRawBodyMaxAvgChunkSize) :
      fcRawBodyStepBuggyM1 s (fcRawBodyStepFnBuggyM1 s chunkLen)

def fcRawBodySysClean (bodyLimit : Nat) : TransSys (ObsState H3RawBodyState) :=
  obsSys (fcRawBodyInit bodyLimit) fcRawBodyStepClean fcRawBodyViol

def fcRawBodySysBuggyH3 (bodyLimit : Nat) : TransSys (ObsState H3RawBodyState) :=
  obsSys (fcRawBodyInit bodyLimit) fcRawBodyStepBuggyH3 fcRawBodyViol

def fcRawBodySysBuggyM1 (bodyLimit : Nat) : TransSys (ObsState H3RawBodyState) :=
  obsSys (fcRawBodyInit bodyLimit) fcRawBodyStepBuggyM1 fcRawBodyViol

/-- Helper generating `n` copies of chunk size `sz` for concrete golden vectors & witnesses. -/
def fcRepeatChunk : Nat → Nat → List Nat
  | 0, _ => []
  | n + 1, sz => sz :: fcRepeatChunk n sz

end FastifyCodeCert.Spec.P2

/-
  FastifyCodeCert.Spec.TimeoutTrailerGuard — Pillar P4 Tier-2 Models (H7 & H8)
  Models:
  - H7 (`CVE-2026-147697` / `GHSA-fqjj-x8w6-f5vq` + `CVE-2026-120216` / `GHSA-3qgw-9275-xf8w`,
    commits `c2d5c8d30a89` + `15fbadfcd96b`, `lib/route.js`, `lib/hooks.js`, `lib/reply.js`,
    `lib/wrap-thenable.js`, `lib/error-handler.js`, `lib/discard-payload.js`):
    `handlerTimeout` ownership token (`kTimeoutTimer = null`), `headersSent` stream abort,
    `kReplyIsRunningOnErrorHook` yield, and stale `onSend`/thenable payload discard.
  - H8 (`CVE-2026-92081` / `GHSA-4mh8-r7rc-xpvc` + `CVE-2026-107832` / `GHSA-389g-gv7q-r4x8`,
    commits `ad06a4c3fe8a` + `3241fbd2f10a`, `lib/reply.js`, `lib/validation.js`):
    omitting forbidden `Transfer-Encoding: chunked` on HTTP/2 trailers, and context-sensitive
    `insidePropertyNames` lowercasing of `enum`/`const` inside `propertyNames` only.
  Consumes `ConstellationCore.Protocol`, `ConstellationCore.BugCert.obsSys`, and
  `ConstellationCore.CryptoPrim`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec
import FastifyCodeCert.Spec.HeaderSchemaNormalization

namespace FastifyCodeCert.Spec.P4

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-! ### H7: `handlerTimeout` Pending Hooks & Streaming Response Safety -/

structure H7TimeoutInput where
  timeoutFired : Bool
  headersSent : Bool
  runningOnError : Bool
  staleOnSendCompletes : Bool
  lateHandlerSend : Bool
  deriving DecidableEq, Repr

structure H7TimeoutOutput where
  timeoutFired : Bool
  headersSent : Bool
  streamAborted : Bool
  uncaughtCrash : Bool
  stalePayloadWritten : Bool
  stalePayloadDiscarded : Bool
  deriving DecidableEq, Repr

/-- Clean `v5.12.10` `handlerTimeout` lifecycle model: computes explicit guard & ownership-token
    flags (`abortStream`, `yieldToOnError`, `staleTokenValid`) so crash/corruption formulas
    vanish algebraically rather than being hardcoded. -/
def fcEvalH7Clean (inp : H7TimeoutInput) : H7TimeoutOutput :=
  let abortStream := inp.timeoutFired && inp.headersSent
  let yieldToOnError := inp.timeoutFired && (!inp.headersSent) && inp.runningOnError
  let ownerTaken := inp.timeoutFired && (!inp.headersSent)
  let staleTokenValid := !ownerTaken
  let crashHeaders := inp.timeoutFired && inp.headersSent && (!abortStream)
  let crashOnErr := inp.timeoutFired && (!inp.headersSent) && inp.runningOnError && (!yieldToOnError)
  let crashLate := inp.timeoutFired && (!inp.headersSent) && inp.lateHandlerSend && staleTokenValid
  let staleWrite := inp.timeoutFired && (!inp.headersSent) && inp.staleOnSendCompletes && staleTokenValid
  let discarded := inp.timeoutFired && (!inp.headersSent) &&
                   (inp.staleOnSendCompletes || inp.lateHandlerSend) && (!staleTokenValid)
  { timeoutFired := inp.timeoutFired
    headersSent := inp.headersSent
    streamAborted := abortStream
    uncaughtCrash := crashHeaders || crashOnErr || crashLate
    stalePayloadWritten := staleWrite
    stalePayloadDiscarded := discarded }

/-- Reverted pre-`v5.12.8`/`v5.12.9` `handlerTimeout` (`CVE-2026-120216` + `CVE-2026-147697`):
    same crash/write equations as `fcEvalH7Clean`, but with `abortStream := false`,
    `yieldToOnError := false`, and `staleTokenValid := true` (no `kTimeoutTimer` ownership check). -/
def fcEvalH7Buggy (inp : H7TimeoutInput) : H7TimeoutOutput :=
  let abortStream := false
  let yieldToOnError := false
  let staleTokenValid := true
  let crashHeaders := inp.timeoutFired && inp.headersSent && (!abortStream)
  let crashOnErr := inp.timeoutFired && (!inp.headersSent) && inp.runningOnError && (!yieldToOnError)
  let crashLate := inp.timeoutFired && (!inp.headersSent) && inp.lateHandlerSend && staleTokenValid
  let staleWrite := inp.timeoutFired && (!inp.headersSent) && inp.staleOnSendCompletes && staleTokenValid
  let discarded := inp.timeoutFired && (!inp.headersSent) &&
                   (inp.staleOnSendCompletes || inp.lateHandlerSend) && (!staleTokenValid)
  { timeoutFired := inp.timeoutFired
    headersSent := inp.headersSent
    streamAborted := abortStream
    uncaughtCrash := crashHeaders || crashOnErr || crashLate
    stalePayloadWritten := staleWrite
    stalePayloadDiscarded := discarded }

/-- Operational `handlerTimeout` state for `ConstellationCore.BugCert.obsSys`, tracking
    `kTimeoutTimer` ownership (`timerTokenValid`) and discarded stale callbacks. -/
structure H7State where
  timerActive : Bool
  timerTokenValid : Bool
  timeoutOwned : Bool
  headersSent : Bool
  runningOnError : Bool
  streamAborted : Bool
  uncaughtCrash : Bool
  stalePayloadWritten : Bool
  discardedCount : Nat
  deriving DecidableEq, Repr

/-- Shared symmetric violation observer for H7: flags any uncaught crash, any stale hook payload
    written after timeout takeover, or a timed-out streaming response that failed to abort. -/
def fcH7Viol (s : H7State) : Bool :=
  s.uncaughtCrash || s.stalePayloadWritten ||
  (s.timeoutOwned && s.headersSent && (!s.streamAborted))

def fcH7Init (headersSent runningOnError : Bool) (s : H7State) : Prop :=
  s = { timerActive := true, timerTokenValid := true, timeoutOwned := false,
        headersSent := headersSent, runningOnError := runningOnError, streamAborted := false,
        uncaughtCrash := false, stalePayloadWritten := false, discardedCount := 0 }

/-- Clean `v5.12.10` operational step relation. Crucially INCLUDES the three shared dangerous
    transitions (`writeAfterHeadersCrash`, `sendInsideOnErrorCrash`, `staleOnSendWrites`),
    which `h7_clean_obs_safe` proves UNREACHABLE via the `kTimeoutTimer` ownership invariant. -/
inductive fcH7StepClean : H7State → H7State → Prop where
  | fireOnStreaming (s : H7State) (hact : s.timerActive = true) (hhs : s.headersSent = true) :
      fcH7StepClean s { s with timerActive := false, timerTokenValid := false,
                               timeoutOwned := true, streamAborted := true }
  | fireDuringOnError (s : H7State) (hact : s.timerActive = true)
      (hhs : s.headersSent = false) (hoe : s.runningOnError = true) :
      fcH7StepClean s { s with timerActive := false, timerTokenValid := false }
  | fireTakeOver (s : H7State) (hact : s.timerActive = true)
      (hhs : s.headersSent = false) (hoe : s.runningOnError = false) :
      fcH7StepClean s { s with timerActive := false, timerTokenValid := false,
                               timeoutOwned := true, runningOnError := true }
  | staleOnSendDiscarded (s : H7State) (htown : s.timeoutOwned = true)
      (htok : s.timerTokenValid = false) :
      fcH7StepClean s { s with discardedCount := s.discardedCount + 1 }
  | lateHandlerSendDiscarded (s : H7State) (htown : s.timeoutOwned = true)
      (htok : s.timerTokenValid = false) :
      fcH7StepClean s { s with discardedCount := s.discardedCount + 1 }
  | writeAfterHeadersCrash (s : H7State) (htown : s.timeoutOwned = true)
      (hhs : s.headersSent = true) (hnoab : s.streamAborted = false) :
      fcH7StepClean s { s with uncaughtCrash := true }
  | sendInsideOnErrorCrash (s : H7State) (hact : s.timerActive = true)
      (hhs : s.headersSent = false) (hoe : s.runningOnError = true)
      (htown : s.timeoutOwned = true) :
      fcH7StepClean s { s with uncaughtCrash := true }
  | staleOnSendWrites (s : H7State) (htown : s.timeoutOwned = true)
      (htok : s.timerTokenValid = true) :
      fcH7StepClean s { s with stalePayloadWritten := true }

/-- Reverted pre-`v5.12.8`/`v5.12.9` step relation sharing the exact dangerous transitions
    (`writeAfterHeadersCrash`, `staleOnSendWrites`), now reachable because the guards are omitted. -/
inductive fcH7StepBuggy : H7State → H7State → Prop where
  | fireOnStreamingBuggy (s : H7State) (hact : s.timerActive = true) (hhs : s.headersSent = true) :
      fcH7StepBuggy s { s with timerActive := false, timeoutOwned := true, streamAborted := false }
  | fireDuringOnErrorCrash (s : H7State) (hact : s.timerActive = true)
      (hhs : s.headersSent = false) (hoe : s.runningOnError = true) :
      fcH7StepBuggy s { s with timerActive := false, timeoutOwned := true, uncaughtCrash := true }
  | fireTakeOverBuggy (s : H7State) (hact : s.timerActive = true)
      (hhs : s.headersSent = false) (hoe : s.runningOnError = false) :
      fcH7StepBuggy s { s with timerActive := false, timeoutOwned := true, runningOnError := true }
  | writeAfterHeadersCrash (s : H7State) (htown : s.timeoutOwned = true)
      (hhs : s.headersSent = true) (hnoab : s.streamAborted = false) :
      fcH7StepBuggy s { s with uncaughtCrash := true }
  | staleOnSendWrites (s : H7State) (htown : s.timeoutOwned = true)
      (htok : s.timerTokenValid = true) :
      fcH7StepBuggy s { s with stalePayloadWritten := true }

def fcH7SysClean (headersSent runningOnError : Bool) : TransSys (ObsState H7State) :=
  obsSys (fcH7Init headersSent runningOnError) fcH7StepClean fcH7Viol

def fcH7SysBuggy (headersSent runningOnError : Bool) : TransSys (ObsState H7State) :=
  obsSys (fcH7Init headersSent runningOnError) fcH7StepBuggy fcH7Viol

/-! ### H8: HTTP/2 Trailer Framing & `propertyNames` Context-Sensitive Normalization -/

/-- Context-aware `propertyNames` schema model distinguishing header-name `enum`/`const`
    (inside `propertyNames`, MUST be lowercased) from header-value `enum`/`const` (outside
    `propertyNames`, MUST preserve case). -/
structure PropNamesSchema where
  propNameEnums : List (List Nat)
  propNameConst : Option (List Nat)
  valueEnums : List (List Nat)
  deriving DecidableEq, Repr

def fcLowerOptName : Option (List Nat) → Option (List Nat)
  | none => none
  | some s => some (fcToLowerBytes s)

def fcOptNameLower : Option (List Nat) → Bool
  | none => true
  | some s => fcAllBytesLower s

def fcNatListEq : List Nat → List Nat → Bool
  | [], [] => true
  | _ :: _, [] => false
  | [], _ :: _ => false
  | a :: as, b :: bs => decide (a = b) && fcNatListEq as bs

def fcNameListEq : List (List Nat) → List (List Nat) → Bool
  | [], [] => true
  | _ :: _, [] => false
  | [], _ :: _ => false
  | x :: xs, y :: ys => fcNatListEq x y && fcNameListEq xs ys

/-- Clean `v5.12.10` `lowerCaseHeadersSchema(schema, insidePropertyNames)`: lowercases
    `propNameEnums` and `propNameConst`, leaving `valueEnums` verbatim. -/
def fcNormalizePropNamesClean (s : PropNamesSchema) : PropNamesSchema :=
  { propNameEnums := fcLowerNameList s.propNameEnums
    propNameConst := fcLowerOptName s.propNameConst
    valueEnums := s.valueEnums }

/-- Reverted pre-`v5.12.6` (`CVE-2026-107832`): leaves `propertyNames` `enum`/`const`
    un-lowercased. -/
def fcNormalizePropNamesBuggy (s : PropNamesSchema) : PropNamesSchema := s

structure H8Input where
  isHttp2 : Bool
  hasTrailers : Bool
  propSchema : PropNamesSchema
  forbiddenHeaderSent : Bool
  deriving DecidableEq, Repr

structure H8Output where
  isHttp2 : Bool
  hasTrailers : Bool
  transferEncodingSet : Bool
  h2Crash : Bool
  propNamesLowercased : Bool
  valueCasePreserved : Bool
  forbiddenHeaderSent : Bool
  requestAccepted : Bool
  deriving DecidableEq, Repr

def fcEvalH8Clean (inp : H8Input) : H8Output :=
  let teSet := inp.hasTrailers && (!inp.isHttp2)
  let h2Crash := inp.isHttp2 && teSet
  let norm := fcNormalizePropNamesClean inp.propSchema
  let pnLower := fcAllNamesLower norm.propNameEnums && fcOptNameLower norm.propNameConst
  let valPres := fcNameListEq norm.valueEnums inp.propSchema.valueEnums
  let accepted := !(inp.forbiddenHeaderSent && pnLower)
  { isHttp2 := inp.isHttp2
    hasTrailers := inp.hasTrailers
    transferEncodingSet := teSet
    h2Crash := h2Crash
    propNamesLowercased := pnLower
    valueCasePreserved := valPres
    forbiddenHeaderSent := inp.forbiddenHeaderSent
    requestAccepted := accepted }

/-- Reverted pre-`v5.12.5`/`v5.12.6` (`CVE-2026-92081` + `CVE-2026-107832`): unconditionally
    sets `Transfer-Encoding: chunked` on HTTP/2 trailers (causing `ERR_HTTP2_INVALID_CONNECTION_HEADERS`)
    AND skips lowercasing `propertyNames` `enum`/`const`. -/
def fcEvalH8Buggy (inp : H8Input) : H8Output :=
  let teSet := inp.hasTrailers
  let h2Crash := inp.isHttp2 && teSet
  let norm := fcNormalizePropNamesBuggy inp.propSchema
  let pnLower := fcAllNamesLower norm.propNameEnums && fcOptNameLower norm.propNameConst
  let valPres := fcNameListEq norm.valueEnums inp.propSchema.valueEnums
  let accepted := !(inp.forbiddenHeaderSent && pnLower)
  { isHttp2 := inp.isHttp2
    hasTrailers := inp.hasTrailers
    transferEncodingSet := teSet
    h2Crash := h2Crash
    propNamesLowercased := pnLower
    valueCasePreserved := valPres
    forbiddenHeaderSent := inp.forbiddenHeaderSent
    requestAccepted := accepted }

end FastifyCodeCert.Spec.P4

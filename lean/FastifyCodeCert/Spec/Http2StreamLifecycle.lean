/-
  FastifyCodeCert.Spec.Http2StreamLifecycle — Pillar P1 Tier-2 Models (H1 & H2)
  Models `lib/reply.js`:
  - H1 (`CVE-2026-154395` / `GHSA-7qrp-hgc9-5878`, commit `dec78fcf7be6`):
    `isHttp2ResponseClosed` + `releaseStreamPayload` / `reader.cancel` in `sendStream` & `sendWebStream`.
  - H2 (`CVE-2026-133326` / `GHSA-xf8g-mcp2-r5vm`, commit `e9852106aae3`):
    `Reply.prototype.then` guarding `fulfilled()` with `else if (this.sent)` on `eos(this.raw)`.
  Consumes `ConstellationCore.Protocol` and `ConstellationCore.BugCert.obsSys` with symmetric
  violation observers shared identically by clean and reverted transition systems.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec

namespace FastifyCodeCert.Spec.P1

open FastifyCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-! ### H1: HTTP/2 Stream Reset (`RST_STREAM`) Payload Release (`lib/reply.js`) -/

structure H1StreamInput where
  kind : StreamPayloadKind
  isHttp2 : Bool
  streamClosed : Bool
  hasDestroy : Bool
  deriving DecidableEq, Repr

structure H1StreamOutput where
  kind : StreamPayloadKind
  isHttp2 : Bool
  streamClosed : Bool
  payloadReleased : Bool
  pipedOrRead : Bool
  leakedStreams : Nat
  deriving DecidableEq, Repr

/-- Clean `v5.12.10` `isHttp2ResponseClosed(res)` guard in `sendStream` / `sendWebStream`. -/
def fcIsHttp2ResponseClosed (isHttp2 streamClosed : Bool) : Bool :=
  isHttp2 && streamClosed

def fcEvalH1Clean (inp : H1StreamInput) : H1StreamOutput :=
  match inp.kind with
  | .none =>
      { kind := .none, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
        payloadReleased := false, pipedOrRead := false, leakedStreams := 0 }
  | .nodeStream =>
      match fcIsHttp2ResponseClosed inp.isHttp2 inp.streamClosed with
      | true =>
          { kind := .nodeStream, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
            payloadReleased := true, pipedOrRead := false, leakedStreams := 0 }
      | false =>
          { kind := .nodeStream, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
            payloadReleased := false, pipedOrRead := true, leakedStreams := 0 }
  | .webStream =>
      match fcIsHttp2ResponseClosed inp.isHttp2 inp.streamClosed with
      | true =>
          { kind := .webStream, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
            payloadReleased := true, pipedOrRead := false, leakedStreams := 0 }
      | false =>
          { kind := .webStream, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
            payloadReleased := false, pipedOrRead := true, leakedStreams := 0 }

/-- Reverted pre-`v5.12.10` behavior (`CVE-2026-154395`): omits `isHttp2ResponseClosed` check,
    so a Node/Web stream sent after HTTP/2 `RST_STREAM` is piped/read into a closed response
    whose `eos(res)` never fires, leaking 1 open stream payload. -/
def fcEvalH1Buggy (inp : H1StreamInput) : H1StreamOutput :=
  match inp.kind with
  | .none =>
      { kind := .none, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
        payloadReleased := false, pipedOrRead := false, leakedStreams := 0 }
  | .nodeStream =>
      { kind := .nodeStream, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
        payloadReleased := false, pipedOrRead := true,
        leakedStreams := match inp.isHttp2 && inp.streamClosed with
          | true => 1
          | false => 0 }
  | .webStream =>
      { kind := .webStream, isHttp2 := inp.isHttp2, streamClosed := inp.streamClosed,
        payloadReleased := false, pipedOrRead := true,
        leakedStreams := match inp.isHttp2 && inp.streamClosed with
          | true => 1
          | false => 0 }

/-- Operational HTTP/2 stream send state for `ConstellationCore.BugCert.obsSys`. -/
structure H1State where
  kind : StreamPayloadKind
  isHttp2 : Bool
  streamClosed : Bool
  sentCalled : Bool
  payloadReleased : Bool
  pipedOrRead : Bool
  deriving DecidableEq, Repr

/-- Shared symmetric violation observer for H1: flags any state where a stream payload was sent
    on an already-closed HTTP/2 stream without being released (or while being piped/read). -/
def fcH1Viol (s : H1State) : Bool :=
  match s.kind with
  | .none => false
  | .nodeStream => s.sentCalled && s.isHttp2 && s.streamClosed && ((!s.payloadReleased) || s.pipedOrRead)
  | .webStream => s.sentCalled && s.isHttp2 && s.streamClosed && ((!s.payloadReleased) || s.pipedOrRead)

def fcH1Init (kind : StreamPayloadKind) (isHttp2 streamClosed : Bool) (s : H1State) : Prop :=
  s = { kind := kind, isHttp2 := isHttp2, streamClosed := streamClosed,
        sentCalled := false, payloadReleased := false, pipedOrRead := false }

inductive fcH1StepClean : H1State → H1State → Prop where
  | sendStream (s : H1State) (hnot : s.sentCalled = false) :
      fcH1StepClean s
        { kind := s.kind, isHttp2 := s.isHttp2, streamClosed := s.streamClosed,
          sentCalled := true,
          payloadReleased := (fcEvalH1Clean ⟨s.kind, s.isHttp2, s.streamClosed, true⟩).payloadReleased,
          pipedOrRead := (fcEvalH1Clean ⟨s.kind, s.isHttp2, s.streamClosed, true⟩).pipedOrRead }

inductive fcH1StepBuggy : H1State → H1State → Prop where
  | sendStreamBuggy (s : H1State) (hnot : s.sentCalled = false) :
      fcH1StepBuggy s
        { kind := s.kind, isHttp2 := s.isHttp2, streamClosed := s.streamClosed,
          sentCalled := true,
          payloadReleased := (fcEvalH1Buggy ⟨s.kind, s.isHttp2, s.streamClosed, true⟩).payloadReleased,
          pipedOrRead := (fcEvalH1Buggy ⟨s.kind, s.isHttp2, s.streamClosed, true⟩).pipedOrRead }

def fcH1SysClean (kind : StreamPayloadKind) (isHttp2 streamClosed : Bool) : TransSys (ObsState H1State) :=
  obsSys (fcH1Init kind isHttp2 streamClosed) fcH1StepClean fcH1Viol

def fcH1SysBuggy (kind : StreamPayloadKind) (isHttp2 streamClosed : Bool) : TransSys (ObsState H1State) :=
  obsSys (fcH1Init kind isHttp2 streamClosed) fcH1StepBuggy fcH1Viol

/-! ### H2: Early Client Disconnect Authentication Bypass (`lib/reply.js`) -/

structure H2DisconnectInput where
  authRejected : Bool
  asyncOnSendPending : Bool
  clientDisconnected : Bool
  replySent : Bool
  deriving DecidableEq, Repr

structure H2DisconnectOutput where
  authRejected : Bool
  clientDisconnected : Bool
  replySent : Bool
  replyThenResolved : Bool
  handlerExecuted : Bool
  deriving DecidableEq, Repr

/-- Clean `v5.12.10` `Reply.prototype.then`: `eos(this.raw)` resolves `fulfilled()` ONLY when
    `this.sent === true`; premature disconnect while `replySent = false` keeps the promise
    unsettled so the hook runner never advances into the route handler. -/
def fcEvalH2Clean (inp : H2DisconnectInput) : H2DisconnectOutput :=
  let resolved := inp.replySent
  let handlerRan :=
    match inp.authRejected with
    | false => true
    | true => resolved && (!inp.replySent)
  { authRejected := inp.authRejected
    clientDisconnected := inp.clientDisconnected
    replySent := inp.replySent
    replyThenResolved := resolved
    handlerExecuted := handlerRan }

/-- Reverted pre-`v5.12.9` `Reply.prototype.then` (`CVE-2026-133326`): unconditional
    `} else { fulfilled() }` resolves `reply.then` when client disconnects (`ERR_STREAM_PREMATURE_CLOSE`)
    even though `reply.sent === false`, allowing the hook runner to continue and invoke the handler! -/
def fcEvalH2Buggy (inp : H2DisconnectInput) : H2DisconnectOutput :=
  let resolved := inp.replySent || inp.clientDisconnected
  let handlerRan :=
    match inp.authRejected with
    | false => true
    | true => resolved && (!inp.replySent)
  { authRejected := inp.authRejected
    clientDisconnected := inp.clientDisconnected
    replySent := inp.replySent
    replyThenResolved := resolved
    handlerExecuted := handlerRan }

/-- Operational lifecycle state for H2 (`onRequest` auth hook -> `eos(res)` -> route handler). -/
structure H2State where
  authRejected : Bool
  clientDisconnected : Bool
  replySent : Bool
  replyThenResolved : Bool
  handlerExecuted : Bool
  deriving DecidableEq, Repr

/-- Shared symmetric violation observer for H2: flags any state where an auth-rejected request
    executes the protected route handler OR resolves `reply.then` while `replySent = false`. -/
def fcH2Viol (s : H2State) : Bool :=
  (s.authRejected && s.handlerExecuted) ||
  (s.authRejected && s.clientDisconnected && (!s.replySent) && s.replyThenResolved)

def fcH2Init (authRejected : Bool) (s : H2State) : Prop :=
  s = { authRejected := authRejected, clientDisconnected := false,
        replySent := false, replyThenResolved := false, handlerExecuted := false }

inductive fcH2StepClean : H2State → H2State → Prop where
  | clientDisconnect (s : H2State) :
      fcH2StepClean s { s with clientDisconnected := true, replyThenResolved := s.replySent }
  | finishSend (s : H2State) :
      fcH2StepClean s { s with replySent := true, replyThenResolved := true }
  | runHandlerIfAllowed (s : H2State) (hnotRej : s.authRejected = false) :
      fcH2StepClean s { s with handlerExecuted := true }
  | hookResumeAfterThen (s : H2State) (hres : s.replyThenResolved = true) (hunsent : s.replySent = false) :
      fcH2StepClean s { s with handlerExecuted := true }

inductive fcH2StepBuggy : H2State → H2State → Prop where
  | clientDisconnectBuggy (s : H2State) :
      fcH2StepBuggy s { s with clientDisconnected := true, replyThenResolved := true }
  | finishSend (s : H2State) :
      fcH2StepBuggy s { s with replySent := true, replyThenResolved := true }
  | runHandlerIfAllowed (s : H2State) (hnotRej : s.authRejected = false) :
      fcH2StepBuggy s { s with handlerExecuted := true }
  | hookResumeAfterThen (s : H2State) (hres : s.replyThenResolved = true) (hunsent : s.replySent = false) :
      fcH2StepBuggy s { s with handlerExecuted := true }

def fcH2SysClean (authRejected : Bool) : TransSys (ObsState H2State) :=
  obsSys (fcH2Init authRejected) fcH2StepClean fcH2Viol

def fcH2SysBuggy (authRejected : Bool) : TransSys (ObsState H2State) :=
  obsSys (fcH2Init authRejected) fcH2StepBuggy fcH2Viol

end FastifyCodeCert.Spec.P1

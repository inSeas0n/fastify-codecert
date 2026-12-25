/-
  BugInjection H7 Witness (`CVE-2026-147697` / `GHSA-fqjj-x8w6-f5vq` + `CVE-2026-120216` / `GHSA-3qgw-9275-xf8w`):
  Uncaught exceptions on `handlerTimeout` with streaming responses and pending `onError`/`onSend` hooks.
-/
import FastifyCodeCert.Spec.TimeoutTrailerGuard

namespace FastifyCodeCert.BugInjection.Historical.H7

open FastifyCodeCert.Spec.P4

/-- Attack witness 1 (`CVE-2026-120216`): `handlerTimeout` fires after streaming headers were sent. -/
def streamingTimeoutW : H7TimeoutInput :=
  { timeoutFired := true, headersSent := true, runningOnError := false,
    staleOnSendCompletes := false, lateHandlerSend := false }

/-- Attack witness 2 (`CVE-2026-147697`): `handlerTimeout` fires while `onError` hook is running. -/
def onErrorTimeoutW : H7TimeoutInput :=
  { timeoutFired := true, headersSent := false, runningOnError := true,
    staleOnSendCompletes := false, lateHandlerSend := false }

/-- Attack witness 3 (`CVE-2026-147697`): pending callback `onSend` completes after timeout takeover. -/
def staleOnSendTimeoutW : H7TimeoutInput :=
  { timeoutFired := true, headersSent := false, runningOnError := false,
    staleOnSendCompletes := true, lateHandlerSend := false }

/-- Benign witness: handler completes before timeout. -/
def benignNoTimeoutW : H7TimeoutInput :=
  { timeoutFired := false, headersSent := false, runningOnError := false,
    staleOnSendCompletes := false, lateHandlerSend := false }

end FastifyCodeCert.BugInjection.Historical.H7

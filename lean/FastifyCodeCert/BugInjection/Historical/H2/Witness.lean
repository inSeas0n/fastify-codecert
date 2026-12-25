/-
  BugInjection H2 Witness (`CVE-2026-133326` / `GHSA-xf8g-mcp2-r5vm`, commit `e9852106aae3`):
  Early client disconnect during async auth hook + async `onSend` resolves `reply.then` prematurely.
-/
import FastifyCodeCert.Spec.Http2StreamLifecycle

namespace FastifyCodeCert.BugInjection.Historical.H2

open FastifyCodeCert.Spec.P1

/-- Attack witness: async auth hook rejected (401), async `onSend` holding response (`replySent = false`),
    client disconnects early (`clientDisconnected = true`). -/
def earlyDisconnectAuthW : H2DisconnectInput :=
  { authRejected := true, asyncOnSendPending := true, clientDisconnected := true, replySent := false }

/-- Benign witness: authenticated request (`authRejected = false`). -/
def benignAuthPassW : H2DisconnectInput :=
  { authRejected := false, asyncOnSendPending := true, clientDisconnected := false, replySent := false }

end FastifyCodeCert.BugInjection.Historical.H2

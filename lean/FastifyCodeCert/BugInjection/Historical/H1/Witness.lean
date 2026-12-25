/-
  BugInjection H1 Witness (`CVE-2026-154395` / `GHSA-7qrp-hgc9-5878`, commit `dec78fcf7be6`):
  HTTP/2 stream reset (`RST_STREAM`) before `sendStream` / `sendWebStream` leaks stream payload.
-/
import FastifyCodeCert.Spec.Http2StreamLifecycle

namespace FastifyCodeCert.BugInjection.Historical.H1

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1

/-- Attack witness: Node stream sent on already-reset HTTP/2 stream. -/
def h2ResetNodeStreamW : H1StreamInput :=
  { kind := .nodeStream, isHttp2 := true, streamClosed := true, hasDestroy := true }

/-- Secondary clause witness: Web ReadableStream sent on already-reset HTTP/2 stream. -/
def h2ResetWebStreamW : H1StreamInput :=
  { kind := .webStream, isHttp2 := true, streamClosed := true, hasDestroy := true }

/-- Benign witness: Node stream sent on open HTTP/2 stream. -/
def openH2NodeStreamW : H1StreamInput :=
  { kind := .nodeStream, isHttp2 := true, streamClosed := false, hasDestroy := true }

end FastifyCodeCert.BugInjection.Historical.H1

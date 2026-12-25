/-
  BugInjection H8 Witness (`CVE-2026-92081` / `GHSA-4mh8-r7rc-xpvc` + `CVE-2026-107832` / `GHSA-389g-gv7q-r4x8`):
  HTTP/2 trailer `Transfer-Encoding: chunked` crash & case-sensitive `propertyNames` `enum`/`const`.
-/
import FastifyCodeCert.Spec.TimeoutTrailerGuard

namespace FastifyCodeCert.BugInjection.Historical.H8

open FastifyCodeCert.Spec.P4

/-- ASCII bytes for `"X-Debug-Override"`. -/
def xDebugOverrideBytes : List Nat :=
  [88, 45, 68, 101, 98, 117, 103, 45, 79, 118, 101, 114, 114, 105, 100, 101]

/-- ASCII bytes for header value `"AllowCase"` (must NOT be lowercased outside `propertyNames`). -/
def allowCaseValBytes : List Nat :=
  [65, 108, 108, 111, 119, 67, 97, 115, 101]

def h8PropSchemaW : PropNamesSchema :=
  { propNameEnums := [xDebugOverrideBytes]
    propNameConst := some xDebugOverrideBytes
    valueEnums := [allowCaseValBytes] }

/-- Attack witness: HTTP/2 response with trailer AND canonical-case `propertyNames` deny-list. -/
def h2TrailerAndPropNamesW : H8Input :=
  { isHttp2 := true, hasTrailers := true, propSchema := h8PropSchemaW, forbiddenHeaderSent := true }

/-- Benign witness: HTTP/1.1 response with trailers and no forbidden header. -/
def benignHttp1TrailerW : H8Input :=
  { isHttp2 := false, hasTrailers := true, propSchema := h8PropSchemaW, forbiddenHeaderSent := false }

end FastifyCodeCert.BugInjection.Historical.H8

/-
  BugInjection H4 Witness (`CVE-2026-84428` / `GHSA-9q9j-q6p8-xq58`, commit `179619c8e99d`):
  Incomplete header schema case normalization missing Draft 7 `dependencies` & nested combinators.
-/
import FastifyCodeCert.Spec.HeaderSchemaNormalization

namespace FastifyCodeCert.BugInjection.Historical.H4

open FastifyCodeCert.Spec.P3

/-- ASCII bytes for `"X-Admin"` (88, 45, 65, 100, 109, 105, 110). -/
def xAdminBytes : List Nat := [88, 45, 65, 100, 109, 105, 110]

/-- ASCII bytes for `"X-Admin-Token"`. -/
def xAdminTokenBytes : List Nat := [88, 45, 65, 100, 109, 105, 110, 45, 84, 111, 107, 101, 110]

/-- Attack witness: `dependencies: { "X-Admin": ["X-Admin-Token"] }` violated by sending `x-admin`
    without `x-admin-token`. -/
def depHeaderBypassW : H4Input :=
  { tree := .leaf [xAdminBytes] [] [(xAdminBytes, [xAdminTokenBytes])] []
    depViolated := true }

/-- Secondary witness: nested `allOf` wrapping negated `not: { required: ["X-Admin-Token"] }`,
    forbidding `X-Admin-Token`. Omitting recursive `allOf` lowercasing accepts `x-admin-token`. -/
def nestedAllOfHeaderW : H4Input :=
  { tree := .allOf (.leaf [xAdminBytes] [] [] []) (.negSub (.leaf [] [xAdminTokenBytes] [] []))
    depViolated := true }

/-- Benign witness: request satisfying normalized header dependencies. -/
def benignDepPassW : H4Input :=
  { tree := .leaf [xAdminBytes] [] [(xAdminBytes, [xAdminTokenBytes])] []
    depViolated := false }

end FastifyCodeCert.BugInjection.Historical.H4

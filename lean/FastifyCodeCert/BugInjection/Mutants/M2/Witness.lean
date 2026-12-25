/-
  BugInjection M2 Witness (Structural Mutant — `lib/validation.js`):
  Removing `.map(name => name.toLowerCase())` on `required` keys inside `lowerCaseHeadersSchema`.
-/
import FastifyCodeCert.Spec.HeaderSchemaNormalization

namespace FastifyCodeCert.BugInjection.Mutants.M2

open FastifyCodeCert.Spec.P3

/-- ASCII bytes for `"X-Api-Key"`. -/
def xApiKeyBytes : List Nat := [88, 45, 65, 112, 105, 45, 75, 101, 121]

/-- Mutant attack witness: negated `not: { required: ["X-Api-Key"] }` forbidding `X-Api-Key`.
    Dropping `.toLowerCase()` on `required` leaves `"X-Api-Key"` unmatched against Node.js's
    lowercased `x-api-key`, so `not` evaluates to true and accepts the forbidden header. -/
def requiredHeaderMutantW : H4Input :=
  { tree := .negSub (.leaf [] [xApiKeyBytes] [] [])
    depViolated := true }

/-- Benign witness: request omitting the forbidden header under `not: { required: ["X-Api-Key"] }`. -/
def benignRequiredPassW : H4Input :=
  { tree := .negSub (.leaf [] [xApiKeyBytes] [] [])
    depViolated := false }

end FastifyCodeCert.BugInjection.Mutants.M2

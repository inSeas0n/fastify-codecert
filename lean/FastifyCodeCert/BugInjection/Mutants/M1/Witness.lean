/-
  BugInjection M1 Witness (Structural Mutant — `lib/content-type-parser.js`):
  Disabling `receivedLength > limit` check on chunked bodies without `Content-Length`.
-/
import FastifyCodeCert.Spec.BodyMemoryBounds

namespace FastifyCodeCert.BugInjection.Mutants.M1

open FastifyCodeCert.Spec.P2

def limitM1W : Nat := 64

/-- Mutant attack witness: single 65-byte chunk exceeding `bodyLimit = 64`. -/
def oversizedChunkW : List Nat := [65]

/-- Benign witness: 32-byte chunk within `bodyLimit = 64`. -/
def withinLimitChunkW : List Nat := [32]

end FastifyCodeCert.BugInjection.Mutants.M1

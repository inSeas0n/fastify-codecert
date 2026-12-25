/-
  BugInjection H3 Witness (`CVE-2026-135218` / `GHSA-5jx6-q7gq-p2vm`, commit `3f090ce5e9c0`):
  Tiny-chunk request body stream (`256` 1-byte chunks) amplifying memory without coalescing.
-/
import FastifyCodeCert.Spec.BodyMemoryBounds

namespace FastifyCodeCert.BugInjection.Historical.H3

open FastifyCodeCert.Spec.P2

def limitW : Nat := 1024

/-- Attack witness: 256 1-byte chunks under limit 1024. -/
def tinyChunks256W : List Nat := fcRepeatChunk 256 1

/-- Benign witness: 4 normal 128-byte chunks under limit 1024. -/
def benignChunksW : List Nat := [128, 128, 128, 128]

end FastifyCodeCert.BugInjection.Historical.H3

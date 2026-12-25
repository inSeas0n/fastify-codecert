-- Negative Control 03 (H3): Reverted rawBody without chunk coalescing fails pendingChunks < 256.
import FastifyCodeCert.BugInjection.Historical.H3.Disproof

open FastifyCodeCert.Spec.P2
open FastifyCodeCert.BugInjection.Historical.H3

theorem neg_03_h3_buggy_bounds_pending_chunks :
    (fcRunRawBodyBuggyH3 limitW tinyChunks256W).pendingChunks < fcRawBodyMaxChunks := by
  rw [buggy_256_exact]
  decide

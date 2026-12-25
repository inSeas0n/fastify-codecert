/-
  BugInjection H3 NonVacuity — Separates clean v5.12.10 chunk coalescing from reverted `CVE-2026-135218`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.BodyMemoryBounds
import FastifyCodeCert.BugInjection.Historical.H3.Witness

namespace FastifyCodeCert.BugInjection.Historical.H3

open FastifyCodeCert.Spec.P2
open FastifyCodeCert.Proofs.P2
open ConstellationCore.BugCert

theorem clean_accepts_benign : (fcRunRawBodyClean limitW benignChunksW).bodyAccepted = true := rfl

theorem clean_coalesces_256_tiny_chunks :
    (fcRunRawBodyClean limitW tinyChunks256W).pendingChunks = 0 ∧
    (fcRunRawBodyClean limitW tinyChunks256W).mergedChunks = 1 :=
  ⟨h3_clean_256_one_byte_chunks_coalesced.1, h3_clean_256_one_byte_chunks_coalesced.2.1⟩

theorem clean_ne_buggy_h3 : fcRunRawBodyClean limitW ≠ fcRunRawBodyBuggyH3 limitW := by
  have hclean : (fcRunRawBodyClean limitW tinyChunks256W).pendingChunks = 0 :=
    h3_clean_256_one_byte_chunks_coalesced.1
  have hbug : fcRunRawBodyBuggyH3 limitW tinyChunks256W =
      { bodyLimit := 1024, receivedLength := 256, pendingChunks := 256,
        batchLength := 256, mergedChunks := 0, bodyAccepted := true } :=
    fcRunRawBodyBuggyH3Aux_repeat1 256 (fcRawBodyInitState limitW) rfl (by decide)
  have hne : (fcRunRawBodyClean limitW tinyChunks256W).pendingChunks ≠
      (fcRunRawBodyBuggyH3 limitW tinyChunks256W).pendingChunks := by
    rw [hclean, hbug]
    decide
  exact nonvacuous_separates (fcRunRawBodyClean limitW) (fcRunRawBodyBuggyH3 limitW) tinyChunks256W
    (disproof_of_proj_ne (fun o => o.pendingChunks) hne)

end FastifyCodeCert.BugInjection.Historical.H3

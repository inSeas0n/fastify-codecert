/-
  BugInjection H1 NonVacuity — Separates clean v5.12.10 from reverted `CVE-2026-154395`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.Http2StreamLifecycle
import FastifyCodeCert.BugInjection.Historical.H1.Witness

namespace FastifyCodeCert.BugInjection.Historical.H1

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem clean_pipes_benign : (fcEvalH1Clean openH2NodeStreamW).pipedOrRead = true := rfl

theorem clean_releases_reset_node_and_web :
    (fcEvalH1Clean h2ResetNodeStreamW).payloadReleased = true ∧
    (fcEvalH1Clean h2ResetWebStreamW).payloadReleased = true :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy_h1 : fcEvalH1Clean ≠ fcEvalH1Buggy :=
  nonvacuous_separates fcEvalH1Clean fcEvalH1Buggy h2ResetNodeStreamW
    (disproof_of_proj_ne (fun o => o.payloadReleased) (by decide))

end FastifyCodeCert.BugInjection.Historical.H1

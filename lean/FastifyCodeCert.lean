/-
  FastifyCodeCert — Root Solution Module (Palomar `solution_module`)
  Re-exports all Tier-1/Tier-2 specifications, Pillars P1-P5 universal safety proofs,
  `ConstellationCoreSingle` v1.7.0 canon, and all 10 `BugInjection` disproof modules
  (`import FastifyCodeCert.BugInjection.All`) so `leanexport` resolves every constant in one pass.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec
import FastifyCodeCert.Spec.Http2StreamLifecycle
import FastifyCodeCert.Spec.BodyMemoryBounds
import FastifyCodeCert.Spec.HeaderSchemaNormalization
import FastifyCodeCert.Spec.TimeoutTrailerGuard
import FastifyCodeCert.Spec.VectorSchema
import FastifyCodeCert.Proofs.Http2StreamLifecycle
import FastifyCodeCert.Proofs.BodyMemoryBounds
import FastifyCodeCert.Proofs.HeaderSchemaNormalization
import FastifyCodeCert.Proofs.TimeoutTrailerGuard
import FastifyCodeCert.Proofs.Compositional
import FastifyCodeCert.BugInjection.All

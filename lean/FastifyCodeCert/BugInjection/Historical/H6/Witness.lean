/-
  BugInjection H6 Witness (`CVE-2026-147708` / `GHSA-5qj4-j8jg-phhx`, commit `bfdf530c5bc3`):
  Header schema registered with `addSchema()` carrying root `$id` without external `$ref`.
-/
import FastifyCodeCert.Spec.HeaderSchemaNormalization

namespace FastifyCodeCert.BugInjection.Historical.H6

open FastifyCodeCert.Spec.P3

/-- Attack witness: `schema: { headers: fastify.getSchema('auth-headers') }` with canonical-case
    constraint violated by incoming request. -/
def registeredIdHeaderW : H6Input :=
  { hasRootId := true, hasExternalRef := false, constraintViolated := true }

/-- Benign witness: registered-`$id` header schema with all constraints satisfied. -/
def benignRegisteredIdPassW : H6Input :=
  { hasRootId := true, hasExternalRef := false, constraintViolated := false }

end FastifyCodeCert.BugInjection.Historical.H6

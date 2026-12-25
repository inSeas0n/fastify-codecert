/-
  BugInjection H5 Witness (`CVE-2026-84469` / `GHSA-hwr6-493r-vm6h`, commits `7de6e8169777` + `ad3c4b1486e0`):
  Boolean `false` deny-all request schemas skipped by JavaScript truthiness checks.
-/
import FastifyCodeCert.Spec.HeaderSchemaNormalization

namespace FastifyCodeCert.BugInjection.Historical.H5

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3

/-- Attack witness: `schema: { headers: false }` deny-all route. -/
def boolFalseHeadersW : H5Input :=
  { part := .headers, schemaVal := .boolFalse }

/-- Secondary witnesses: `query: false` alias and `body.content['application/json'].schema = false`. -/
def boolFalseQueryAliasW : H5Input :=
  { part := .queryAlias, schemaVal := .boolFalse }

def boolFalseBodyContentW : H5Input :=
  { part := .bodyContent, schemaVal := .boolFalse }

/-- Benign witness: matching object schema. -/
def benignObjSchemaW : H5Input :=
  { part := .body, schemaVal := .objSchema true }

end FastifyCodeCert.BugInjection.Historical.H5

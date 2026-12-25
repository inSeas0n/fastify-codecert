/-
  FastifyCodeCert.Spec.HeaderSchemaNormalization — Pillar P3 Tier-2 Models (H4, H5, H6, M2)
  Models `lib/validation.js`, `lib/schemas.js`, and `lib/route.js`:
  - H4 (`CVE-2026-84428` / `GHSA-9q9j-q6p8-xq58`, commit `179619c8e99d`):
    Recursive `lowerCaseHeadersSchema` over `properties`, `required`, Draft 7 `dependencies`,
    `dependentSchemas`, `dependentRequired`, and nested combinators (`allOf`/`anyOf`/`oneOf`/`not`/`if`/`then`/`else`).
  - H5 (`CVE-2026-84469` / `GHSA-hwr6-493r-vm6h`, commits `7de6e8169777` + `ad3c4b1486e0`):
    Explicit `!== undefined` selection so boolean `false` schemas on `headers`, `body`,
    `querystring`, `query`, `params`, and `body.content` are compiled and reject every request.
  - H6 (`CVE-2026-147708` / `GHSA-5qj4-j8jg-phhx`, commit `bfdf530c5bc3`):
    Stripping root `$id` from `headersSchemaLowerCase` when no external `$ref` is present so
    Ajv compiles the lowercased copy rather than returning the un-normalized registered schema.
  - M2 (Structural Mutant): skipping `required` key lowercasing in `lowerCaseHeadersSchema`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec

namespace FastifyCodeCert.Spec.P3

open FastifyCodeCert.Spec

/-! ### Constructive ASCII Lowercasing Helpers (0 Classical.choice, 0 Quot.sound) -/

def fcIsUpperAscii (b : Nat) : Bool :=
  decide (65 ≤ b ∧ b ≤ 90)

def fcToLowerByte (b : Nat) : Nat :=
  match fcIsUpperAscii b with
  | true => b + 32
  | false => b

def fcToLowerBytes : List Nat → List Nat
  | [] => []
  | b :: bs => fcToLowerByte b :: fcToLowerBytes bs

def fcHasUpperBytes : List Nat → Bool
  | [] => false
  | b :: bs => fcIsUpperAscii b || fcHasUpperBytes bs

def fcAllBytesLower (bs : List Nat) : Bool :=
  !(fcHasUpperBytes bs)

def fcLowerNameList : List (List Nat) → List (List Nat)
  | [] => []
  | s :: ss => fcToLowerBytes s :: fcLowerNameList ss

def fcAllNamesLower : List (List Nat) → Bool
  | [] => true
  | s :: ss => fcAllBytesLower s && fcAllNamesLower ss

/-! ### H4 & M2: Recursive Header Schema AST & Normalization (`lib/validation.js`) -/

/-- Recursive model of a JSON Schema tree for Fastify `schema.headers`, capturing every
    header-name position normalized by `lowerCaseHeadersSchema`: `properties`, `required`,
    Draft 7 `dependencies` (array-form and subschema-form), `dependentRequired`,
    `dependentSchemas`, and nested subschema combinators (`allOf`/`anyOf`/`oneOf`/`not`/`if`/`then`/`else`). -/
inductive HeaderSchemaTree where
  | leaf (props : List (List Nat)) (req : List (List Nat))
         (depArr : List (List Nat × List (List Nat)))
         (depReq : List (List Nat × List (List Nat)))
  | allOf (left right : HeaderSchemaTree)
  | depSchema (trigger : List Nat) (sub : HeaderSchemaTree)
  | negSub (sub : HeaderSchemaTree)
  deriving DecidableEq, Repr

def fcLowerPairList : List (List Nat × List (List Nat)) → List (List Nat × List (List Nat))
  | [] => []
  | (k, vs) :: rest => (fcToLowerBytes k, fcLowerNameList vs) :: fcLowerPairList rest

def fcAllPairsLower : List (List Nat × List (List Nat)) → Bool
  | [] => true
  | (k, vs) :: rest => fcAllBytesLower k && fcAllNamesLower vs && fcAllPairsLower rest

/-- Clean `v5.12.10` recursive `lowerCaseHeadersSchema`. -/
def fcNormalizeHeaderTreeClean : HeaderSchemaTree → HeaderSchemaTree
  | .leaf props req depArr depReq =>
      .leaf (fcLowerNameList props) (fcLowerNameList req)
            (fcLowerPairList depArr) (fcLowerPairList depReq)
  | .allOf l r => .allOf (fcNormalizeHeaderTreeClean l) (fcNormalizeHeaderTreeClean r)
  | .depSchema trig sub => .depSchema (fcToLowerBytes trig) (fcNormalizeHeaderTreeClean sub)
  | .negSub sub => .negSub (fcNormalizeHeaderTreeClean sub)

/-- Reverted pre-`v5.12.2` header normalizer (`CVE-2026-84428`): lowercases ONLY top-level
    `properties` and `required`, leaving `dependencies`, `dependentRequired`, `dependentSchemas`,
    and nested combinators (`allOf`, `not`) untouched in canonical uppercase! -/
def fcNormalizeHeaderTreeBuggyH4 : HeaderSchemaTree → HeaderSchemaTree
  | .leaf props req depArr depReq =>
      .leaf (fcLowerNameList props) (fcLowerNameList req) depArr depReq
  | .allOf l r => .allOf l r
  | .depSchema trig sub => .depSchema trig sub
  | .negSub sub => .negSub sub

/-- Structural Mutant M2: lowercases `properties` and `dependencies`, but drops lowercasing
    on `required` header keys (`result.required = value`). -/
def fcNormalizeHeaderTreeBuggyM2 : HeaderSchemaTree → HeaderSchemaTree
  | .leaf props req depArr depReq =>
      .leaf (fcLowerNameList props) req (fcLowerPairList depArr) (fcLowerPairList depReq)
  | .allOf l r => .allOf (fcNormalizeHeaderTreeBuggyM2 l) (fcNormalizeHeaderTreeBuggyM2 r)
  | .depSchema trig sub => .depSchema (fcToLowerBytes trig) (fcNormalizeHeaderTreeBuggyM2 sub)
  | .negSub sub => .negSub (fcNormalizeHeaderTreeBuggyM2 sub)

/-- Structural predicate asserting zero uppercase ASCII bytes exist in any header-name position
    anywhere in the normalized schema tree. -/
def fcTreeAllHeaderKeysLower : HeaderSchemaTree → Bool
  | .leaf props req depArr depReq =>
      fcAllNamesLower props && fcAllNamesLower req &&
      fcAllPairsLower depArr && fcAllPairsLower depReq
  | .allOf l r => fcTreeAllHeaderKeysLower l && fcTreeAllHeaderKeysLower r
  | .depSchema trig sub => fcAllBytesLower trig && fcTreeAllHeaderKeysLower sub
  | .negSub sub => fcTreeAllHeaderKeysLower sub

structure H4Input where
  tree : HeaderSchemaTree
  depViolated : Bool
  deriving DecidableEq, Repr

structure H4Output where
  allHeaderKeysLower : Bool
  depViolated : Bool
  requestAccepted : Bool
  deriving DecidableEq, Repr

def fcEvalH4Clean (inp : H4Input) : H4Output :=
  let norm := fcNormalizeHeaderTreeClean inp.tree
  let allLower := fcTreeAllHeaderKeysLower norm
  let accepted := !(inp.depViolated && allLower)
  { allHeaderKeysLower := allLower, depViolated := inp.depViolated, requestAccepted := accepted }

def fcEvalH4Buggy (inp : H4Input) : H4Output :=
  let norm := fcNormalizeHeaderTreeBuggyH4 inp.tree
  let allLower := fcTreeAllHeaderKeysLower norm
  let accepted := !(inp.depViolated && allLower)
  { allHeaderKeysLower := allLower, depViolated := inp.depViolated, requestAccepted := accepted }

def fcEvalM2Buggy (inp : H4Input) : H4Output :=
  let norm := fcNormalizeHeaderTreeBuggyM2 inp.tree
  let allLower := fcTreeAllHeaderKeysLower norm
  let accepted := !(inp.depViolated && allLower)
  { allHeaderKeysLower := allLower, depViolated := inp.depViolated, requestAccepted := accepted }

/-! ### H5: Boolean `false` Request Schemas (`lib/schemas.js`, `lib/route.js`, `lib/validation.js`) -/

inductive RouteSchemaVal where
  | undef
  | boolFalse
  | boolTrue
  | objSchema (inputMatches : Bool)
  deriving DecidableEq, Repr

structure H5Input where
  part : RequestPart
  schemaVal : RouteSchemaVal
  deriving DecidableEq, Repr

structure H5Output where
  isBoolFalse : Bool
  validatorCompiled : Bool
  requestAccepted : Bool
  deriving DecidableEq, Repr

def fcIsBoolFalse : RouteSchemaVal → Bool
  | .boolFalse => true
  | .undef => false
  | .boolTrue => false
  | .objSchema _ => false

/-- Clean `v5.12.10`: explicit `!== undefined` compiles `boolFalse` and rejects every request. -/
def fcEvalH5Clean (inp : H5Input) : H5Output :=
  match inp.schemaVal with
  | .undef =>
      { isBoolFalse := false, validatorCompiled := false, requestAccepted := true }
  | .boolFalse =>
      { isBoolFalse := true, validatorCompiled := true, requestAccepted := false }
  | .boolTrue =>
      { isBoolFalse := false, validatorCompiled := true, requestAccepted := true }
  | .objSchema ok =>
      { isBoolFalse := false, validatorCompiled := true, requestAccepted := ok }

/-- Reverted pre-`v5.12.2` (`CVE-2026-84469`): JavaScript truthiness skips `boolFalse`,
    leaving no validator compiled and accepting every request! -/
def fcEvalH5Buggy (inp : H5Input) : H5Output :=
  match inp.schemaVal with
  | .undef =>
      { isBoolFalse := false, validatorCompiled := false, requestAccepted := true }
  | .boolFalse =>
      { isBoolFalse := true, validatorCompiled := false, requestAccepted := true }
  | .boolTrue =>
      { isBoolFalse := false, validatorCompiled := true, requestAccepted := true }
  | .objSchema ok =>
      { isBoolFalse := false, validatorCompiled := true, requestAccepted := ok }

/-! ### H6: Header Schema with Registered `$id` (`lib/validation.js`) -/

structure H6Input where
  hasRootId : Bool
  hasExternalRef : Bool
  constraintViolated : Bool
  deriving DecidableEq, Repr

structure H6Output where
  hasRootId : Bool
  hasExternalRef : Bool
  compiledHasRootId : Bool
  normalizedCompiled : Bool
  constraintViolated : Bool
  requestAccepted : Bool
  deriving DecidableEq, Repr

/-- Clean `v5.12.10`: when `externalRef === undefined && headersSchemaLowerCase.$id !== undefined`,
    deletes root `$id` before compiling so Ajv compiles the case-normalized schema copy. -/
def fcEvalH6Clean (inp : H6Input) : H6Output :=
  let compiledHasId := inp.hasRootId && inp.hasExternalRef
  let normCompiled := !(inp.hasExternalRef || compiledHasId)
  let accepted := !(inp.constraintViolated && normCompiled)
  { hasRootId := inp.hasRootId
    hasExternalRef := inp.hasExternalRef
    compiledHasRootId := compiledHasId
    normalizedCompiled := normCompiled
    constraintViolated := inp.constraintViolated
    requestAccepted := accepted }

/-- Reverted pre-`v5.12.9` (`CVE-2026-147708`): keeps root `$id` on `headersSchemaLowerCase`,
    so Ajv returns the un-normalized `addSchema()` validator and skips canonical-case header rules. -/
def fcEvalH6Buggy (inp : H6Input) : H6Output :=
  let compiledHasId := inp.hasRootId
  let normCompiled := !(inp.hasExternalRef || compiledHasId)
  let accepted := !(inp.constraintViolated && normCompiled)
  { hasRootId := inp.hasRootId
    hasExternalRef := inp.hasExternalRef
    compiledHasRootId := compiledHasId
    normalizedCompiled := normCompiled
    constraintViolated := inp.constraintViolated
    requestAccepted := accepted }

end FastifyCodeCert.Spec.P3

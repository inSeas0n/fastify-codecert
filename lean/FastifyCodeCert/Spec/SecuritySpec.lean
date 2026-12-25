/-
  FastifyCodeCert.Spec.SecuritySpec — Tier-1 Security Specifications (H1-H8)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
  Author: Jordan D. Endres (Independent Researcher, Madison, WI)
  Target: fastify/fastify v5.12.10 (commit b6effe0d948fc048c6e24fb98e9c3be5655e73e8)

  All predicates formulate independent semantic security invariants over abstract
  inputs and outputs without referencing Tier-2 model implementations.
-/

namespace FastifyCodeCert.Spec

/-- Supported Fastify request validation parts (including the `query` alias for `querystring`
    and media-type-keyed `body.content` entries). -/
inductive RequestPart where
  | headers
  | body
  | querystring
  | queryAlias
  | params
  | bodyContent
  deriving DecidableEq, Repr

/-- Supported response stream payload kinds handled by `sendStream` and `sendWebStream`. -/
inductive StreamPayloadKind where
  | none
  | nodeStream
  | webStream
  deriving DecidableEq, Repr

/-- H1 (`CVE-2026-154395` / `GHSA-7qrp-hgc9-5878`): When an HTTP/2 stream has already been reset
    (`RST_STREAM`), Fastify immediately releases/cancels any Node or Web stream payload without
    piping or reading it, preventing file-descriptor and memory leaks. -/
def H1Http2ResetReleaseSpec
    (kind : StreamPayloadKind)
    (isHttp2 streamClosed payloadReleased pipedOrRead : Bool)
    (leakedStreams : Nat) : Prop :=
  (kind ≠ .none → isHttp2 = true → streamClosed = true →
      payloadReleased = true ∧ pipedOrRead = false) ∧
  leakedStreams = 0

/-- H2 (`CVE-2026-133326` / `GHSA-xf8g-mcp2-r5vm`): When an async authentication hook rejects a
    request via `reply.code(401).send(...)` and the client disconnects before the response is
    actually sent (`replySent = false`), `reply.then` must not resolve and the protected route
    handler must never execute. -/
def H2EarlyDisconnectAuthSpec
    (authRejected clientDisconnected replySent replyThenResolved handlerExecuted : Bool) : Prop :=
  (authRejected = true → clientDisconnected = true → replySent = false →
      replyThenResolved = false ∧ handlerExecuted = false) ∧
  (authRejected = true → handlerExecuted = false)

/-- H3 (`CVE-2026-135218` / `GHSA-5jx6-q7gq-p2vm`) & M1: `rawBody()` coalesces piles of tiny
    body chunks before uncoalesced count reaches `maxChunks` (256), bounds active buffer count
    strictly below `maxChunks`, and rejects any stream whose received length exceeds `bodyLimit`. -/
def H3BodyChunkCoalesceSpec
    (maxChunks bodyLimit pendingChunks receivedLength : Nat)
    (bodyAccepted : Bool) : Prop :=
  pendingChunks < maxChunks ∧
  (bodyLimit < receivedLength → bodyAccepted = false)

/-- H4 (`CVE-2026-84428` / `GHSA-9q9j-q6p8-xq58`) & M2: Recursive header-schema normalization
    eliminates every uppercase ASCII byte across top-level `properties`, `required`, Draft 7
    `dependencies`, `dependentSchemas`, `dependentRequired`, and nested subschema combinators,
    ensuring requests violating canonical-case header constraints are rejected. -/
def H4HeaderCaseNormSpec
    (allHeaderKeysLower depViolated requestAccepted : Bool) : Prop :=
  allHeaderKeysLower = true ∧
  (depViolated = true → requestAccepted = false)

/-- H5 (`CVE-2026-84469` / `GHSA-hwr6-493r-vm6h`, `ad3c4b1486e0`): JSON Schema boolean `false`
    on any request part (`headers`, `body`, `querystring`, `query`, `params`, `body.content`)
    is always compiled into a validator and unconditionally rejects every request. -/
def H5BoolFalseSchemaSpec
    (isBoolFalse validatorCompiled requestAccepted : Bool) : Prop :=
  (isBoolFalse = true → validatorCompiled = true ∧ requestAccepted = false)

/-- H6 (`CVE-2026-147708` / `GHSA-5qj4-j8jg-phhx`): A `headers` schema carrying a registered
    root `$id` with no external `$ref` has its root `$id` stripped before compilation so Ajv
    compiles the case-normalized copy and enforces canonical-case header constraints. -/
def H6RegisteredIdHeaderSpec
    (hasRootId hasExternalRef compiledHasRootId normalizedCompiled
      constraintViolated requestAccepted : Bool) : Prop :=
  (hasRootId = true → hasExternalRef = false →
      compiledHasRootId = false ∧ normalizedCompiled = true) ∧
  (hasExternalRef = false → constraintViolated = true → requestAccepted = false)

/-- H7 (`CVE-2026-147697` / `GHSA-fqjj-x8w6-f5vq`, `CVE-2026-120216` / `GHSA-3qgw-9275-xf8w`):
    Under nonzero `handlerTimeout`, firing while headers are already sent aborts the response
    stream cleanly, firing during `onError` yields without throwing `FST_ERR_SEND_INSIDE_ONERR`,
    and stale `onSend`/thenable completions discard payloads with zero uncaught crashes. -/
def H7HandlerTimeoutSafetySpec
    (timeoutFired headersSent streamAborted uncaughtCrash stalePayloadWritten : Bool) : Prop :=
  uncaughtCrash = false ∧
  stalePayloadWritten = false ∧
  (timeoutFired = true → headersSent = true → streamAborted = true)

/-- H8 (`CVE-2026-92081` / `GHSA-4mh8-r7rc-xpvc`, `CVE-2026-107832` / `GHSA-389g-gv7q-r4x8`):
    HTTP/2 responses with trailers never set forbidden `Transfer-Encoding: chunked` (preventing
    `ERR_HTTP2_INVALID_CONNECTION_HEADERS`), and `propertyNames` `enum`/`const` header names are
    lowercased while non-`propertyNames` value literals preserve case. -/
def H8TrailerAndPropNamesSpec
    (isHttp2 hasTrailers transferEncodingSet h2Crash
      propNamesLowercased valueCasePreserved forbiddenHeaderSent requestAccepted : Bool) : Prop :=
  (isHttp2 = true → hasTrailers = true → transferEncodingSet = false ∧ h2Crash = false) ∧
  propNamesLowercased = true ∧
  valueCasePreserved = true ∧
  (forbiddenHeaderSent = true → requestAccepted = false)

end FastifyCodeCert.Spec

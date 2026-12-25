# FastifyCodeCert Technical Report: Pure-Init Lean 4.37.0 & Native Node.js Real-Code Formal Verification of `fastify/fastify` (`v5.12.10`)

**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID `0009-0007-1081-324X` · `https://jordanendres.com`)  
**AI Verification Assistance:** Antigravity (`Gemini 4 Neon (XHigh)`) · **Date:** `2026-12-25` · **Release:** `v1.0.0`  
**Target Upstream:** `https://github.com/fastify/fastify` tag `v5.12.10` (commit `b6effe0d948fc048c6e24fb98e9c3be5655e73e8`, `MIT`)  
**Vendored Shared Proof Canon:** `ConstellationCore v1.7.0` (`https://doi.org/10.5281/zenodo.25640207`, `265,672 B`, LF SHA-256 `f1261bfb6b39d71161e673a1c447171d803416b15adb33073d1473a6ceac169b`)

> **Non-Affiliation Notice:** Independent personal research by Jordan D. Endres. Zero affiliation with, endorsement by, or sponsorship from Fastify, OpenJS Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.

---

## 1. Executive Summary

`FastifyCodeCert` delivers a machine-checked, Pure-`Init` Lean `4.37.0` [1] formal verification and non-vacuity `BugInjection/` disproof campaign targeting the Node.js HTTP web framework `fastify/fastify` pinned read-only at release tag `v5.12.10` (`commit b6effe0d948fc048c6e24fb98e9c3be5655e73e8`) [6]. Across `47` positive Pure-`Init` Lean modules (`46` project-owned + `1` verbatim vendored `ConstellationCoreSingle.lean v1.7.0` [7], `104/104` Lake jobs, `0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), the suite proves **`120` audited project-owned public theorems** (`119` zero-axiom `[]`, `1` `[propext]`) covering eight live-verified 2026 security advisories (`H1`–`H8`) plus two structural mutants (`M1`–`M2`) across five formal pillars (`P1`–`P5`).

Prior to Lean mechanization, `scripts/z3_prelock.py` verified all ten formal security invariants (`FY01`–`FY10`: `10/10 PROVED_UNSAT`), all eight historical attack witnesses (`W1`–`W8`: `8/8 WITNESS_SAT`), two structural mutant witnesses (`M1`–`M2`), benign request non-vacuity (`SAT`), and Anti-Goodhart TCB-gaming detection (`SAT`) in the Z3 SMT solver (`v5.5.0`) [5]. Every Lean model is empirically grounded against unmodified upstream JavaScript source (`third_party/fastify/`, `19` LF-canonical SHA-256-locked files, `0` `node_modules` inside `third_party/`) using an origin-locked Native Node.js `v26.14.0` harness (`harness/loader.ts`, `npx tsc --noEmit` `0` errors):

- **Live Differential Parity:** **`160 / 160`** Lean-emitted golden vectors (`20` per advisory `H1`–`H8`, `80` accept + `80` reject) achieve **`agreement_rate = 1.0`**, **`pearson_r = 1.0`**, **`max_abs_drift = 0.0`**, and `status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"` (`auto_embargo_latched = false`, `33` live Fastify `.js` files loaded verbatim).
- **Isolated `TemporaryDirectory()` CVE-Reintroduction:** **`10 / 10` `PASS_BUG_CAUGHT`** across all `8` historical reverse patches (`H1`–`H8`) and `2` structural mutants (`M1`–`M2`) via `rc trust-audit cve-reintro` with offline `npm ci --offline` hydration, fail-closed `TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS` scrubbing, and `live_repo_unchanged = true`.
- **Palomar 5-Kernel Replay & Anti-Goodhart Dual TCB:** `66` headline theorems pinned in `lean/Challenge.lean` (`65 []`, `1 [propext]`) replay cleanly across `5/5` independent Lean `4.37.0` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), `10/10` lowercase negative controls (`lean/neg/neg_*.lean`) are rejected by the kernel (`rc = 1`), and the Tier-1 specification (`lean/FastifyCodeCert/Spec/SecuritySpec.lean`, `57` LOC) occupies **`0.8219%`** (`<= 5.00%`) of `6,935` project-owned code LOC (`1.1059%` of `5,154` Lean+Python LOC; `0`-LOC delta on Lean+Python vs. `rc trust-audit boundary`; `0.4855%` across `11,741` full-repo LOC including `4,806` excluded vendored canon LOC).

---

## 2. Five-Pillar Formal Architecture & `ConstellationCore v1.7.0` Consumption

To verify all eight security domains without duplicating shared formal infrastructure, `FastifyCodeCert` vendors `ConstellationCoreSingle.lean v1.7.0` [7] verbatim into `lean/Vendor/` and directly consumes **`7/13` pillars** (`BugCert`, `ByteSec`, `CertComb`, `CryptoPrim`, `PairwiseWitness`, `Protocol`, `WireJson`; `0` duplicate definitions under `rc trust-audit reuse-audit --require-core-pin --strict`).

### 2.1 Pillar-by-Pillar Security Invariants & Protocol Grounding

1. **Pillar P1 — HTTP/2 Stream Reset & Early Disconnect Lifecycle (`Spec/Http2StreamLifecycle.lean`, `Proofs/Http2StreamLifecycle.lean`):**
   - **`H1` (`CVE-2026-154395` / `GHSA-7qrp-hgc9-5878`, commit `dec78fcf7be6`):** Grounded in HTTP/2 `RST_STREAM` stream-closure semantics [3], proves `FastifyCodeCert.Proofs.P1.h1_clean_satisfies_spec`, `FastifyCodeCert.Proofs.P1.h1_clean_releases_closed_h2_node_stream`, `FastifyCodeCert.Proofs.P1.h1_clean_releases_closed_h2_web_stream`, and operational reachability safety `FastifyCodeCert.Proofs.P1.h1_clean_obs_safe` (`ConstellationCore.BugCert.obsSys`): checking `isHttp2ResponseClosed(res)` immediately destroys Node streams (`releaseStreamPayload`) and cancels Web `ReadableStream`s before piping, preventing file-descriptor and memory leaks.
   - **`H2` (`CVE-2026-133326` / `GHSA-xf8g-mcp2-r5vm`, commit `e9852106aae3`):** Formalizes `Reply.prototype.then` and async authentication hooks (`onRequest` + `onSend`) as a symmetric-observer `TransSys`, proving `FastifyCodeCert.Proofs.P1.h2_clean_satisfies_spec`, `FastifyCodeCert.Proofs.P1.h2_clean_blocks_early_disconnect_auth_bypass`, and `FastifyCodeCert.Proofs.P1.h2_clean_obs_safe`: gating `fulfilled()` with `else if (this.sent)` guarantees premature client disconnect never resolves `reply.then` or executes protected route handlers.
2. **Pillar P2 — Chunked Body Memory Bounds & `bodyLimit` Enforcement (`Spec/BodyMemoryBounds.lean`, `Proofs/BodyMemoryBounds.lean`):**
   - **`H3` (`CVE-2026-135218` / `GHSA-5jx6-q7gq-p2vm`, commit `3f090ce5e9c0`) & `M1`:** Grounded in HTTP/1.1 chunked transfer-coding framing [4], models `rawBody()` (`RAW_BODY_MAX_CHUNKS = 256`, `RAW_BODY_MAX_AVG_CHUNK_SIZE = 16384`) as an observed transition system and proves `FastifyCodeCert.Proofs.P2.fcRawBodyStepFnClean_preserves_inv`, `FastifyCodeCert.Proofs.P2.h3_exec_clean_satisfies_spec`, `FastifyCodeCert.Proofs.P2.h3_clean_obs_safe`, `FastifyCodeCert.Proofs.P2.h3_clean_reachable_satisfies_spec`, `FastifyCodeCert.Proofs.P2.h3_clean_received_epoch_mono` (`ConstellationCore.Protocol.EpochMono`), `FastifyCodeCert.Proofs.P2.h3_clean_256_one_byte_chunks_coalesced`, and `FastifyCodeCert.Proofs.P2.m1_clean_rejects_oversized_chunked_body`. Tiny-chunk piles always coalesce before `pendingChunks` reaches `256` and oversized chunked bodies without `Content-Length` fail closed with HTTP `413`.
3. **Pillar P3 — Recursive Header Normalization, Boolean `false` Schemas & Registered `$id` (`Spec/HeaderSchemaNormalization.lean`, `Proofs/HeaderSchemaNormalization.lean`):**
   - **`H4` (`CVE-2026-84428` / `GHSA-9q9j-q6p8-xq58`, commit `179619c8e99d`) & `M2`:** Grounded in RFC 9110 §5.1 case-insensitive HTTP field names [2], proves by structural induction over recursive header-schema trees (`FastifyCodeCert.Proofs.P3.fcNormalizeHeaderTreeClean_all_lower`, `FastifyCodeCert.Proofs.P3.h4_clean_satisfies_spec`, `FastifyCodeCert.Proofs.P3.h4_clean_rejects_violated_dependency`) that `lowerCaseHeadersSchema` eliminates every uppercase ASCII byte (`65..90`) across `properties`, `required`, Draft 7 `dependencies`, `dependentRequired`, `dependentSchemas`, and nested combinators.
   - **`H5` (`CVE-2026-84469` / `GHSA-hwr6-493r-vm6h`, commits `7de6e8169777` + `ad3c4b1486e0`):** Proves `FastifyCodeCert.Proofs.P3.h5_clean_satisfies_spec` and `FastifyCodeCert.Proofs.P3.h5_clean_compiles_and_rejects_bool_false`, guaranteeing explicit `!== undefined` schema selection compiles boolean `false` schemas across `headers`, `body`, `querystring`, `query`, `params`, and `body.content` to unconditionally reject requests.
   - **`H6` (`CVE-2026-147708` / `GHSA-5qj4-j8jg-phhx`, commit `bfdf530c5bc3`):** Proves `FastifyCodeCert.Proofs.P3.h6_clean_satisfies_spec`, `FastifyCodeCert.Proofs.P3.h6_clean_strips_root_id_without_external_ref`, and `FastifyCodeCert.Proofs.P3.h6_clean_rejects_violated_registered_id_header`, showing that stripping root `$id` from normalized header schemas without external `$ref` forces compilation of the case-normalized tree rather than reusing an un-normalized `addSchema()` entry.
4. **Pillar P4 — `handlerTimeout` Ownership, HTTP/2 Trailers & `propertyNames` (`Spec/TimeoutTrailerGuard.lean`, `Proofs/TimeoutTrailerGuard.lean`):**
   - **`H7` (`CVE-2026-147697` / `GHSA-fqjj-x8w6-f5vq` + `CVE-2026-120216` / `GHSA-3qgw-9275-xf8w`, commits `c2d5c8d30a89` + `15fbadfcd96b`):** Proves `FastifyCodeCert.Proofs.P4.h7_clean_satisfies_spec`, `FastifyCodeCert.Proofs.P4.h7_clean_aborts_streaming_timeout_without_crash`, `FastifyCodeCert.Proofs.P4.h7_clean_discards_stale_onsend_payload`, and operational reachability safety `FastifyCodeCert.Proofs.P4.h7_clean_obs_safe`: once `handlerTimeout` fires, in-flight streaming responses abort via `reply.raw.destroy(err)`, active `onError` hooks are yielded to without `FST_ERR_SEND_INSIDE_ONERR`, and stale `onSend`/thenable payloads are discarded.
   - **`H8` (`CVE-2026-92081` / `GHSA-4mh8-r7rc-xpvc` + `CVE-2026-107832` / `GHSA-389g-gv7q-r4x8`, commits `ad06a4c3fe8a` + `3241fbd2f10a`):** Grounded in RFC 9113 §8.2.2 forbidding connection-specific `Transfer-Encoding` headers on HTTP/2 [3] and RFC 9110 case-insensitive header names [2], proves `FastifyCodeCert.Proofs.P4.h8_clean_satisfies_spec`, `FastifyCodeCert.Proofs.P4.h8_clean_http2_trailer_no_te_chunked`, `FastifyCodeCert.Proofs.P4.h8_clean_http1_trailer_sets_te_chunked`, and NIST SHA-256 anchor `FastifyCodeCert.Proofs.P4.fc_crypto_prim_nist_anchored` (`ConstellationCore.CryptoPrim`).
5. **Pillar P5 — Compositional Safety, Dual-TCB & Non-Vacuity (`Proofs/Compositional.lean`, `BugInjection/All.lean`):**
   - Proves the universal four-pillar capstone conjunction `FastifyCodeCert.Proofs.Compositional.fy09_fastify_four_pillar_crown`, Anti-Goodhart Dual-TCB dominance `FastifyCodeCert.Proofs.Compositional.fy10_dual_tcb_dominance` and gaming refutation `FastifyCodeCert.Proofs.Compositional.fy10_anti_goodhart_gaming_refuted`, pairwise disjointness of all ten witness slots `FastifyCodeCert.Proofs.Compositional.pairwise_witness_slots_disjoint` (`ConstellationCore.PairwiseWitness`), batch certification `FastifyCodeCert.Proofs.Compositional.batch_pillar_flags_all_ok` (`ConstellationCore.CertComb`), chunk-window slice containment `FastifyCodeCert.Proofs.Compositional.body_chunk_window_safe` (`ConstellationCore.ByteSec`), parity agreement `FastifyCodeCert.Proofs.Compositional.parity_rows_exact_agreement` (`ConstellationCore.BugCert`), and master ten-slot disproof `FastifyCodeCert.BugInjection.all_ten_reversions_disproved`.

---

## 3. Exhaustive Per-Module Axiom Audit (`lean/VerifyAxioms.lean`)

All `120` public project-owned theorems are pinned via `#guard_msgs (whitespace := lax) in #print axioms` in `lean/VerifyAxioms.lean` with **`119` zero-axiom `[]`**, **`1` `[propext]`**, and **`0` occurrences of `Classical.choice`, `Quot.sound`, `sorryAx`, or `native_decide`**:

| Module Namespace | Public Theorems | Zero-Axiom `[]` | `[propext]` Only | Disallowed Axioms |
| :--- | :---: | :---: | :---: | :---: |
| `FastifyCodeCert.Proofs.P1` | `9` | `9` | `0` | `0` |
| `FastifyCodeCert.Proofs.P2` | `11` | `11` | `0` | `0` |
| `FastifyCodeCert.Proofs.P3` | `13` | `13` | `0` | `0` |
| `FastifyCodeCert.Proofs.P4` | `11` | `11` | `0` | `0` |
| `FastifyCodeCert.Proofs.Compositional` | `8` | `8` | `0` | `0` |
| `FastifyCodeCert.Spec.VectorSchema` | `2` | `1` | `1` | `0` |
| `FastifyCodeCert.BugInjection.Historical.H1`–`H8` | `53` | `53` | `0` | `0` |
| `FastifyCodeCert.BugInjection.Mutants.M1`–`M2` | `12` | `12` | `0` | `0` |
| `FastifyCodeCert.BugInjection` (`All.lean`) | `1` | `1` | `0` | `0` |
| **Total Project-Owned Public Theorems** | **`120`** | **`119`** | **`1`** | **`0`** |

---

## 4. Live Node.js Parity, Isolated CVE-Reintro & Disjoint Exports

1. **Origin-Locked Native Node.js Parity (`160/160`, `r = 1.0`, `max_abs_drift = 0.0`):** `harness/loader.ts` loads unmodified `third_party/fastify/fastify.js` and `lib/*.js` directly in Node.js `v26.14.0` while resolving Fastify's runtime dependencies strictly from `harness/node_modules/` (`0` `node_modules` inside `third_party/`, `fastify` banned from `harness/package.json`). `harness/test_parity.ts` executes all `160` golden vectors (`20` per advisory `H1`–`H8`, `80` accept + `80` reject) across real HTTP/2 sessions, TCP disconnect sockets, chunked `rawBody` streams, Ajv schema validators, and live `handlerTimeout` timers (`33` live Fastify `.js` files loaded, `loaded_fastify_version = "5.12.10"`, `mismatch_count = 0`).
2. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`10/10 PASS_BUG_CAUGHT`):** Every unified reverse diff in `patches/{H1..H8,M1,M2}_revert.diff` passes `git -C third_party/fastify apply --check` and executes inside an ephemeral `TemporaryDirectory()` managed by `rc trust-audit cve-reintro` (`live_repo_unchanged = true`). `scripts/run_ts_witness.py` hydrates `<TempDir>/harness/node_modules` offline via `npm ci --offline --no-audit --no-fund` and scrubs `WITNESS_*` tokens on any syntax/compile/import/runtime failure (`5/5` hard-negative scrubber self-tests passing).
3. **Public HF Export vs. Holdout Harbor `1.3` Seeds (`0` Overlap):** `artifacts/hf_bug_injection_export.json` emits `10` schema-homogeneous rows (`language = "javascript"`, `domain = "nodejs_http_framework_security"`, `auto_embargo_latched = false`), while `artifacts/codecert_bench_seeds.json` (`schema_version = "codecert-bench-seeds-v1.3"`) isolates `4` strictly disjoint `R1`–`R4` Harbor `1.3` seeds (`R1` `lib/four-oh-four.js` `CVE-2026-76169`, `R2` `lib/request.js` `CVE-2026-16732`, `R3` `lib/content-type.js` `CVE-2026-33806`, `R4` `lib/error-status.js` + `lib/handle-request.js` commit `35c8494c0975`) passing read-only `audit_seeds.py --strict` with `0` overlaps and `0` errors.

---

## 5. References

1. Leonardo de Moura and Sebastian Ullrich, "The Lean 4 Theorem Prover and Programming Language," *Automated Deduction -- CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, Springer, 2021. DOI: `10.1007/978-3-030-79876-5_37`.
2. Roy T. Fielding, Mark Nottingham, and Julian Reschke, "HTTP Semantics," IETF RFC 9110, June 2022. DOI: `10.17487/RFC9110`.
3. Martin Thomson and Cory Benfield, "HTTP/2," IETF RFC 9113, June 2022. DOI: `10.17487/RFC9113`.
4. Roy T. Fielding, Mark Nottingham, and Julian Reschke, "HTTP/1.1," IETF RFC 9112, June 2022. DOI: `10.17487/RFC9112`.
5. Leonardo de Moura and Nikolaj Bjørner, "Z3: An Efficient SMT Solver," *Tools and Algorithms for the Construction and Analysis of Systems (TACAS 2008)*, Lecture Notes in Computer Science, vol. 4963, pp. 337–340, Springer, 2008. DOI: `10.1007/978-3-540-78800-3_24`.
6. Matteo Collina, Tomas Della Vedova, and Fastify Contributors, "Fastify: Fast and low overhead web framework, for Node.js (v5.12.10)," GitHub repository, 2026. URL: `https://github.com/fastify/fastify`.
7. Jordan D. Endres, "ConstellationCore: Pure-Init Lean 4.37.0 13-Pillar Shared Proof Canon, ByteSec, AbstractEqSat, MemLayout, Consensus, WireJson, PairwiseWitness, BugCert, RatInterval, Offline Amalgamation & Binder-Modulo Proof Hypergraph," Version 1.7.0, Zenodo, 2026. DOI: `10.5281/zenodo.25640207`.

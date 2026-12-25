# Trusted Computing Base & Human-Audit Boundary (`docs/TRUSTED_BASE.md`)

`FastifyCodeCert` partitions human-audited Tier-1 security specifications, line-anchored Tier-2
executable models, machine-checked Pure-`Init` Lean `4.37.0` proofs, origin-locked Native Node.js
+ Python verification harnesses, and vendored shared proof libraries under a strict
**post-freeze Anti-Goodhart Dual-TCB accounting contract** computed directly from
[`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json) after freezing
all `.lean`, `.ts`, and `.py` source files.

## 1. Anti-Goodhart Dual-TCB Partition (`56` Frozen Code Files)

To prevent TCB denominator inflation ("Goodharting") via vendored shared libraries,
[`scripts/trust_audit.py`](../scripts/trust_audit.py) enforces **`anti_goodhart_vendor_excluded = true`**:
the verbatim vendored `ConstellationCore v1.7.0` canon (`4,806` stripped code LOC; `5,968` raw lines)
is **strictly excluded** from both the numerator and denominator of the project-owned Tier-1 audit
budget (`<= 5.00%`). Both the strict 4-strata project-owned partition and the 5-strata full-repository
sum are reported transparently below.

### 1.1 Strict 4-Strata Project-Owned Partition (`6,935` LOC across `55` Project Files)

| Stratum | Scope & Files | Code LOC | Share of Project LOC | Human Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Stratum 1 — Tier-1 Security Spec** | [`lean/FastifyCodeCert/Spec/SecuritySpec.lean`](../lean/FastifyCodeCert/Spec/SecuritySpec.lean) (`1` file, `8` Tier-1 predicates covering `H1`–`H8`, `0` orphaned) | **57** | **0.8219%** (`<= 5.00%`) | Direct line-by-line human review (`1.1059%` of `5,154` Lean+Python LOC; `1.8799%` of `3,032` project Lean LOC; `0` imports, `0` forbidden holes) |
| **Stratum 2 — Tier-2 Executable Models** | `lean/FastifyCodeCert/Spec/{Http2StreamLifecycle,BodyMemoryBounds,HeaderSchemaNormalization,TimeoutTrailerGuard,VectorSchema}.lean` (`5` files) | **677** | **9.7621%** | Line-anchored semantic correspondence vs. pinned `v5.12.10` + `160/160` live Node.js golden-vector parity |
| **Stratum 3 — Disjoint Lean Proofs** | `Proofs/*.lean` (`5` files), `BugInjection/{All,Historical/H1..H8/*,Mutants/M1..M2/*}.lean` (`31` files), `{FastifyCodeCert,Challenge,VerifyAxioms,EmitGoldenVectors}.lean` (`4` files) (`40` files) | **2,298** | **33.1363%** | Machine-checked by **5/5** independent Lean `4.37.0` kernels (`120` project public theorems: `119 []`, `1 [propext]`; `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) |
| **Stratum 4 — Safe Host Code** | `3` strict TypeScript files (`1,781` LOC, `tsc --noEmit` `0` errors, `0` `@ts-ignore`) + `6` Python pre-lock/runner/audit/verifier/test files (`2,122` LOC, `ruff` + `ty` clean) (`9` files) | **3,903** | **56.2797%** | Live origin-locked Node.js parity (`160/160`, `r = 1.0`), isolated `TemporaryDirectory()` CVE-reintro (`10/10`), Z3 `5.5.0` pre-lock & `19/19` hard-negative self-tests |
| **Project-Owned Disjoint Sum** | **`57 + 677 + 2,298 + 3,903 = 6,935` LOC (`55` project files)** | **6,935** | **100.0000%** | **Combined Tier-1 + Tier-2 manual audit surface: `734 / 6,935 = 10.5840%`** |

### 1.2 Full 5-Strata Repository Total (`11,741` LOC across `56` Code Files)

| Stratum | Scope & Files | Code LOC | Share of Full Repo | Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Strata 1–4 — Project-Owned Code** | All `55` project-owned `.lean`, `.ts`, and `.py` files | **6,935** | **59.0665%** | Tier-1 (`57`), Tier-2 (`677`), Disjoint Proofs (`2,298`), Safe Host (`3,903`) |
| **Stratum 5 — Vendored Canon (Excluded from Tier-1 Denominator)** | [`lean/Vendor/ConstellationCoreSingle.lean`](../lean/Vendor/ConstellationCoreSingle.lean) (`ConstellationCore v1.7.0`, verbatim unmodified, `265,672 B`, `5,968` raw lines, Zenodo `10.5281/zenodo.25640207`) | **4,806** | **40.9335%** | SHA-256 pinned in [`artifacts/constellation_core_pin.json`](../artifacts/constellation_core_pin.json) (`f1261bfb...169b`); machine-checked under the same `5/5` Lean `4.37.0` kernels |
| **5-Strata Full-Repo Sum** | **`6,935 + 4,806 = 11,741` LOC (`56` frozen code files)** | **11,741** | **100.0000%** | **Full-repo Tier-1 ratio: `57 / 11,741 = 0.4855%`** (informational only; gate enforced strictly on `0.8219%` and `1.1059%`) |

- **Security Scans (`artifacts/trust_boundary_report.json`):** `violation_count = 0` across all `47` positive `.lean` files (`0` `sorry`/`sorryAx`/`admit`/`axiom`/`native_decide`), all `3` `.ts` harness files (regex-literal + `${...}` template-interpolation-aware lexer with fail-closed EOF state check rejecting `eval(`, `new Function(`, `execSync(`, `spawnSync(`, static/dynamic `child_process`/`vm`/`worker_threads` imports, `@ts-ignore`, `@ts-expect-error`), and all `6` `.py` files (Python AST + `tokenize` scanner rejecting `eval`/`exec`/`compile`/`__import__`/`os.system`/`os.popen`/`pickle.loads`/`shell=True`).
- **Hard-Negative Self-Tests (`14/14` Dual-TCB + `5/5` Witness Scrubber):** All `14` scanner self-tests (including `anti_goodhart_vendor_excluded`, Lean primed-ident & char-literal holes, TS regex + `${...}` template-interpolation `eval`, and Python `tokenize` + `shell=True`) and all `5` witness-scrubber self-tests pass deterministically.

### 1.3 Exact Reconciliation vs. `rc trust-audit boundary`

Both [`scripts/trust_audit.py`](../scripts/trust_audit.py) (`artifacts/trust_boundary_report.json`) and
`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty`
([`artifacts/rc_trust_boundary_receipt.json`](../artifacts/rc_trust_boundary_receipt.json)) report
`0` `sorry`, `0` critical Lean holes, and `beta_audit = 0.0000%` (`PASS_BOUNDARY_WITHIN_BUDGET`),
with **exact `0`-LOC delta on Lean + Python**:

| Metric | `scripts/trust_audit.py` | `rc trust-audit boundary` | Exact Delta & Explanation |
| :--- | :---: | :---: | :--- |
| **Files Scanned** | `56` (`47` Lean + `3` `.ts` + `6` Python) | `53` (`47` Lean + `6` Python) | **`+3` files** — `scripts/trust_audit.py` additionally scans the `3` Safe-Host TypeScript files in `harness/` (`rc` scans Lean/Rust/Go/C/Python) |
| **Lean Code LOC (`47` files)** | `7,838` (`57 + 677 + 2,298 + 4,806`) | `7,838` (`machine_verified_loc`) | **`0` LOC delta** (exact Lean comment-stripping parity across all `47` Lean files) |
| **Safe Host Python LOC (`6` files)** | `2,122` | `2,122` (`safe_host_loc`) | **`0` LOC delta** (exact Python AST docstring-excluding parity across all `6` Python files) |
| **Lean + Python Subtotal (`53` files)** | `9,960` | `9,960` (`total_loc`) | **`0` LOC delta** (`tier1_ratio_lean_python_only_pct = 1.1059% <= 5.00%`) |
| **Safe Host TypeScript LOC (`3` files)** | `1,781` | `0` (not scanned by `rc`) | **`+1,781` LOC** — audited by `scripts/trust_audit.py` (regex + `${...}` template-aware scanner) + `npx tsc --noEmit` (`0` errors) |
| **Full-Repo Code LOC (`56` files)** | `11,741` | `9,960` (`total_loc`) | **`+1,781` LOC** (`+1,781` Safe-Host TypeScript LOC in `harness/`) |

## 2. Per-File Tier-2 Models & Safe Host Breakdown

### 2.1 Tier-2 Executable Models (`677` LOC across `5` Files)

| Tier-2 Model File | Code LOC | Pinned `v5.12.10` Source Anchor | Covered Cases |
| :--- | :---: | :--- | :--- |
| [`lean/FastifyCodeCert/Spec/Http2StreamLifecycle.lean`](../lean/FastifyCodeCert/Spec/Http2StreamLifecycle.lean) | **165** | `lib/reply.js` (`isHttp2ResponseClosed`, `sendStream`, `sendWebStream`, `Reply.prototype.then`) | `H1`, `H2` |
| [`lean/FastifyCodeCert/Spec/BodyMemoryBounds.lean`](../lean/FastifyCodeCert/Spec/BodyMemoryBounds.lean) | **124** | `lib/content-type-parser.js` (`rawBody`, `RAW_BODY_MAX_CHUNKS = 256`, `RAW_BODY_MAX_AVG_CHUNK_SIZE = 16384`) | `H3`, `M1` |
| [`lean/FastifyCodeCert/Spec/HeaderSchemaNormalization.lean`](../lean/FastifyCodeCert/Spec/HeaderSchemaNormalization.lean) | **162** | `lib/validation.js` (`lowerCaseHeadersSchema`, `compileSchemasForValidation`), `lib/schemas.js`, `lib/route.js` | `H4`, `H5`, `H6`, `M2` |
| [`lean/FastifyCodeCert/Spec/TimeoutTrailerGuard.lean`](../lean/FastifyCodeCert/Spec/TimeoutTrailerGuard.lean) | **193** | `lib/route.js`, `lib/hooks.js`, `lib/reply.js`, `lib/wrap-thenable.js`, `lib/error-handler.js`, `lib/discard-payload.js`, `lib/validation.js` | `H7`, `H8` |
| [`lean/FastifyCodeCert/Spec/VectorSchema.lean`](../lean/FastifyCodeCert/Spec/VectorSchema.lean) | **33** | Shared golden-vector JSON serializer consuming `ConstellationCore.WireJson` | `H1`–`H8` |
| **Tier-2 Subtotal** | **677** | **19 SHA-256-Locked Upstream Files (`artifacts/upstream_pin.json`)** | **`160 / 160` Parity (`r = 1.0`)** |

### 2.2 Safe Host Surface Breakdown (`3,903` LOC across `9` Files)

| File | Language | Code LOC | Verification Role |
| :--- | :---: | :---: | :--- |
| [`harness/loader.ts`](../harness/loader.ts) | TypeScript | **227** | Origin-locked live CommonJS loader resolving `third_party/fastify/` verbatim while isolating runtime deps in `harness/node_modules/` (`ORIGIN_LOCK_ERROR`) |
| [`harness/run_witness.ts`](../harness/run_witness.ts) | TypeScript | **658** | Live `10/10` multi-clause `WITNESS_*` runner with scoped `uncaughtException` & fail-closed runtime-error exit (`rc = 2`) |
| [`harness/test_parity.ts`](../harness/test_parity.ts) | TypeScript | **896** | Live `160/160` differential parity runner driving unmodified `fastify/fastify@v5.12.10` (`33` `.js` files) |
| [`scripts/export_artifacts.py`](../scripts/export_artifacts.py) | Python | **612** | Deterministic generator for pins, `BugInjection/` metadata, HF export, Harbor seeds & `comparator.json` |
| [`scripts/run_ts_witness.py`](../scripts/run_ts_witness.py) | Python | **168** | Isolated `<TempDir>` offline `npm ci` hydrator + `TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS` scrubber (`5/5` self-tests) |
| [`scripts/trust_audit.py`](../scripts/trust_audit.py) | Python | **582** | Anti-Goodhart Dual-TCB scanner (regex + `${...}` TS lexer, Lean lexer, Python AST) & `14/14` self-tests |
| [`scripts/verify_all.py`](../scripts/verify_all.py) | Python | **165** | Deterministic single-entrypoint `--strict` verifier (`--stop-file` / `--wall-budget-sec` `rc = 3`) |
| [`scripts/z3_prelock.py`](../scripts/z3_prelock.py) | Python | **302** | Z3 `5.5.0` pre-lock proving `10/10` `PROVED_UNSAT` (`FY01`–`FY10`) + `8/8` `WITNESS_SAT` (`W1`–`W8`) + benign & Anti-Goodhart checks |
| [`tests/test_fastify.py`](../tests/test_fastify.py) | Python | **293** | Fail-closed `pytest` suite locking pins, axioms, Z3 pre-lock, live parity, 3-way patch hashes, Harbor seeds, TCB & hygiene |

## 3. Modeling Boundaries & Explicit Assumptions

1. **Lean `4.37.0` Kernel & Palomar Replay:** All `120` project public theorems (`119 []`, `1 [propext]`) and vendored `ConstellationCore v1.7.0` theorems compile in Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorryAx`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), and all `66` headline pins in `lean/Challenge.lean` (`65 []`, `1 [propext]`) replay across `5/5` independent kernels.
2. **Runtime & Dependency Isolation TCB:** We trust Node.js `v26.14.0`, V8, `node:http`, `node:http2`, `node:stream`, and Fastify's pinned runtime dependencies installed strictly in `harness/node_modules/` (never `fastify` itself; `0` `node_modules` inside `third_party/fastify/`). `harness/loader.ts` enforces fail-closed `ORIGIN_LOCK_ERROR` containment so every Fastify core module (`fastify.js` and `lib/*.js`) executes verbatim from `third_party/fastify/` and asserts `package.json` `name === "fastify"` and `version === "5.12.10"`.
3. **Model-to-JavaScript Correspondence:** Live differential parity (`160/160`, `r = 1.0`, `max_abs_drift = 0.0`) across `33` loaded Fastify source files and `10/10` isolated `TemporaryDirectory()` CVE-reintroduction kills ground the Tier-2 Lean models empirically against unmodified `v5.12.10` source code, rather than providing a mechanized JavaScript-to-Lean compiler equivalence proof.
4. **Scoped Invariants & Explicit Exclusions:** Formal proofs cover the exact patched security properties for `H1`–`H8` and `M1`–`M2`. Ecosystem plugins (`@fastify/cors`, `@fastify/cookie`, `@fastify/static`, `@fastify/jwt`), external `$ref` resolution (which intentionally emits `FSTSEC002`/`FSTSEC003` warnings rather than mutating shared schemas), and the four holdout Harbor `1.3` seed surfaces (`R1` `four-oh-four.js`, `R2` `request.js` `trustProxy`, `R3` `content-type.js`, `R4` `error-status.js` / `handle-request.js`) are excluded from Phase 1 proof scope.

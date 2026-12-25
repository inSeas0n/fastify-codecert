<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="FastifyCodeCert v1.0.0: Pure-Init Lean 4.37.0 and Native Node.js Real-Code Formal Verification Suite for fastify/fastify v5.12.10" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25640207) · [`undici-codecert`](https://doi.org/10.5281/zenodo.25631995) · [`urllib3-codecert`](https://doi.org/10.5281/zenodo.25482278) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# FastifyCodeCert: Pure-Init Lean 4.37.0 & Native Node.js Verification Suite for `fastify/fastify` (`v5.12.10`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![Node Parity](https://img.shields.io/badge/Node.js%20Parity-160%2F160%20(r%3D1.0)-7C3AED)](artifacts/parity_report.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-10%2F10%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-0.8219%25-C5221F)](docs/TRUSTED_BASE.md)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20CC0%20%7C%20CC--BY--4.0-465366)](LICENSE)

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`)
real-code formal verification and `BugInjection/` disproof suite targeting **`fastify/fastify`**
pinned read-only at **`v5.12.10`** (commit `b6effe0d948fc048c6e24fb98e9c3be5655e73e8`, `MIT`,
`0` `node_modules` in `third_party/`). Consumes verbatim **`ConstellationCore v1.7.0`**
(`10.5281/zenodo.25640207`) across `7/13` pillars (`BugCert`, `ByteSec`, `CertComb`, `CryptoPrim`,
`PairwiseWitness`, `Protocol`, `WireJson`) and drives unmodified upstream JavaScript via an
origin-locked Node.js `v26.14.0` harness (`CLEAR_PUBLIC_PATCHED_UPSTREAM`).

## Key Verified Results

| Gate | Measured Result | Artifact |
| :--- | :--- | :--- |
| **Lean 4.37.0 (`lean/`)** | **104 / 104** jobs (`47` modules: `46` project + `1` vendored `Core v1.7.0`), **120** project public theorems (`119 []`, `1 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) | [`VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Z3 5.5.0 Pre-Lock** | **10 / 10 `PROVED_UNSAT`** (`FY01`–`FY10`) + **8 / 8 `WITNESS_SAT`** (`W1`–`W8`) + `M1`–`M2` + benign non-vacuous & Anti-Goodhart gaming detection (`SAT`) | [`z3_prelock_report.json`](artifacts/z3_prelock_report.json) |
| **Palomar 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **66** `#guard_msgs` pins (`65 []`, `1 [propext]`) | [`comparator.json`](comparator.json) |
| **Live Node.js Parity** | **160 / 160** vectors (`20`/advisory, `80` accept / `80` reject, `r = 1.0`, `max_abs_drift = 0.0`, `33` live Fastify `.js` files, `tsc --noEmit` `0` errors) | [`parity_report.json`](artifacts/parity_report.json) |
| **`BugInjection/` & CVE-Reintro** | **10 / 10** disproofs (`H1`–`H8` + `M1`–`M2`, `0 sorry`) + **10 / 10 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`) | [`rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) |
| **Anti-Goodhart Dual TCB** | **Tier-1:** `57` LOC (**`0.8219%`** `<= 5.00%` of `6,935` project LOC; `1.1059%` Lean+Py, `0`-LOC delta vs. `rc`) · **Vendor (`4,806`):** excl. (`11,741` full, `0.4855%`) | [`TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) |
| **Controls & Exports** | **10 / 10** `lean/neg/neg_*.lean` fail (`rc = 1`); **14 / 14** `trust_audit` + **5 / 5** scrubber self-tests; **19** pinned files; **10** HF rows + **4** Harbor `1.3` seeds (`R1`–`R4`) | [`REPORT.md`](docs/REPORT.md) |

## `10 / 10` Certified Advisory & Mutant Matrix (`v5.12.10`)

| ID | Advisory / Commit | Target Upstream Surface (`third_party/fastify/`) | Security Invariant | `WITNESS_*` Token (`10/10` Caught) |
| :---: | :--- | :--- | :--- | :--- |
| `H1` | `CVE-2026-154395` / `GHSA-7qrp-hgc9-5878` (`dec78fcf`) | `lib/reply.js` | Release/cancel Node & Web streams immediately after HTTP/2 `RST_STREAM` | `WITNESS_H1_HTTP2_STREAM_RESET_PAYLOAD_LEAK` |
| `H2` | `CVE-2026-133326` / `GHSA-xf8g-mcp2-r5vm` (`e9852106`) | `lib/reply.js` | Never resolve `Reply.prototype.then` on premature disconnect before `this.sent` | `WITNESS_H2_EARLY_DISCONNECT_AUTH_BYPASS` |
| `H3` | `CVE-2026-135218` / `GHSA-5jx6-q7gq-p2vm` (`3f090ce5`) | `lib/content-type-parser.js` | Coalesce tiny chunk piles (`>= 256` chunks, avg `< 16 KiB`) in `rawBody()` | `WITNESS_H3_TINY_CHUNK_MEMORY_AMPLIFICATION` |
| `H4` | `CVE-2026-84428` / `GHSA-9q9j-q6p8-xq58` (`179619c8`) | `lib/validation.js` | Recursively lowercase `headers` keys across `dependencies` & nested combinators | `WITNESS_H4_HEADER_SCHEMA_CASE_BYPASS` |
| `H5` | `CVE-2026-84469` / `GHSA-hwr6-493r-vm6h` (`7de6e816`, `ad3c4b14`) | `lib/schemas.js`, `lib/route.js`, `lib/validation.js` | Compile boolean `false` request schemas via explicit `!== undefined` checks | `WITNESS_H5_BOOLEAN_FALSE_SCHEMA_BYPASS` |
| `H6` | `CVE-2026-147708` / `GHSA-5qj4-j8jg-phhx` (`bfdf530c`) | `lib/validation.js` | Strip root `$id` from normalized `headers` schema without external `$ref` | `WITNESS_H6_REGISTERED_ID_HEADER_BYPASS` |
| `H7` | `CVE-2026-147697` / `GHSA-fqjj`, `CVE-2026-120216` / `GHSA-3qgw` | `lib/route.js`, `lib/hooks.js`, `lib/reply.js`, `lib/error-handler.js` | Guard `handlerTimeout` on streaming `headersSent`, `onError`, and stale `onSend` | `WITNESS_H7_HANDLER_TIMEOUT_UNCAUGHT_DOS` |
| `H8` | `CVE-2026-92081` / `GHSA-4mh8`, `CVE-2026-107832` / `GHSA-389g` | `lib/reply.js`, `lib/validation.js` | Omit `Transfer-Encoding: chunked` on HTTP/2 trailers; lowercase `propertyNames` | `WITNESS_H8_HTTP2_TRAILER_AND_PROPNAMES_BYPASS` |
| `M1` | Structural Mutant (`3f090ce5`) | `lib/content-type-parser.js` | Enforce streaming `receivedLength > limit` (`413`) without `Content-Length` | `WITNESS_M1_BODYLIMIT_STREAM_OVERFLOW_MUTANT` |
| `M2` | Structural Mutant (`179619c8`) | `lib/validation.js` | Lowercase `required` header names inside `lowerCaseHeadersSchema` | `WITNESS_M2_REQUIRED_HEADER_LOWERCASE_MUTANT` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (fastify-codecert/)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
Push-Location harness; npx --no-install tsc --noEmit; Pop-Location
node harness/test_parity.ts
node harness/run_witness.ts --case ALL
python -B scripts/trust_audit.py boundary --repo . --self-test --pretty
python -B scripts/verify_all.py --strict --pretty
uv run --no-project --with pytest pytest tests/ -v -p no:cacheprovider
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI assistance from **Gemini 4 Neon (XHigh)**; all Z3 `5.5.0` pre-locks, Pure-`Init` Lean `4.37.0` proofs, `BugInjection/` disproofs, `lean/neg/` refutations, origin-locked live Node.js parity runs, isolated `TemporaryDirectory()` CVE-reintroduction checks, and `5/5` independent kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `fastify/fastify` remains under `MIT`.
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by Fastify, OpenJS Foundation, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.

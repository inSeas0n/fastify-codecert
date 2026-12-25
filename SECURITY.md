# Security Policy

## Scope

`FastifyCodeCert` (`fastify-codecert`) is a defensive formal verification and
bug-reintroduction benchmark suite targeting already-patched 2026 security
advisories in `fastify/fastify` pinned read-only at release tag `v5.12.10`
(commit `b6effe0d948fc048c6e24fb98e9c3be5655e73e8`, `MIT`).

All eight historical advisory cases (`H1`–`H8`: `CVE-2026-154395`,
`CVE-2026-133326`, `CVE-2026-135218`, `CVE-2026-84428`, `CVE-2026-84469`,
`CVE-2026-147708`, `CVE-2026-147697` / `CVE-2026-120216`, and
`CVE-2026-92081` / `CVE-2026-107832`), two structural mutants (`M1`–`M2`), and
four disjoint Harbor `1.3` seeds (`R1`–`R4`) correspond exclusively to publicly
disclosed, upstream-remediated Fastify vulnerabilities and defense-in-depth
guards. This repository contains zero exploit payloads targeting unpatched
code, zero remote scanners, and zero zero-day disclosures
(`status: "CLEAR_PUBLIC_PATCHED_UPSTREAM"`, `auto_embargo_latched: false`,
`zero_day_embargo_triggered: false`).

## Reporting Upstream `fastify/fastify` Vulnerabilities

If you discover a new or unpatched security vulnerability in `fastify/fastify`,
please report it privately to the upstream Fastify / OpenJS Foundation security
team using the official private reporting channels:

- **Upstream Private Vulnerability Reporting (GitHub):** https://github.com/fastify/fastify/security/advisories/new
- **Upstream Security Policy & Advisories:** https://github.com/fastify/fastify/security
- **Upstream Repository:** https://github.com/fastify/fastify

Do **not** open a public GitHub issue or public pull request for an unpatched
upstream `fastify/fastify` vulnerability.

## Reporting Issues in This Verification Suite

For bugs in the Lean 4 specifications, proofs, Node.js parity harness, or audit
scripts in this repository, please contact Jordan D. Endres via
https://jordanendres.com or open an issue on this repository once published.

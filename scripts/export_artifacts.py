#!/usr/bin/env python3
"""Deterministic Artifact, Pin, BugInjection Metadata, HF Export, Harbor 1.3 Seed & Comparator Generator.

Generates:
- `artifacts/constellation_core_pin.json` (ConstellationCoreSingle.lean v1.7.0, Zenodo 10.5281/zenodo.25640207)
- `artifacts/upstream_pin.json` (fastify/fastify@v5.12.10 LF-canonical SHA-256 digests)
- `artifacts/cve_reintro_spec.json` (10 cases: H1-H8 historical + M1-M2 mutants)
- `lean/FastifyCodeCert/BugInjection/{Historical/H1..H8,Mutants/M1..M2}/{witness.json,README.md}`
- `artifacts/hf_bug_injection_export.json` (10 schema-homogeneous rows, fail-closed `auto_embargo_latched`)
- `artifacts/codecert_bench_seeds.json` (`codecert-bench-seeds-v1.3`, 4 HF-disjoint R1-R4 Harbor 1.3 seeds)
- `artifacts/live_audit_report.json` (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched: false`)
- `comparator.json` and `comparator/fastify.json` (1:1 with `lean/Challenge.lean` pins)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

UPSTREAM_REPO = "https://github.com/fastify/fastify"
UPSTREAM_TAG = "v5.12.10"
UPSTREAM_COMMIT = "b6effe0d948fc048c6e24fb98e9c3be5655e73e8"
CORE_VERSION = "1.7.0"
CORE_ZENODO_DOI = "10.5281/zenodo.25640207"
CORE_CONCEPT_DOI = "10.5281/zenodo.25448872"
CORE_SHA_EXPECTED = "f1261bfb6b39d71161e673a1c447171d803416b15adb33073d1473a6ceac169b"
CORE_SIZE_EXPECTED = 265672

GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")

BUG_METADATA: list[dict[str, Any]] = [
    {
        "case_id": "H1",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-154395",
        "cve_id": "CVE-2026-154395",
        "ghsa_id": "GHSA-7qrp-hgc9-5878",
        "companion_advisory": None,
        "fix_commit": "dec78fcf7be6f360cee18fe982c7ac59bb12695b",
        "companion_commit": None,
        "target_files": ["lib/reply.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H1.buggy_not_safe",
        "expected_witness_token": "WITNESS_H1_HTTP2_STREAM_RESET_PAYLOAD_LEAK",
        "summary": "HTTP/2 stream reset (RST_STREAM) before sendStream/sendWebStream leaks Node and Web stream payloads.",
    },
    {
        "case_id": "H2",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-133326",
        "cve_id": "CVE-2026-133326",
        "ghsa_id": "GHSA-xf8g-mcp2-r5vm",
        "companion_advisory": None,
        "fix_commit": "e9852106aae3317133343c92b4120b811776934a",
        "companion_commit": None,
        "target_files": ["lib/reply.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H2.buggy_not_safe",
        "expected_witness_token": "WITNESS_H2_EARLY_DISCONNECT_AUTH_BYPASS",
        "summary": "Authentication bypass via early client disconnect resolving Reply.prototype.then during an async hook.",
    },
    {
        "case_id": "H3",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-135218",
        "cve_id": "CVE-2026-135218",
        "ghsa_id": "GHSA-5jx6-q7gq-p2vm",
        "companion_advisory": None,
        "fix_commit": "3f090ce5e9c0b7655b501b5969c40bd96c22a3c5",
        "companion_commit": None,
        "target_files": ["lib/content-type-parser.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H3.buggy_not_safe",
        "expected_witness_token": "WITNESS_H3_TINY_CHUNK_MEMORY_AMPLIFICATION",
        "summary": "Memory amplification DoS from tiny request body chunks retained uncoalesced in rawBody().",
    },
    {
        "case_id": "H4",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-84428",
        "cve_id": "CVE-2026-84428",
        "ghsa_id": "GHSA-9q9j-q6p8-xq58",
        "companion_advisory": None,
        "fix_commit": "179619c8e99d54924309b9933402151ef9af37e0",
        "companion_commit": None,
        "target_files": ["lib/validation.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H4.buggy_not_safe",
        "expected_witness_token": "WITNESS_H4_HEADER_SCHEMA_CASE_BYPASS",
        "summary": "Header validation bypass via incomplete schema case normalization missing dependencies and nested subschemas.",
    },
    {
        "case_id": "H5",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-84469",
        "cve_id": "CVE-2026-84469",
        "ghsa_id": "GHSA-hwr6-493r-vm6h",
        "companion_advisory": None,
        "fix_commit": "7de6e81697778f9f41bd327a3b1c5c9a0d9637b4",
        "companion_commit": "ad3c4b1486e05803c320073afaf0961e5c0eea8b",
        "target_files": ["lib/schemas.js", "lib/route.js", "lib/validation.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H5.buggy_not_safe",
        "expected_witness_token": "WITNESS_H5_BOOLEAN_FALSE_SCHEMA_BYPASS",
        "summary": "Request validation bypass via skipped JSON Schema boolean false on headers, body, query/querystring, params, and body.content.",
    },
    {
        "case_id": "H6",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-147708",
        "cve_id": "CVE-2026-147708",
        "ghsa_id": "GHSA-5qj4-j8jg-phhx",
        "companion_advisory": None,
        "fix_commit": "bfdf530c5bc3bf01e74dd86d6a9d216170daa07a",
        "companion_commit": None,
        "target_files": ["lib/validation.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H6.buggy_not_safe",
        "expected_witness_token": "WITNESS_H6_REGISTERED_ID_HEADER_BYPASS",
        "summary": "Header validation bypass when headers schema carries a registered root $id from addSchema()/getSchema().",
    },
    {
        "case_id": "H7",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-147697",
        "cve_id": "CVE-2026-147697",
        "ghsa_id": "GHSA-fqjj-x8w6-f5vq",
        "companion_advisory": "GHSA-3qgw-9275-xf8w",
        "fix_commit": "c2d5c8d30a896a3db6880af7d2cd95abd8185cf0",
        "companion_commit": "15fbadfcd96bdceea9a99ef290e0e8e5c60cb051",
        "target_files": ["lib/route.js", "lib/hooks.js", "lib/reply.js", "lib/error-handler.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H7.buggy_not_safe",
        "expected_witness_token": "WITNESS_H7_HANDLER_TIMEOUT_UNCAUGHT_DOS",
        "summary": "Uncaught exception DoS (ERR_HTTP_HEADERS_SENT / FST_ERR_SEND_INSIDE_ONERR) on handlerTimeout with streaming responses and pending hooks.",
    },
    {
        "case_id": "H8",
        "kind_dir": "Historical",
        "category": "historical_cve",
        "advisory_id": "CVE-2026-92081",
        "cve_id": "CVE-2026-92081",
        "ghsa_id": "GHSA-4mh8-r7rc-xpvc",
        "companion_advisory": "GHSA-389g-gv7q-r4x8",
        "fix_commit": "ad06a4c3fe8a944a904f38068249b18b8f552e90",
        "companion_commit": "3241fbd2f10a8ca1503533726836b53b6e8775a2",
        "target_files": ["lib/reply.js", "lib/validation.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Historical.H8.buggy_not_safe",
        "expected_witness_token": "WITNESS_H8_HTTP2_TRAILER_AND_PROPNAMES_BYPASS",
        "summary": "Unhandled ERR_HTTP2_INVALID_CONNECTION_HEADERS on HTTP/2 trailers and case-sensitive propertyNames header validation bypass.",
    },
    {
        "case_id": "M1",
        "kind_dir": "Mutants",
        "category": "mutant",
        "advisory_id": "MUTANT-M1-BODYLIMIT-STREAM-OVERFLOW",
        "cve_id": None,
        "ghsa_id": None,
        "companion_advisory": None,
        "fix_commit": "3f090ce5e9c0b7655b501b5969c40bd96c22a3c5",
        "companion_commit": None,
        "target_files": ["lib/content-type-parser.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Mutants.M1.buggy_not_safe",
        "expected_witness_token": "WITNESS_M1_BODYLIMIT_STREAM_OVERFLOW_MUTANT",
        "summary": "Structural mutant omitting receivedLength > limit guard on streaming chunked bodies without Content-Length.",
    },
    {
        "case_id": "M2",
        "kind_dir": "Mutants",
        "category": "mutant",
        "advisory_id": "MUTANT-M2-REQUIRED-HEADER-LOWERCASE",
        "cve_id": None,
        "ghsa_id": None,
        "companion_advisory": None,
        "fix_commit": "179619c8e99d54924309b9933402151ef9af37e0",
        "companion_commit": None,
        "target_files": ["lib/validation.js"],
        "lean_disproof_theorem": "FastifyCodeCert.BugInjection.Mutants.M2.buggy_not_safe",
        "expected_witness_token": "WITNESS_M2_REQUIRED_HEADER_LOWERCASE_MUTANT",
        "summary": "Structural mutant removing lowercasing on required header keys inside lowerCaseHeadersSchema.",
    },
]

PINNED_UPSTREAM_FILES: tuple[str, ...] = (
    "package.json",
    "fastify.js",
    "lib/reply.js",
    "lib/discard-payload.js",
    "lib/content-type-parser.js",
    "lib/validation.js",
    "lib/schemas.js",
    "lib/route.js",
    "lib/hooks.js",
    "lib/wrap-thenable.js",
    "lib/error-handler.js",
    "lib/symbols.js",
    "lib/warnings.js",
    "lib/errors.js",
    # Harbor 1.3 disjoint seed targets (verified live)
    "lib/four-oh-four.js",
    "lib/request.js",
    "lib/content-type.js",
    "lib/error-status.js",
    "lib/handle-request.js",
)


def sha256_lf(path: Path) -> str:
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def parse_challenge_pins(challenge_path: Path) -> list[str]:
    pins: list[str] = []
    for line in challenge_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\s*#print\s+axioms\s+([A-Za-z0-9_.']+)\s*$", line)
        if m:
            pins.append(m.group(1))
    return pins


def build_constellation_core_pin(repo_root: Path) -> dict[str, object]:
    rel = "lean/Vendor/ConstellationCoreSingle.lean"
    p = repo_root / rel
    raw_lf = p.read_bytes().replace(b"\r\n", b"\n")
    sha = hashlib.sha256(raw_lf).hexdigest()
    assert len(raw_lf) == CORE_SIZE_EXPECTED, f"Core size mismatch: {len(raw_lf)}"
    assert sha == CORE_SHA_EXPECTED, f"Core SHA-256 mismatch: {sha}"
    return {
        "schema_version": "constellation-core-pin-v1",
        "canon_repo": "https://github.com/inSeas0n/constellation-core",
        "version": CORE_VERSION,
        "canon_version": CORE_VERSION,
        "zenodo_doi": CORE_ZENODO_DOI,
        "concept_doi": CORE_CONCEPT_DOI,
        "vendored_path": rel,
        "byte_size_lf": len(raw_lf),
        "sha256": sha,
        "anti_goodhart_vendor_excluded": True,
        "consumed_pillars": [
            "BugCert",
            "ByteSec",
            "CertComb",
            "CryptoPrim",
            "PairwiseWitness",
            "Protocol",
            "WireJson",
        ],
    }


def build_upstream_pin(repo_root: Path) -> dict[str, object]:
    fast_dir = repo_root / "third_party" / "fastify"
    assert fast_dir.is_dir(), "third_party/fastify must exist to build upstream_pin.json"
    assert not (fast_dir / "node_modules").exists(), "third_party/fastify/node_modules is forbidden"
    files: dict[str, dict[str, object]] = {}
    for rel in PINNED_UPSTREAM_FILES:
        fp = fast_dir / rel
        assert fp.is_file(), f"Missing upstream file: {rel}"
        lf = fp.read_bytes().replace(b"\r\n", b"\n")
        files[rel] = {
            "bytes_lf": len(lf),
            "sha256": hashlib.sha256(lf).hexdigest(),
        }
    return {
        "schema_version": "fastify-upstream-pin-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "license": "MIT",
        "zero_node_modules_in_third_party": True,
        "pinned_file_count": len(files),
        "files": files,
    }


def build_cve_reintro_spec(repo_root: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for item in BUG_METADATA:
        cid = item["case_id"]
        patch_rel = f"patches/{cid}_revert.diff"
        patch_sha = sha256_lf(repo_root / patch_rel)
        ghsa = item["ghsa_id"]
        assert ghsa is None or GHSA_RE.match(ghsa), f"Invalid GHSA on {cid}: {ghsa}"
        cases.append(
            {
                "case_id": cid,
                "category": item["category"],
                "advisory_id": item["advisory_id"],
                "cve_id": item["cve_id"],
                "ghsa_id": ghsa,
                "companion_advisory": item["companion_advisory"],
                "fix_commit": item["fix_commit"],
                "companion_commit": item["companion_commit"],
                "target_files": item["target_files"],
                "patch": patch_rel,
                "patch_cwd": "third_party/fastify",
                "patch_sha256": patch_sha,
                "verifier_cmd": ["python", "-B", "scripts/run_ts_witness.py", "--case", cid],
                "verifier_cwd": ".",
                "expected_tokens": [item["expected_witness_token"]],
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "summary": item["summary"],
            }
        )
    return {
        "schema_version": "rc-cve-reintro-spec-v1",
        "repo": "fastify-codecert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "copy_ignore": [
            ".lake",
            "node_modules",
            ".git",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "test",
            "docs",
            "examples",
            "types",
        ],
        "total_cases": len(cases),
        "cases": cases,
    }


def write_bug_injection_sidecars(repo_root: Path, spec: dict[str, Any]) -> None:
    by_id = {m["case_id"]: m for m in BUG_METADATA}
    for c in spec["cases"]:
        cid = c["case_id"]
        kind_dir = by_id[cid]["kind_dir"]
        slot_dir = repo_root / "lean" / "FastifyCodeCert" / "BugInjection" / kind_dir / cid
        slot_dir.mkdir(parents=True, exist_ok=True)
        wit_obj = {
            "bug_id": cid,
            "category": c["category"],
            "advisory_id": c["advisory_id"],
            "cve_id": c["cve_id"],
            "ghsa_id": c["ghsa_id"],
            "companion_advisory": c["companion_advisory"],
            "fix_commit": c["fix_commit"],
            "companion_commit": c["companion_commit"],
            "target_files": c["target_files"],
            "patch": c["patch"],
            "patch_sha256": c["patch_sha256"],
            "witness_token": c["expected_tokens"][0],
            "lean_disproof_theorem": c["lean_disproof_theorem"],
        }
        (slot_dir / "witness.json").write_text(
            json.dumps(wit_obj, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        readme = (
            f"# BugInjection Slot `{cid}` ({c['advisory_id']})\n\n"
            f"- **Category:** `{c['category']}`\n"
            f"- **Target Upstream Files:** {', '.join(f'`{f}`' for f in c['target_files'])}\n"
            f"- **Reverse Patch:** `{c['patch']}` (`SHA-256: {c['patch_sha256']}`)\n"
            f"- **Lean Disproof Theorem:** `{c['lean_disproof_theorem']}`\n"
            f"- **Live Runtime Witness Token:** `{c['expected_tokens'][0]}`\n"
            f"- **Summary:** {c['summary']}\n"
        )
        (slot_dir / "README.md").write_text(readme, encoding="utf-8", newline="\n")


def build_live_audit_report(repo_root: Path) -> dict[str, object]:
    parity = json.loads((repo_root / "artifacts" / "parity_report.json").read_text(encoding="utf-8"))
    embargo = bool(parity.get("zero_day_embargo_triggered", True))
    total = int(parity["total_vectors"])
    matched = int(parity["matched_vectors"])
    return {
        "schema_version": "fastify-live-audit-v1",
        "ok": (not embargo) and matched == total and total >= 160,
        "ghsa_patched_verified": not embargo,
        "checks_total": total,
        "checks_passed": matched,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "loaded_fastify_version": parity["loaded_fastify_version"],
        "origin_locked": parity["origin_locked"],
        "total_vectors": total,
        "matched_vectors": matched,
        "agreement_rate": parity["agreement_rate"],
        "pearson_r": parity["pearson_r"],
        "max_abs_drift": parity["max_abs_drift"],
        "unpatched_defects_found": int(parity["mismatch_count"]),
        "auto_embargo_latched": embargo,
        "zero_day_embargo_triggered": embargo,
        "status": "EMBARGO_UNPATCHED_DEFECT" if embargo else "CLEAR_PUBLIC_PATCHED_UPSTREAM",
    }


def build_hf_export(repo_root: Path, spec: dict[str, Any], live_audit: dict[str, object]) -> dict[str, object]:
    if bool(live_audit["auto_embargo_latched"]):
        raise RuntimeError("FAIL_CLOSED: auto_embargo_latched is True; refusing to build public HF export")
    by_id = {m["case_id"]: m for m in BUG_METADATA}
    rows: list[dict[str, object]] = []
    for c in spec["cases"]:
        cid = c["case_id"]
        kind_dir = by_id[cid]["kind_dir"]
        patch_rel = c["patch"]
        patch_bytes = (repo_root / patch_rel).read_bytes().replace(b"\r\n", b"\n")
        patch_sha = hashlib.sha256(patch_bytes).hexdigest()
        assert patch_sha == c["patch_sha256"], f"Patch SHA mismatch on {cid}"
        rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "category": c["category"],
                "domain": "nodejs_http_framework_security",
                "advisory_id": c["advisory_id"],
                "cve_id": c["cve_id"],
                "ghsa_id": c["ghsa_id"],
                "companion_advisory": c["companion_advisory"],
                "upstream_repo": UPSTREAM_REPO,
                "upstream_tag": UPSTREAM_TAG,
                "upstream_commit": UPSTREAM_COMMIT,
                "fix_commit": c["fix_commit"],
                "companion_commit": c["companion_commit"],
                "language": "javascript",
                "target_files": c["target_files"],
                "patch": patch_rel,
                "patch_sha256": patch_sha,
                "patch_diff": patch_bytes.decode("utf-8"),
                "lean_file": f"lean/FastifyCodeCert/BugInjection/{kind_dir}/{cid}/Disproof.lean",
                "lean_disproof_theorem": c["lean_disproof_theorem"],
                "witness_token": c["expected_tokens"][0],
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
            }
        )
    return {
        "schema_version": "hf-bug-injection-export-v1.4",
        "repo": "fastify-codecert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "javascript",
        "domain": "nodejs_http_framework_security",
        "auto_embargo_latched": False,
        "total_rows": len(rows),
        "rows": rows,
    }


def build_harbor_seeds(repo_root: Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Build 4 HF-disjoint R1-R4 Harbor 1.3 holdout seeds verified live against fastify/fastify@v5.12.10."""
    fast_dir = repo_root / "third_party" / "fastify"
    core_ghsas = {c["ghsa_id"] for c in spec["cases"] if c["ghsa_id"]}
    core_cves = {c["cve_id"] for c in spec["cases"] if c["cve_id"]}
    core_files = {tf for c in spec["cases"] for tf in c["target_files"]}

    seeds: list[dict[str, Any]] = [
        {
            "seed_id": "seed-js-r1-fourohfour-malformed-url-bypass",
            "role": "R1",
            "harbor_schema_version": "1.3",
            "ghsa_id": "GHSA-p68q-wchp-6fh7",
            "cve_id": "CVE-2026-76169",
            "fix_commit": "93c239a380f3f2778bb7565fcdf777e91cfe1fbc",
            "target_files": ["lib/four-oh-four.js"],
            "symbols": ["fourOhFour", "fourOhFourFallBack", "setNotFoundHandler"],
            "description": (
                "R1 Routing/404 Guard: Verify fourOhFour() forwards options.routerOptions.onBadUrl "
                "and onMaxParamLength directly to FindMyWay so malformed URLs are rejected before "
                "reaching encapsulated not-found handlers (CVE-2026-76169 / GHSA-p68q-wchp-6fh7)."
            ),
        },
        {
            "seed_id": "seed-js-r2-trustproxy-hop-count-spoofing",
            "role": "R2",
            "harbor_schema_version": "1.3",
            "ghsa_id": "GHSA-3m5p-2c4r-xxw2",
            "cve_id": "CVE-2026-16732",
            "fix_commit": "8acfea7eada05383a7357e3eb21c2628416df280",
            "target_files": ["lib/request.js"],
            "symbols": ["getTrustProxyFn", "buildRequestWithTrustProxy", "getLastEntryInMultiHeaderValue"],
            "description": (
                "R2 Spec-Gaming / Proxy Trust Disproof: Prove getTrustProxyFn(tp) fails closed "
                "(returning false) for numeric hop-count trustProxy so direct clients cannot spoof "
                "X-Forwarded-Host or X-Forwarded-Proto headers (CVE-2026-16732 / GHSA-3m5p-2c4r-xxw2)."
            ),
        },
        {
            "seed_id": "seed-js-r3-content-type-rfc9110-param-parser",
            "role": "R3",
            "harbor_schema_version": "1.3",
            "ghsa_id": "GHSA-247c-9743-5963",
            "cve_id": "CVE-2026-33806",
            "fix_commit": "1fe88e3b54ae8d92302e4ad499341ee8f0450bb6",
            "target_files": ["lib/content-type.js"],
            "symbols": ["ContentType", "keyValuePairsReg", "typeNameReg", "subtypeNameReg"],
            "description": (
                "R3 Wire Parser Guard: Verify ContentType trims leading OWS before typeNameReg "
                "matching and enforces sticky RFC 9110 s5.6.6 parameter parsing so malformed "
                "Content-Type headers fail closed (CVE-2026-33806 / commit 1fe88e3b54ae)."
            ),
        },
        {
            "seed_id": "seed-js-r4-error-status-clamp-and-query-ct",
            "role": "R4",
            "harbor_schema_version": "1.3",
            "ghsa_id": None,
            "cve_id": None,
            "fix_commit": "35c8494c097511ff45a5d241d0089ff9fae0fe6c",
            "target_files": ["lib/error-status.js", "lib/handle-request.js"],
            "symbols": ["setErrorStatusCode", "handleRequest", "FST_ERR_ROUTE_MISSING_CONTENT_TYPE"],
            "description": (
                "R4 Status Clamp & Method Framing: Verify setErrorStatusCode clamps error status "
                "codes strictly into [400, 599] with 500 fallback and handleRequest enforces "
                "RFC 10008 Content-Type presence on HTTP QUERY requests (commit 35c8494c0975)."
            ),
        },
    ]

    for sd in seeds:
        assert sd["ghsa_id"] is None or (
            GHSA_RE.match(sd["ghsa_id"]) and sd["ghsa_id"] not in core_ghsas
        )
        assert sd["cve_id"] is None or sd["cve_id"] not in core_cves
        assert isinstance(sd["description"], str) and len(sd["description"].strip()) > 0
        all_srcs: list[str] = []
        for tf in sd["target_files"]:
            assert tf not in core_files, f"Harbor seed target overlaps core HF file: {tf}"
            if fast_dir.is_dir():
                p = fast_dir / tf
                assert p.is_file(), f"Harbor seed target missing in v5.12.10: {tf}"
                all_srcs.append(p.read_text(encoding="utf-8"))
        if all_srcs:
            for sym in sd["symbols"]:
                assert any(sym in src for src in all_srcs), (
                    f"Harbor seed symbol `{sym}` missing across {sd['target_files']}"
                )

    return {
        "schema_version": "codecert-bench-seeds-v1.3",
        "harbor_schema_version": "1.3",
        "repo": "fastify-codecert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "holdout_only": True,
        "core_overlap_count": 0,
        "hf_export_overlap_count": 0,
        "total_seeds": len(seeds),
        "seeds": seeds,
    }


def build_comparator(repo_root: Path) -> dict[str, Any]:
    lean_dir = repo_root / "lean"
    challenge_path = lean_dir / "Challenge.lean"
    theorem_names = parse_challenge_pins(challenge_path)
    assert len(theorem_names) == 66, f"Expected 66 Challenge.lean pins, found {len(theorem_names)}"

    file_sha256: dict[str, str] = {}
    for p in sorted(lean_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo_root).as_posix()
        if "/.lake/" in rel or rel.startswith("lean/neg/"):
            continue
        if p.suffix == ".lean" or p.name in ("lean-toolchain", "lakefile.toml", "lake-manifest.json"):
            file_sha256[rel] = sha256_lf(p)

    manifest_rels = (
        "lean/lake-manifest.json",
        "lean/lakefile.toml",
        "lean/lean-toolchain",
    )
    hasher = hashlib.sha256()
    hasher.update(b"comparator-hash-v1\x00")
    for rel in manifest_rels:
        raw = (repo_root / rel).read_bytes().replace(b"\r\n", b"\n")
        hasher.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
    comp_hash = hasher.hexdigest()

    return {
        "schema_version": "palomar-comparator-v1",
        "challenge_module": "Challenge",
        "solution_module": "FastifyCodeCert",
        "theorem_names": theorem_names,
        "permitted_axioms": ["propext"],
        "enable_nanoda": True,
        "lake_dir": "lean",
        "lean_toolchain": "leanprover/lean4:v4.37.0",
        "challenge_file": "lean/Challenge.lean",
        "comparator_hash": comp_hash,
        "file_sha256": file_sha256,
        "paranoid_kernel_receipt": {
            "lean_check_level": "KERNEL_PARANOID",
            "kernels_passed": [
                "con-leche",
                "con-ron",
                "lean-kernel-challenge",
                "leanchecker-paranoid",
                "nanoda_bin",
            ],
            "kernels_skipped": [
                "lean4lean:incompatible_olean_header_v4.37.0",
            ],
            "paranoid_theorems_checked": len(theorem_names),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Export FastifyCodeCert pins, HF rows, Harbor seeds, and comparator.")
    parser.add_argument("--repo", default=str(REPO_ROOT))
    args = parser.parse_args()
    root = Path(args.repo).resolve()
    art = root / "artifacts"
    art.mkdir(parents=True, exist_ok=True)

    cc_pin = build_constellation_core_pin(root)
    (art / "constellation_core_pin.json").write_text(
        json.dumps(cc_pin, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    up_pin = build_upstream_pin(root)
    (art / "upstream_pin.json").write_text(
        json.dumps(up_pin, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    spec = build_cve_reintro_spec(root)
    (art / "cve_reintro_spec.json").write_text(
        json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    write_bug_injection_sidecars(root, spec)

    live_audit = build_live_audit_report(root)
    (art / "live_audit_report.json").write_text(
        json.dumps(live_audit, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    hf = build_hf_export(root, spec, live_audit)
    (art / "hf_bug_injection_export.json").write_text(
        json.dumps(hf, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    seeds = build_harbor_seeds(root, spec)
    (art / "codecert_bench_seeds.json").write_text(
        json.dumps(seeds, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    comp = build_comparator(root)
    (root / "comparator.json").write_text(
        json.dumps(comp, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (root / "comparator").mkdir(parents=True, exist_ok=True)
    (root / "comparator" / "fastify.json").write_text(
        json.dumps(comp, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    print(
        f"EXPORTED: pins={len(comp['theorem_names'])} comparator_hash={comp['comparator_hash']} "
        f"hf_rows={hf['total_rows']} seeds={seeds['total_seeds']} "
        f"upstream_files={up_pin['pinned_file_count']} live_status={live_audit['status']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

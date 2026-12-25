#!/usr/bin/env python3
"""Isolated TempDir Native Windows Node 26 Witness Runner (`scripts/run_ts_witness.py`).

Executes a single witness case (or `ALL`) in `harness/run_witness.ts` strictly against
`<cwd>/third_party/fastify` via `--fastify-root` + `FASTIFY_EXPECTED_ROOT`.
Hydrates `<TempDir>/harness/node_modules` offline via `npm ci --offline --no-audit --no-fund`
when absent (e.g., inside `rc trust-audit cve-reintro` disposable copies).
Rejects compile/syntax/import/origin-lock errors (`TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS`)
by scrubbing every `WITNESS_*` substring whenever `returncode >= 2` or runtime/import errors appear.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

VALID_CASES: frozenset[str] = frozenset(
    {"H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8", "M1", "M2", "ALL"}
)

TS_COMPILE_OR_IMPORT_RE = re.compile(
    r"(?:Build failed with \d+ error|SyntaxError:|TypeError:|ReferenceError:|"
    r"ERR_MODULE_NOT_FOUND|ERR_INVALID_MODULE_SPECIFIER|ERR_UNSUPPORTED_DIR_IMPORT|"
    r"ERR_INVALID_TYPESCRIPT_SYNTAX|ORIGIN_LOCK_ERROR|"
    r"UNEXPECTED_WITNESS_RUNTIME_ERROR|Cannot find (?:module|package)|"
    r"Unexpected token|Unexpected identifier|Expected \"|UNKNOWN_CASE:)",
    re.MULTILINE,
)
WITNESS_TOKEN_RE = re.compile(r"\bWITNESS_[A-Z0-9_]+\b")


def scrub_witness_output(rc: int, stdout: str, stderr: str) -> tuple[int, str, str]:
    """Fail-closed scrubber stripping WITNESS_* tokens on syntax/compile/import/infra errors."""
    combined = f"{stdout}\n{stderr}"
    if rc >= 2 or TS_COMPILE_OR_IMPORT_RE.search(combined):
        clean_out = WITNESS_TOKEN_RE.sub("[SCRUBBED_TOKEN]", stdout)
        clean_err = WITNESS_TOKEN_RE.sub("[SCRUBBED_TOKEN]", stderr)
        notice = "TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS: runtime/compile/import failure scrubbed\n"
        return (2 if rc in (0, 1) else rc), clean_out, notice + clean_err
    return rc, stdout, stderr


def run_self_test() -> dict[str, object]:
    """Hard-negative self-tests proving broken syntax / origin-lock errors cannot emit WITNESS_*."""
    checks: dict[str, bool] = {}

    rc1, out1, err1 = scrub_witness_output(
        1,
        "SyntaxError: Unexpected token '}' WITNESS_H1_HTTP2_STREAM_RESET_PAYLOAD_LEAK\n",
        "",
    )
    checks["scrub_compile_error_token"] = (
        rc1 == 2
        and "TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS" in err1
        and WITNESS_TOKEN_RE.search(out1 + err1) is None
    )

    rc2, out2, err2 = scrub_witness_output(
        1,
        "",
        "Error: ORIGIN_LOCK_ERROR WITNESS_H4_HEADER_SCHEMA_CASE_BYPASS\n",
    )
    checks["scrub_origin_lock_error_token"] = (
        rc2 == 2
        and "TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS" in err2
        and WITNESS_TOKEN_RE.search(out2 + err2) is None
    )

    rc3, out3, err3 = scrub_witness_output(
        1,
        "WITNESS_H3_TINY_CHUNK_MEMORY_AMPLIFICATION (1 clause(s) violated) src=third_party/fastify/lib/content-type-parser.js\n",
        "",
    )
    checks["preserve_genuine_witness_token"] = (
        rc3 == 1 and "WITNESS_H3_TINY_CHUNK_MEMORY_AMPLIFICATION" in out3 and err3 == ""
    )

    node_exe = shutil.which("node") or "node"
    with tempfile.TemporaryDirectory() as td:
        broken = Path(td) / "broken.ts"
        broken.write_text(
            'const tok = "WITNESS_H8_HTTP2_TRAILER_AND_PROPNAMES_BYPASS";\nfunction ((( broken {\n',
            encoding="utf-8",
            newline="\n",
        )
        p = subprocess.run(
            [node_exe, str(broken)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        rc4, out4, err4 = scrub_witness_output(p.returncode, p.stdout, p.stderr)
        checks["live_node_broken_ts_scrubbed"] = (
            rc4 >= 2
            and "TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS" in err4
            and WITNESS_TOKEN_RE.search(out4 + err4) is None
        )

    rc5, out5, err5 = scrub_witness_output(
        2,
        "WITNESS_H2_EARLY_DISCONNECT_AUTH_BYPASS",
        "UNEXPECTED_WITNESS_RUNTIME_ERROR case=H2 thrown:TypeError: Cannot read properties of undefined\n",
    )
    checks["scrub_unexpected_runtime_error_token"] = (
        rc5 == 2
        and "TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS" in err5
        and WITNESS_TOKEN_RE.search(out5 + err5) is None
    )

    passed = all(checks.values())
    return {"ok": passed, "passed": passed, "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated Fastify Node witness with scrubbing.")
    parser.add_argument("--case", choices=sorted(VALID_CASES), default="ALL")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, indent=2 if args.pretty else None))
        return 0 if res["ok"] else 1

    cwd = Path.cwd().resolve()
    fastify_root = (cwd / "third_party" / "fastify").resolve()
    sentinel = fastify_root / "fastify.js"
    if not sentinel.is_file():
        print("TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS", file=sys.stderr)
        print(f"MISSING_FASTIFY_ROOT: {sentinel}", file=sys.stderr)
        return 2

    env = dict(os.environ)
    env["FASTIFY_EXPECTED_ROOT"] = str(fastify_root)
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["NO_PROXY"] = "127.0.0.1,localhost"

    harness_dir = (cwd / "harness").resolve()
    if not (harness_dir / "node_modules").is_dir():
        npm_exe = shutil.which("npm.cmd") or shutil.which("npm")
        if not npm_exe:
            print("TS_COMPILE_OR_IMPORT_ERROR_NOT_WITNESS", file=sys.stderr)
            print("MISSING_NPM_EXECUTABLE_FOR_OFFLINE_HYDRATION", file=sys.stderr)
            return 2
        hydrate = subprocess.run(
            [npm_exe, "ci", "--offline", "--no-audit", "--no-fund"],
            cwd=str(harness_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if hydrate.returncode != 0:
            _, _, err_h = scrub_witness_output(2, hydrate.stdout, hydrate.stderr)
            sys.stderr.write(err_h)
            return 2

    node_exe = shutil.which("node") or "node"
    cmd = [
        node_exe,
        str((harness_dir / "run_witness.ts").resolve()),
        "--case",
        args.case,
        "--fastify-root",
        str(fastify_root),
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(harness_dir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    rc, out, err = scrub_witness_output(proc.returncode, proc.stdout, proc.stderr)
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

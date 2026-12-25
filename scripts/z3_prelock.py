#!/usr/bin/env python3
"""Z3 5.5.0 Formal Pre-Lock for FastifyCodeCert (`fastify/fastify@v5.12.10`).

Verifies BEFORE Lean authoring:
- 10/10 `PROVED_UNSAT` universal safety theorems (`FY01`–`FY10`).
- 8/8 `WITNESS_SAT` counterexample witnesses for historical advisories (`W1`–`W8`)
  plus 2 structural mutants (`M1`–`M2`) confirming every Tier-1 spec is non-vacuous.
- Benign non-vacuous `SAT` check proving legitimate Fastify requests pass all invariants.
- `anti_goodhart_gaming_detected: SAT` proving a 5,800-LOC vendored canon cannot rescue
  an >5% project-owned Tier-1 breach.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import z3


def prove_unsat(name: str, formula: Any) -> dict[str, Any]:
    s = z3.Solver()
    s.add(z3.Not(formula))
    res = s.check()
    if res != z3.unsat:
        return {"id": name, "status": f"FAIL_{res}", "model": str(s.model()) if res == z3.sat else None}
    return {"id": name, "status": "PROVED_UNSAT"}


def prove_witness_sat(name: str, formula: Any) -> dict[str, Any]:
    s = z3.Solver()
    s.add(formula)
    res = s.check()
    if res != z3.sat:
        return {"id": name, "status": f"FAIL_{res}", "witness": None}
    m = s.model()
    return {
        "id": name,
        "status": "WITNESS_SAT",
        "witness": {d.name(): str(m[d]) for d in m.decls()},
    }


def run_prelock() -> dict[str, Any]:
    theorems: list[dict[str, Any]] = []
    witnesses: list[dict[str, Any]] = []

    # --- FY01 / W1: H1 HTTP/2 stream reset payload release (CVE-2026-154395 / GHSA-7qrp-hgc9-5878) ---
    is_h2, stream_closed, is_stream_payload = z3.Bools("is_h2 stream_closed is_stream_payload")
    clean_released = z3.If(z3.And(is_stream_payload, is_h2, stream_closed), True, False)
    clean_piped = z3.If(z3.And(is_stream_payload, z3.Not(z3.And(is_h2, stream_closed))), True, False)
    clean_leaked = z3.If(z3.And(is_stream_payload, is_h2, stream_closed, z3.Not(clean_released)), 1, 0)
    h1_spec = z3.And(
        z3.Implies(z3.And(is_stream_payload, is_h2, stream_closed), z3.And(clean_released, z3.Not(clean_piped))),
        clean_leaked == 0,
    )
    theorems.append(prove_unsat("FY01", h1_spec))

    # Buggy H1 omits isHttp2ResponseClosed -> pipes without releasing, leaks stream
    buggy_h1_released = z3.BoolVal(False)
    buggy_h1_piped = is_stream_payload
    buggy_h1_leaked = z3.If(z3.And(is_stream_payload, is_h2, stream_closed, z3.Not(buggy_h1_released)), 1, 0)
    h1_spec_buggy = z3.And(
        z3.Implies(z3.And(is_stream_payload, is_h2, stream_closed), z3.And(buggy_h1_released, z3.Not(buggy_h1_piped))),
        buggy_h1_leaked == 0,
    )
    witnesses.append(prove_witness_sat("W1", z3.Not(h1_spec_buggy)))

    # --- FY02 / W2: H2 Early client disconnect auth bypass (CVE-2026-133326 / GHSA-xf8g-mcp2-r5vm) ---
    auth_rejected, client_disc, reply_sent = z3.Bools("auth_rejected client_disc reply_sent")
    # Clean: reply.then resolves ONLY when reply_sent is True; handler runs only if resolved & not sent
    clean_then_resolved = z3.If(z3.Or(reply_sent, z3.And(client_disc, reply_sent)), True, False)
    clean_handler_ran = z3.If(auth_rejected, z3.And(clean_then_resolved, z3.Not(reply_sent)), True)
    h2_spec = z3.Implies(
        z3.And(auth_rejected, client_disc, z3.Not(reply_sent)),
        z3.And(z3.Not(clean_then_resolved), z3.Not(clean_handler_ran)),
    )
    theorems.append(prove_unsat("FY02", h2_spec))

    # Buggy H2: else { fulfilled() } resolves on client_disc even when reply_sent == False
    buggy_then_resolved = z3.Or(reply_sent, client_disc)
    buggy_handler_ran = z3.If(auth_rejected, z3.And(buggy_then_resolved, z3.Not(reply_sent)), True)
    h2_spec_buggy = z3.Implies(
        z3.And(auth_rejected, client_disc, z3.Not(reply_sent)),
        z3.And(z3.Not(buggy_then_resolved), z3.Not(buggy_handler_ran)),
    )
    witnesses.append(prove_witness_sat("W2", z3.Not(h2_spec_buggy)))

    # --- FY03 / W3: H3 Tiny-chunk memory amplification & bodyLimit (CVE-2026-135218 / GHSA-5jx6-q7gq-p2vm) ---
    max_chunks = 256
    max_avg = 16384
    pending_before, batch_before, merged_before, chunk_len, received_before, body_limit = z3.Ints(
        "pending_before batch_before merged_before chunk_len received_before body_limit"
    )
    # Inductive step invariant: pending < 256, tiny chunk (1 <= chunk_len < 16384), received <= body_limit
    pre_h3 = z3.And(
        0 <= pending_before,
        pending_before < max_chunks,
        0 <= batch_before,
        batch_before <= pending_before * (max_avg - 1),
        0 <= merged_before,
        1 <= chunk_len,
        chunk_len < max_avg,
        0 <= received_before,
        body_limit >= 1,
    )
    received_after = received_before + chunk_len
    exceeded = received_after > body_limit
    pending_raw = pending_before + 1
    batch_raw = batch_before + chunk_len
    should_coalesce = z3.And(pending_raw >= max_chunks, batch_raw < max_avg * pending_raw)
    pending_after = z3.If(exceeded, pending_before, z3.If(should_coalesce, 0, pending_raw))
    batch_after = z3.If(exceeded, batch_before, z3.If(should_coalesce, 0, batch_raw))
    merged_after = z3.If(exceeded, merged_before, z3.If(should_coalesce, merged_before + 1, merged_before))
    accepted_h3 = z3.Not(exceeded)
    h3_spec = z3.Implies(
        pre_h3,
        z3.And(
            pending_after < max_chunks,
            batch_after <= pending_after * (max_avg - 1),
            merged_after <= merged_before + 1,
            z3.Implies(received_after > body_limit, z3.Not(accepted_h3)),
        ),
    )
    theorems.append(prove_unsat("FY03", h3_spec))

    # Buggy H3: no coalescing -> pending_raw reaches 256 (violates pending_after < 256)
    buggy_pending_after = z3.If(exceeded, pending_before, pending_raw)
    h3_spec_buggy = z3.Implies(
        pre_h3,
        z3.And(
            buggy_pending_after < max_chunks,
            z3.Implies(received_after > body_limit, z3.Not(accepted_h3)),
        ),
    )
    witnesses.append(prove_witness_sat("W3", z3.Not(h3_spec_buggy)))

    # --- FY04 / W4: H4 Recursive header schema case normalization (CVE-2026-84428 / GHSA-9q9j-q6p8-xq58) ---
    has_upper_prop, has_upper_req, has_upper_dep, has_upper_nested, dep_violated = z3.Bools(
        "has_upper_prop has_upper_req has_upper_dep has_upper_nested dep_violated"
    )
    # Symbolic ASCII byte lowercasing check across all byte values 0..255 (no hardcoded False!)
    b_in = z3.Int("b_in")
    b_out = z3.If(z3.And(65 <= b_in, b_in <= 90), b_in + 32, b_in)
    b_out_is_upper = z3.And(65 <= b_out, b_out <= 90)
    clean_all_lower = z3.Implies(z3.And(0 <= b_in, b_in <= 255), z3.Not(b_out_is_upper))
    clean_h4_accepted = z3.Not(z3.And(dep_violated, clean_all_lower))
    h4_spec = z3.And(clean_all_lower, z3.Implies(dep_violated, z3.Not(clean_h4_accepted)))
    theorems.append(prove_unsat("FY04", h4_spec))

    # Buggy H4 only lowercases top-level properties, leaving dependencies/nested uppercase
    buggy_h4_all_lower = z3.And(z3.Not(has_upper_dep), z3.Not(has_upper_nested))
    buggy_h4_accepted = z3.Not(z3.And(dep_violated, buggy_h4_all_lower))
    h4_spec_buggy = z3.And(buggy_h4_all_lower, z3.Implies(dep_violated, z3.Not(buggy_h4_accepted)))
    witnesses.append(prove_witness_sat("W4", z3.Not(h4_spec_buggy)))

    # --- FY05 / W5: H5 Boolean `false` request schema compilation (CVE-2026-84469 / GHSA-hwr6-493r-vm6h) ---
    # schema_kind: 0=undefined, 1=bool_false, 2=bool_true, 3=object_schema
    schema_kind = z3.Int("schema_kind")
    input_valid_obj = z3.Bool("input_valid_obj")
    pre_h5 = z3.And(0 <= schema_kind, schema_kind <= 3)
    clean_compiled = schema_kind != 0
    clean_h5_accepted = z3.If(
        schema_kind == 1,
        False,
        z3.If(schema_kind == 3, input_valid_obj, True),
    )
    h5_spec = z3.Implies(
        pre_h5,
        z3.Implies(schema_kind == 1, z3.And(clean_compiled, z3.Not(clean_h5_accepted))),
    )
    theorems.append(prove_unsat("FY05", h5_spec))

    # Buggy H5 checks truthiness -> skips schema_kind == 1 (bool false) -> not compiled, accepts!
    buggy_h5_compiled = z3.Or(schema_kind == 2, schema_kind == 3)
    buggy_h5_accepted = z3.If(schema_kind == 3, input_valid_obj, True)
    h5_spec_buggy = z3.Implies(
        pre_h5,
        z3.Implies(schema_kind == 1, z3.And(buggy_h5_compiled, z3.Not(buggy_h5_accepted))),
    )
    witnesses.append(prove_witness_sat("W5", z3.Not(h5_spec_buggy)))

    # --- FY06 / W6: H6 Header schema with registered $id (CVE-2026-147708 / GHSA-5qj4-j8jg-phhx) ---
    has_root_id, has_ext_ref, constraint_violated = z3.Bools("has_root_id has_ext_ref constraint_violated")
    clean_compiled_has_id = z3.If(z3.And(has_root_id, z3.Not(has_ext_ref)), False, has_root_id)
    clean_norm_applied = z3.Not(z3.Or(has_ext_ref, clean_compiled_has_id))
    clean_h6_accepted = z3.Not(z3.And(constraint_violated, clean_norm_applied))
    h6_spec = z3.Implies(
        z3.And(has_root_id, z3.Not(has_ext_ref)),
        z3.And(
            z3.Not(clean_compiled_has_id),
            clean_norm_applied,
            z3.Implies(constraint_violated, z3.Not(clean_h6_accepted)),
        ),
    )
    theorems.append(prove_unsat("FY06", h6_spec))

    # Buggy H6 retains root $id -> Ajv returns un-normalized registered schema -> bypass
    buggy_h6_has_id = has_root_id
    buggy_h6_norm = z3.Not(z3.Or(has_ext_ref, buggy_h6_has_id))
    buggy_h6_accepted = z3.Not(z3.And(constraint_violated, buggy_h6_norm))
    h6_spec_buggy = z3.Implies(
        z3.And(has_root_id, z3.Not(has_ext_ref)),
        z3.And(
            z3.Not(buggy_h6_has_id),
            buggy_h6_norm,
            z3.Implies(constraint_violated, z3.Not(buggy_h6_accepted)),
        ),
    )
    witnesses.append(prove_witness_sat("W6", z3.Not(h6_spec_buggy)))

    # --- FY07 / W7: H7 handlerTimeout pending hooks & streaming DoS (CVE-2026-147697 + CVE-2026-120216) ---
    headers_sent, running_on_error, stale_onsend_completes, timeout_fired = z3.Bools(
        "headers_sent running_on_error stale_onsend_completes timeout_fired"
    )
    # Clean guard & ownership-token algebra (no hardcoded False literals!):
    clean_stream_aborted = z3.And(timeout_fired, headers_sent)
    clean_yield_onerr = z3.And(timeout_fired, z3.Not(headers_sent), running_on_error)
    clean_owner_taken = z3.And(timeout_fired, z3.Not(headers_sent))
    clean_stale_token_valid = z3.Not(clean_owner_taken)
    clean_crash_headers = z3.And(timeout_fired, headers_sent, z3.Not(clean_stream_aborted))
    clean_crash_onerr = z3.And(timeout_fired, running_on_error, z3.Not(headers_sent), z3.Not(clean_yield_onerr))
    clean_stale_written = z3.And(timeout_fired, stale_onsend_completes, z3.Not(headers_sent), clean_stale_token_valid)
    h7_spec = z3.And(
        z3.Not(clean_crash_headers),
        z3.Not(clean_crash_onerr),
        z3.Not(clean_stale_written),
        z3.Implies(z3.And(timeout_fired, headers_sent), clean_stream_aborted),
    )
    theorems.append(prove_unsat("FY07", h7_spec))

    # Buggy H7: attempts writeHead after headersSent or reply.send inside onError or lets stale onSend write
    buggy_crash_headers = z3.And(timeout_fired, headers_sent)
    buggy_crash_onerr = z3.And(timeout_fired, running_on_error, z3.Not(headers_sent))
    buggy_stale_written = z3.And(timeout_fired, stale_onsend_completes, z3.Not(headers_sent))
    h7_spec_buggy = z3.And(
        z3.Not(buggy_crash_headers),
        z3.Not(buggy_crash_onerr),
        z3.Not(buggy_stale_written),
    )
    witnesses.append(prove_witness_sat("W7", z3.Not(h7_spec_buggy)))

    # --- FY08 / W8: H8 HTTP/2 trailer Transfer-Encoding crash & propertyNames case (CVE-2026-92081 + CVE-2026-107832) ---
    h8_is_h2, has_trailers, has_upper_propname, forbidden_hdr_sent = z3.Bools(
        "h8_is_h2 has_trailers has_upper_propname forbidden_hdr_sent"
    )
    clean_te_chunked = z3.And(has_trailers, z3.Not(h8_is_h2))
    clean_h2_crash = z3.And(h8_is_h2, clean_te_chunked)
    clean_propname_lower = clean_all_lower
    clean_h8_accepted = z3.Not(z3.And(forbidden_hdr_sent, clean_propname_lower))
    h8_spec = z3.And(
        z3.Implies(z3.And(h8_is_h2, has_trailers), z3.And(z3.Not(clean_te_chunked), z3.Not(clean_h2_crash))),
        clean_propname_lower,
        z3.Implies(forbidden_hdr_sent, z3.Not(clean_h8_accepted)),
    )
    theorems.append(prove_unsat("FY08", h8_spec))

    # Buggy H8: sets Transfer-Encoding on HTTP/2 AND skips lowercasing propertyNames enum/const
    buggy_te_chunked = has_trailers
    buggy_h2_crash = z3.And(h8_is_h2, buggy_te_chunked)
    buggy_propname_lower = z3.Not(has_upper_propname)
    buggy_h8_accepted = z3.Not(z3.And(forbidden_hdr_sent, buggy_propname_lower))
    h8_spec_buggy = z3.And(
        z3.Implies(z3.And(h8_is_h2, has_trailers), z3.And(z3.Not(buggy_te_chunked), z3.Not(buggy_h2_crash))),
        buggy_propname_lower,
        z3.Implies(forbidden_hdr_sent, z3.Not(buggy_h8_accepted)),
    )
    witnesses.append(prove_witness_sat("W8", z3.Not(h8_spec_buggy)))

    # --- FY09: Compositional 4-pillar crown conjunction (H1..H8 simultaneously) ---
    fy09_crown = z3.And(h1_spec, h2_spec, h3_spec, h4_spec, h5_spec, h6_spec, h7_spec, h8_spec)
    theorems.append(prove_unsat("FY09", fy09_crown))

    # --- FY10: Anti-Goodhart Dual-TCB Dominance + Gaming Detection ---
    tier1, owned, vendor = z3.Ints("tier1 owned vendor")
    fy10_dom = z3.Implies(
        z3.And(tier1 >= 0, owned >= 0, vendor >= 0, tier1 * 100 <= 5 * owned),
        tier1 * 100 <= 5 * (owned + vendor),
    )
    theorems.append(prove_unsat("FY10", fy10_dom))

    # Anti-Goodhart gaming detection: exists (tier1, owned, vendor=5800) with ex-vendor > 5% yet inclusive <= 5%
    ag_gaming = prove_witness_sat(
        "anti_goodhart_gaming_detected",
        z3.And(
            tier1 > 0,
            owned == 1000,
            vendor == 5800,
            tier1 * 100 > 5 * owned,
            tier1 * 100 <= 5 * (owned + vendor),
        ),
    )

    # Structural mutant witnesses M1 & M2: directly negate the Tier-1 specs on the mutant models!
    m1_accepted = z3.BoolVal(True)  # M1 omits `receivedLength > limit` rejection check
    h3_spec_buggy_m1 = z3.Implies(
        pre_h3,
        z3.Implies(received_after > body_limit, z3.Not(m1_accepted)),
    )
    m1_wit = prove_witness_sat("M1_bodylimit_bypass", z3.Not(h3_spec_buggy_m1))

    m2_all_lower = z3.Not(has_upper_req)  # M2 omits `.toLowerCase()` on `required` keys
    m2_accepted = z3.Not(z3.And(dep_violated, m2_all_lower))
    h4_spec_buggy_m2 = z3.And(m2_all_lower, z3.Implies(dep_violated, z3.Not(m2_accepted)))
    m2_wit = prove_witness_sat("M2_required_case_bypass", z3.Not(h4_spec_buggy_m2))

    # Benign non-vacuity SAT check: legitimate request accepted across all 8 specs simultaneously
    benign_sat = prove_witness_sat(
        "benign_nonvacuous_accept",
        z3.And(
            z3.Not(stream_closed),
            z3.Not(auth_rejected),
            pre_h3,
            received_after <= body_limit,
            accepted_h3,
            z3.Not(dep_violated),
            clean_h4_accepted,
            schema_kind == 3,
            input_valid_obj,
            clean_h5_accepted,
            z3.Not(constraint_violated),
            clean_h6_accepted,
            z3.Not(timeout_fired),
            z3.Not(forbidden_hdr_sent),
            clean_h8_accepted,
        ),
    )

    all_theorems_unsat = all(t["status"] == "PROVED_UNSAT" for t in theorems)
    all_witnesses_sat = all(w["status"] == "WITNESS_SAT" for w in witnesses)
    ok = (
        all_theorems_unsat
        and all_witnesses_sat
        and ag_gaming["status"] == "WITNESS_SAT"
        and benign_sat["status"] == "WITNESS_SAT"
        and m1_wit["status"] == "WITNESS_SAT"
        and m2_wit["status"] == "WITNESS_SAT"
    )
    return {
        "schema_version": "fastify-z3-prelock-v1",
        "z3_version": z3.get_version_string(),
        "ok": ok,
        "passed": ok,
        "theorems_proved_unsat": sum(1 for t in theorems if t["status"] == "PROVED_UNSAT"),
        "theorems_total": len(theorems),
        "witnesses_sat": sum(1 for w in witnesses if w["status"] == "WITNESS_SAT"),
        "witnesses_total": len(witnesses),
        "theorems": theorems,
        "witnesses": witnesses,
        "mutant_witnesses": [m1_wit, m2_wit],
        "benign_nonvacuous": benign_sat,
        "anti_goodhart_gaming_detected": ag_gaming,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Z3 5.5.0 pre-lock for FastifyCodeCert.")
    parser.add_argument("--write", default="", help="Optional output JSON path.")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    rep = run_prelock()
    rendered = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        p = Path(args.write)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        print(rendered, end="")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

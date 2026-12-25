/-
  EmitGoldenVectors — Executable Pure-Init Lean 4.37.0 Golden-Vector Emitter (`160` Balanced Vectors)
  Computes all 160 golden vectors (20 per advisory H1-H8: 10 accept + 10 reject = 80/80)
  directly from the formally verified Tier-2 Lean evaluators and serializes deterministic JSON
  via `ConstellationCore.WireJson`. Honors `--stdout` for CI byte-parity checks.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1
open FastifyCodeCert.Spec.P2
open FastifyCodeCert.Spec.P3
open FastifyCodeCert.Spec.P4
open FastifyCodeCert.Spec.VectorSchema
open ConstellationCore.WireJson

private def pad2 (n : Nat) : String :=
  if n < 10 then "0" ++ toString n else toString n

private def mkH1Vectors : List GoldenVectorRow :=
  let specs : List (Nat × StreamPayloadKind × Bool × Bool × String × Nat × Nat) := [
    (1,  .nodeStream, true,  false, "h2_open_node_16",     0, 16),
    (2,  .nodeStream, true,  false, "h2_open_node_32",     0, 32),
    (3,  .nodeStream, true,  false, "h2_open_node_64",     0, 64),
    (4,  .webStream,  true,  false, "h2_open_web_16",      1, 16),
    (5,  .webStream,  true,  false, "h2_open_web_48",      1, 48),
    (6,  .webStream,  true,  false, "h2_open_web_96",      1, 96),
    (7,  .nodeStream, false, false, "h1_open_node_32",     0, 32),
    (8,  .nodeStream, false, true,  "h1_closed_node_32",   0, 32),
    (9,  .webStream,  false, false, "h1_open_web_64",      1, 64),
    (10, .nodeStream, true,  false, "h2_open_node_128",    0, 128),
    (11, .nodeStream, true,  true,  "h2_reset_node_16",    0, 16),
    (12, .nodeStream, true,  true,  "h2_reset_node_32",    0, 32),
    (13, .nodeStream, true,  true,  "h2_reset_node_64",    0, 64),
    (14, .nodeStream, true,  true,  "h2_reset_node_128",   0, 128),
    (15, .nodeStream, true,  true,  "h2_reset_node_256",   0, 256),
    (16, .webStream,  true,  true,  "h2_reset_web_16",     1, 16),
    (17, .webStream,  true,  true,  "h2_reset_web_32",     1, 32),
    (18, .webStream,  true,  true,  "h2_reset_web_64",     1, 64),
    (19, .webStream,  true,  true,  "h2_reset_web_128",    1, 128),
    (20, .webStream,  true,  true,  "h2_reset_web_256",    1, 256)
  ]
  specs.map fun (idx, kind, isH2, closed, tag, pa, pb) =>
    let o := fcEvalH1Clean ⟨kind, isH2, closed, true⟩
    let ok := o.pipedOrRead
    { vectorId := "FY-H1-" ++ pad2 idx
      advisory := "H1"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := if ok then 200 else 499
      payloadTag := tag
      paramA := pa
      paramB := pb }

private def mkH2Vectors : List GoldenVectorRow :=
  let specs : List (Nat × Bool × Bool × Bool × Bool × String × Nat × Nat) := [
    (1,  false, false, false, false, "auth_ok_sync_1",        0, 0),
    (2,  false, true,  false, false, "auth_ok_async_onsend",  1, 5),
    (3,  false, true,  false, false, "auth_ok_async_10ms",    1, 10),
    (4,  false, false, false, false, "auth_ok_sync_2",        0, 0),
    (5,  false, true,  false, false, "auth_ok_async_15ms",    1, 15),
    (6,  false, false, false, false, "auth_ok_bearer_valid",  0, 1),
    (7,  false, true,  false, false, "auth_ok_cookie_valid",  1, 8),
    (8,  false, false, false, false, "auth_ok_apikey_valid",  0, 2),
    (9,  false, true,  false, false, "auth_ok_session_valid", 1, 12),
    (10, false, false, false, false, "auth_ok_admin_valid",   0, 3),
    (11, true,  true,  true,  false, "auth_rej_disc_5ms",     1, 5),
    (12, true,  true,  true,  false, "auth_rej_disc_10ms",    1, 10),
    (13, true,  true,  true,  false, "auth_rej_disc_15ms",    1, 15),
    (14, true,  true,  true,  false, "auth_rej_disc_20ms",    1, 20),
    (15, true,  true,  true,  false, "auth_rej_disc_25ms",    1, 25),
    (16, true,  false, false, true,  "auth_rej_sent_401",     0, 0),
    (17, true,  true,  false, true,  "auth_rej_async_401",    1, 5),
    (18, true,  true,  true,  false, "auth_rej_preser_disc",  2, 15),
    (19, true,  true,  true,  false, "auth_rej_prehand_disc", 3, 15),
    (20, true,  true,  true,  false, "auth_rej_onreq_disc",   1, 30)
  ]
  specs.map fun (idx, authRej, asyncOnSend, disc, sent, tag, pa, pb) =>
    let o := fcEvalH2Clean ⟨authRej, asyncOnSend, disc, sent⟩
    let ok := o.handlerExecuted
    { vectorId := "FY-H2-" ++ pad2 idx
      advisory := "H2"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := if ok then 200 else 401
      payloadTag := tag
      paramA := pa
      paramB := pb }

private def mkH3Vectors : List GoldenVectorRow :=
  let specs : List (Nat × Nat × Nat × String) := [
    (1,  1024, 1,   "tiny_1_under_1024"),
    (2,  1024, 8,   "tiny_8_under_1024"),
    (3,  1024, 64,  "tiny_64_under_1024"),
    (4,  1024, 128, "tiny_128_under_1024"),
    (5,  1024, 255, "tiny_255_pre_coalesce"),
    (6,  1024, 256, "tiny_256_exact_coalesce"),
    (7,  1024, 257, "tiny_257_post_coalesce"),
    (8,  1024, 320, "tiny_320_coalesced"),
    (9,  1024, 512, "tiny_512_double_coalesce"),
    (10, 1024, 600, "tiny_600_under_1024"),
    (11, 32,   33,  "over_33_gt_32"),
    (12, 64,   65,  "over_65_gt_64"),
    (13, 64,   96,  "over_96_gt_64"),
    (14, 128,  129, "over_129_gt_128"),
    (15, 128,  200, "over_200_gt_128"),
    (16, 255,  256, "over_256_gt_255"),
    (17, 256,  257, "over_257_gt_256"),
    (18, 300,  310, "over_310_gt_300"),
    (19, 400,  450, "over_450_gt_400"),
    (20, 512,  520, "over_520_gt_512")
  ]
  specs.map fun (idx, limit, count, tag) =>
    let o := fcRunRawBodyClean limit (fcRepeatChunk count 1)
    let ok := o.bodyAccepted
    { vectorId := "FY-H3-" ++ pad2 idx
      advisory := "H3"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := if ok then 200 else 413
      payloadTag := tag
      paramA := limit
      paramB := count }

private def mkH4Vectors : List GoldenVectorRow :=
  let xAdmin : List Nat := [88, 45, 65, 100, 109, 105, 110]
  let xTok : List Nat := [88, 45, 65, 100, 109, 105, 110, 45, 84, 111, 107, 101, 110]
  let baseTree : HeaderSchemaTree :=
    .allOf (.leaf [xAdmin] [] [(xAdmin, [xTok])] []) (.leaf [] [xTok] [] [])
  let specs : List (Nat × Bool × String × Nat × Nat) := [
    (1,  false, "dep_arr_satisfied",        0, 1),
    (2,  false, "dep_arr_trigger_absent",   0, 0),
    (3,  false, "dep_req_satisfied",        1, 1),
    (4,  false, "dep_schema_satisfied",     2, 1),
    (5,  false, "allof_nested_satisfied",   3, 1),
    (6,  false, "anyof_nested_satisfied",   4, 1),
    (7,  false, "oneof_nested_satisfied",   5, 1),
    (8,  false, "ifthen_nested_satisfied",  6, 1),
    (9,  false, "defs_ref_satisfied",       7, 1),
    (10, false, "not_nested_satisfied",     8, 1),
    (11, true,  "dep_arr_missing_token",    0, 0),
    (12, true,  "dep_arr_mixed_case_miss",  0, 1),
    (13, true,  "dep_req_missing_token",    1, 0),
    (14, true,  "dep_schema_missing_req",   2, 0),
    (15, true,  "allof_nested_missing_req", 3, 0),
    (16, true,  "anyof_nested_missing_req", 4, 0),
    (17, true,  "oneof_nested_both_fail",   5, 0),
    (18, true,  "ifthen_missing_then_hdr",  6, 0),
    (19, true,  "defs_ref_missing_req",     7, 0),
    (20, true,  "not_forbidden_hdr_sent",   8, 0)
  ]
  specs.map fun (idx, viol, tag, pa, pb) =>
    let o := fcEvalH4Clean ⟨baseTree, viol⟩
    let ok := o.requestAccepted
    { vectorId := "FY-H4-" ++ pad2 idx
      advisory := "H4"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := if ok then 200 else 400
      payloadTag := tag
      paramA := pa
      paramB := pb }

private def mkH5Vectors : List GoldenVectorRow :=
  let specs : List (Nat × RequestPart × RouteSchemaVal × String × Nat × Nat) := [
    (1,  .headers,     .boolTrue,       "headers_bool_true",      0, 1),
    (2,  .body,        .boolTrue,       "body_bool_true",         1, 1),
    (3,  .querystring, .boolTrue,       "querystring_bool_true",  2, 1),
    (4,  .queryAlias,  .boolTrue,       "query_alias_bool_true",  3, 1),
    (5,  .params,      .boolTrue,       "params_bool_true",       4, 1),
    (6,  .bodyContent, .boolTrue,       "body_content_bool_true", 5, 1),
    (7,  .headers,     .objSchema true, "headers_obj_valid",      0, 2),
    (8,  .body,        .objSchema true, "body_obj_valid",         1, 2),
    (9,  .querystring, .objSchema true, "querystring_obj_valid",  2, 2),
    (10, .params,      .objSchema true, "params_obj_valid",       4, 2),
    (11, .headers,     .boolFalse,      "headers_bool_false",     0, 0),
    (12, .body,        .boolFalse,      "body_bool_false",        1, 0),
    (13, .querystring, .boolFalse,      "querystring_bool_false", 2, 0),
    (14, .queryAlias,  .boolFalse,      "query_alias_bool_false", 3, 0),
    (15, .params,      .boolFalse,      "params_bool_false",      4, 0),
    (16, .bodyContent, .boolFalse,      "body_content_false_json",5, 0),
    (17, .headers,     .boolFalse,      "headers_false_with_hdr", 0, 3),
    (18, .body,        .boolFalse,      "body_false_empty_obj",   1, 3),
    (19, .queryAlias,  .boolFalse,      "query_false_with_param", 3, 3),
    (20, .params,      .boolFalse,      "params_false_with_id",   4, 3)
  ]
  specs.map fun (idx, part, sv, tag, pa, pb) =>
    let o := fcEvalH5Clean ⟨part, sv⟩
    let ok := o.requestAccepted
    { vectorId := "FY-H5-" ++ pad2 idx
      advisory := "H5"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := if ok then 200 else 400
      payloadTag := tag
      paramA := pa
      paramB := pb }

private def mkH6Vectors : List GoldenVectorRow :=
  let specs : List (Nat × Bool × Bool × Bool × String × Nat × Nat) := [
    (1,  true,  false, false, "reg_id_req_present",       1, 0),
    (2,  true,  false, false, "reg_id_dep_satisfied",     1, 1),
    (3,  true,  false, false, "reg_id_allof_satisfied",   1, 2),
    (4,  true,  false, false, "reg_id_prop_type_ok",      1, 3),
    (5,  true,  false, false, "reg_id_depreq_satisfied",  1, 4),
    (6,  false, false, false, "inline_hdr_req_ok",        0, 0),
    (7,  false, false, false, "inline_hdr_dep_ok",        0, 1),
    (8,  true,  false, false, "reg_id_getschema_ok",      1, 5),
    (9,  true,  false, false, "reg_id_clone_ok",          1, 6),
    (10, true,  false, false, "reg_id_multi_hdr_ok",      1, 7),
    (11, true,  false, true,  "reg_id_req_missing",       1, 0),
    (12, true,  false, true,  "reg_id_dep_violated",      1, 1),
    (13, true,  false, true,  "reg_id_allof_violated",    1, 2),
    (14, true,  false, true,  "reg_id_prop_type_bad",     1, 3),
    (15, true,  false, true,  "reg_id_depreq_violated",   1, 4),
    (16, true,  false, true,  "reg_id_getschema_missing", 1, 5),
    (17, true,  false, true,  "reg_id_clone_missing",     1, 6),
    (18, true,  false, true,  "reg_id_multi_hdr_missing", 1, 7),
    (19, true,  false, true,  "reg_id_enum_mismatch",     1, 8),
    (20, true,  false, true,  "reg_id_minlen_violated",   1, 9)
  ]
  specs.map fun (idx, hasId, hasExt, viol, tag, pa, pb) =>
    let o := fcEvalH6Clean ⟨hasId, hasExt, viol⟩
    let ok := o.requestAccepted
    { vectorId := "FY-H6-" ++ pad2 idx
      advisory := "H6"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := if ok then 200 else 400
      payloadTag := tag
      paramA := pa
      paramB := pb }

private def mkH7Vectors : List GoldenVectorRow :=
  let specs : List (Nat × Bool × Bool × Bool × Bool × Bool × String × Nat × Nat) := [
    (1,  false, false, false, false, false, "fast_sync_handler",      0, 200),
    (2,  false, false, false, false, false, "fast_async_handler_5ms", 1, 200),
    (3,  false, false, false, false, false, "fast_stream_10ms",       2, 200),
    (4,  false, false, false, false, false, "fast_onsend_hook",       3, 200),
    (5,  false, false, false, false, false, "fast_preser_hook",       4, 200),
    (6,  false, false, false, false, false, "fast_json_reply",        0, 200),
    (7,  false, false, false, false, false, "fast_text_reply",        0, 200),
    (8,  false, false, false, false, false, "fast_buffer_reply",      0, 200),
    (9,  false, false, false, false, false, "fast_async_12ms",        1, 200),
    (10, false, false, false, false, false, "fast_stream_end_ok",     2, 200),
    (11, true,  false, false, false, false, "timeout_slow_handler",   1, 503),
    (12, true,  true,  false, false, false, "timeout_stream_sent_1",  2, 499),
    (13, true,  true,  false, false, false, "timeout_stream_sent_2",  2, 499),
    (14, true,  false, true,  false, false, "timeout_during_onerror", 3, 500),
    (15, true,  false, true,  false, false, "timeout_onerror_async",  3, 500),
    (16, true,  false, false, true,  false, "timeout_stale_onsend_1", 4, 503),
    (17, true,  false, false, true,  false, "timeout_stale_onsend_2", 4, 503),
    (18, true,  false, false, false, true,  "timeout_late_send_1",    5, 503),
    (19, true,  false, false, false, true,  "timeout_late_send_2",    5, 503),
    (20, true,  false, false, true,  true,  "timeout_stale_preser",   6, 503)
  ]
  specs.map fun (idx, tf, hs, oe, stale, late, tag, pa, code) =>
    let o := fcEvalH7Clean ⟨tf, hs, oe, stale, late⟩
    let ok := (!o.timeoutFired) && (!o.uncaughtCrash) && (!o.stalePayloadWritten)
    { vectorId := "FY-H7-" ++ pad2 idx
      advisory := "H7"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := code
      payloadTag := tag
      paramA := pa
      paramB := if hs then 1 else 0 }

private def mkH8Vectors : List GoldenVectorRow :=
  let xDbg : List Nat := [88, 45, 68, 101, 98, 117, 103, 45, 79, 118, 101, 114, 114, 105, 100, 101]
  let allowVal : List Nat := [65, 108, 108, 111, 119, 67, 97, 115, 101]
  let ps : PropNamesSchema :=
    { propNameEnums := [xDbg], propNameConst := some xDbg, valueEnums := [allowVal] }
  let specs : List (Nat × Bool × Bool × Bool × String × Nat × Nat) := [
    (1,  true,  true,  false, "h2_trailer_single_ok",       2, 1),
    (2,  true,  true,  false, "h2_trailer_multi_ok",        2, 2),
    (3,  true,  true,  false, "h2_trailer_async_ok",        2, 3),
    (4,  true,  true,  false, "h2_trailer_stream_ok",       2, 4),
    (5,  false, true,  false, "h1_trailer_chunked_ok",      1, 1),
    (6,  false, false, false, "propnames_enum_clean_hdr",   0, 1),
    (7,  false, false, false, "propnames_const_clean_hdr",  0, 2),
    (8,  false, false, false, "propnames_val_case_exact",   0, 3),
    (9,  true,  false, false, "h2_no_trailer_clean_hdr",    2, 0),
    (10, false, true,  false, "h1_trailer_async_ok",        1, 2),
    (11, false, false, true,  "propnames_not_enum_upper",   0, 1),
    (12, false, false, true,  "propnames_not_enum_mixed",   0, 2),
    (13, false, false, true,  "propnames_not_const_upper",  0, 3),
    (14, false, false, true,  "propnames_allof_not_enum",   0, 4),
    (15, false, false, true,  "propnames_anyof_enum_miss",  0, 5),
    (16, false, false, true,  "propnames_nested_not_const", 0, 6),
    (17, false, false, true,  "propnames_allowlist_miss",   0, 7),
    (18, false, false, true,  "propnames_val_case_reject",  0, 8),
    (19, true,  true,  true,  "h2_trailer_propname_deny",   2, 1),
    (20, false, false, true,  "propnames_multi_deny_hit",   0, 9)
  ]
  specs.map fun (idx, isH2, hasTr, forb, tag, pa, pb) =>
    let o := fcEvalH8Clean ⟨isH2, hasTr, ps, forb⟩
    let ok := o.requestAccepted && (!o.h2Crash)
    { vectorId := "FY-H8-" ++ pad2 idx
      advisory := "H8"
      kind := if ok then "accept" else "reject"
      expectedOk := ok
      expectedCode := if ok then 200 else 400
      payloadTag := tag
      paramA := pa
      paramB := pb }

def allGoldenVectors : List GoldenVectorRow :=
  mkH1Vectors ++ mkH2Vectors ++ mkH3Vectors ++ mkH4Vectors ++
  mkH5Vectors ++ mkH6Vectors ++ mkH7Vectors ++ mkH8Vectors

def renderGoldenVectorsJson : String :=
  let acceptCnt := (allGoldenVectors.filter (fun v => v.expectedOk)).length
  let rejectCnt := (allGoldenVectors.filter (fun v => !v.expectedOk)).length
  jObj [
    jField "schema_version" (jStr "fastify-golden-vectors-v1"),
    jField "upstream_repo" (jStr "https://github.com/fastify/fastify"),
    jField "upstream_tag" (jStr "v5.12.10"),
    jField "upstream_commit" (jStr "b6effe0d948fc048c6e24fb98e9c3be5655e73e8"),
    jField "total_vectors" (jNat allGoldenVectors.length),
    jField "accept_vectors" (jNat acceptCnt),
    jField "reject_vectors" (jNat rejectCnt),
    jField "vectors" (jArr (allGoldenVectors.map renderVectorRow))
  ] ++ "\n"

def main (args : List String) : IO Unit := do
  let payload := renderGoldenVectorsJson
  if args.contains "--stdout" then
    IO.print payload
  else
    IO.FS.writeFile "../artifacts/golden_vectors.json" payload
    IO.println s!"WROTE {allGoldenVectors.length} golden vectors to ../artifacts/golden_vectors.json"

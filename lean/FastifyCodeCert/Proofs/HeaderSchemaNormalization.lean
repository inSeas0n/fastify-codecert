/-
  FastifyCodeCert.Proofs.HeaderSchemaNormalization — Pillar P3 Universal Proofs (FY04, FY05, FY06, M2)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec
import FastifyCodeCert.Spec.HeaderSchemaNormalization

namespace FastifyCodeCert.Proofs.P3

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3

/-! ### Constructive ASCII Lowercasing Soundness (Zero Axioms) -/

theorem fcToLowerByte_not_upper (b : Nat) : fcIsUpperAscii (fcToLowerByte b) = false := by
  dsimp only [fcToLowerByte]
  cases hu : fcIsUpperAscii b with
  | false => exact hu
  | true =>
    have hrange : 65 ≤ b ∧ b ≤ 90 := of_decide_eq_true hu
    have hgt : 90 < b + 32 := Nat.lt_of_lt_of_le (by decide : 90 < 65 + 32) (Nat.add_le_add_right hrange.1 32)
    have hnot : ¬ (65 ≤ b + 32 ∧ b + 32 ≤ 90) := fun h => Nat.not_le_of_gt hgt h.2
    exact decide_eq_false hnot

theorem fcToLowerBytes_no_upper (bs : List Nat) : fcHasUpperBytes (fcToLowerBytes bs) = false := by
  induction bs with
  | nil => rfl
  | cons b tl ih =>
    show (fcIsUpperAscii (fcToLowerByte b) || fcHasUpperBytes (fcToLowerBytes tl)) = false
    rw [fcToLowerByte_not_upper b, ih]
    rfl

theorem fcAllBytesLower_toLower (bs : List Nat) : fcAllBytesLower (fcToLowerBytes bs) = true := by
  dsimp only [fcAllBytesLower]
  rw [fcToLowerBytes_no_upper bs]
  rfl

theorem fcAllNamesLower_lowerList (ss : List (List Nat)) :
    fcAllNamesLower (fcLowerNameList ss) = true := by
  induction ss with
  | nil => rfl
  | cons s tl ih =>
    show (fcAllBytesLower (fcToLowerBytes s) && fcAllNamesLower (fcLowerNameList tl)) = true
    rw [fcAllBytesLower_toLower s, ih]
    rfl

theorem fcAllPairsLower_lowerPairs (ps : List (List Nat × List (List Nat))) :
    fcAllPairsLower (fcLowerPairList ps) = true := by
  induction ps with
  | nil => rfl
  | cons kv tl ih =>
    cases kv with
    | mk k vs =>
      show (fcAllBytesLower (fcToLowerBytes k) && fcAllNamesLower (fcLowerNameList vs) &&
            fcAllPairsLower (fcLowerPairList tl)) = true
      rw [fcAllBytesLower_toLower k, fcAllNamesLower_lowerList vs, ih]
      rfl

/-! ### FY04 (H4 & M2): Recursive Header Schema Case Normalization -/

theorem fcNormalizeHeaderTreeClean_all_lower (t : HeaderSchemaTree) :
    fcTreeAllHeaderKeysLower (fcNormalizeHeaderTreeClean t) = true := by
  induction t with
  | leaf props req depArr depReq =>
    show (fcAllNamesLower (fcLowerNameList props) &&
          fcAllNamesLower (fcLowerNameList req) &&
          fcAllPairsLower (fcLowerPairList depArr) &&
          fcAllPairsLower (fcLowerPairList depReq)) = true
    rw [fcAllNamesLower_lowerList props, fcAllNamesLower_lowerList req,
        fcAllPairsLower_lowerPairs depArr, fcAllPairsLower_lowerPairs depReq]
    rfl
  | allOf l r ihl ihr =>
    show (fcTreeAllHeaderKeysLower (fcNormalizeHeaderTreeClean l) &&
          fcTreeAllHeaderKeysLower (fcNormalizeHeaderTreeClean r)) = true
    rw [ihl, ihr]
    rfl
  | depSchema trig sub ihs =>
    show (fcAllBytesLower (fcToLowerBytes trig) &&
          fcTreeAllHeaderKeysLower (fcNormalizeHeaderTreeClean sub)) = true
    rw [fcAllBytesLower_toLower trig, ihs]
    rfl
  | negSub sub ihs =>
    exact ihs

theorem h4_clean_satisfies_spec (inp : H4Input) :
    let o := fcEvalH4Clean inp
    H4HeaderCaseNormSpec o.allHeaderKeysLower o.depViolated o.requestAccepted := by
  cases inp with
  | mk tree depViol =>
    dsimp only [fcEvalH4Clean, H4HeaderCaseNormSpec]
    have hl : fcTreeAllHeaderKeysLower (fcNormalizeHeaderTreeClean tree) = true :=
      fcNormalizeHeaderTreeClean_all_lower tree
    rw [hl]
    refine ⟨rfl, ?_⟩
    intro hdv
    rw [hdv]
    rfl

theorem h4_clean_rejects_violated_dependency (tree : HeaderSchemaTree) :
    (fcEvalH4Clean ⟨tree, true⟩).requestAccepted = false :=
  (h4_clean_satisfies_spec ⟨tree, true⟩).2 rfl

/-! ### FY05 (H5): Boolean `false` Request Schema Compilation -/

theorem h5_clean_satisfies_spec (inp : H5Input) :
    let o := fcEvalH5Clean inp
    H5BoolFalseSchemaSpec o.isBoolFalse o.validatorCompiled o.requestAccepted := by
  cases inp with
  | mk part sv =>
    cases sv with
    | undef =>
      exact fun hf => False.elim (Bool.noConfusion hf)
    | boolFalse =>
      exact fun _ => ⟨rfl, rfl⟩
    | boolTrue =>
      exact fun hf => False.elim (Bool.noConfusion hf)
    | objSchema ok =>
      exact fun hf => False.elim (Bool.noConfusion hf)

theorem h5_clean_compiles_and_rejects_bool_false (part : RequestPart) :
    let o := fcEvalH5Clean ⟨part, .boolFalse⟩
    o.validatorCompiled = true ∧ o.requestAccepted = false :=
  ⟨rfl, rfl⟩

/-! ### FY06 (H6): Registered `$id` Header Schema Normalization -/

theorem h6_clean_satisfies_spec (inp : H6Input) :
    let o := fcEvalH6Clean inp
    H6RegisteredIdHeaderSpec o.hasRootId o.hasExternalRef o.compiledHasRootId
      o.normalizedCompiled o.constraintViolated o.requestAccepted := by
  cases inp with
  | mk hasId hasExt viol =>
    cases hasExt with
    | true =>
      exact ⟨fun _ hne => False.elim (Bool.noConfusion hne),
             fun hne _ => False.elim (Bool.noConfusion hne)⟩
    | false =>
      cases hasId with
      | false =>
        cases viol with
        | false =>
          exact ⟨fun hi _ => False.elim (Bool.noConfusion hi),
                 fun _ hv => False.elim (Bool.noConfusion hv)⟩
        | true =>
          exact ⟨fun hi _ => False.elim (Bool.noConfusion hi), fun _ _ => rfl⟩
      | true =>
        cases viol with
        | false =>
          exact ⟨fun _ _ => ⟨rfl, rfl⟩, fun _ hv => False.elim (Bool.noConfusion hv)⟩
        | true =>
          exact ⟨fun _ _ => ⟨rfl, rfl⟩, fun _ _ => rfl⟩

theorem h6_clean_strips_root_id_without_external_ref (viol : Bool) :
    let o := fcEvalH6Clean ⟨true, false, viol⟩
    o.compiledHasRootId = false ∧ o.normalizedCompiled = true :=
  ⟨rfl, rfl⟩

theorem h6_clean_rejects_violated_registered_id_header :
    (fcEvalH6Clean ⟨true, false, true⟩).requestAccepted = false :=
  rfl

end FastifyCodeCert.Proofs.P3

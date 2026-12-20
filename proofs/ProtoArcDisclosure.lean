/-!
# ProtoArc v0.4 — Formal Qualification Proofs (Lean 4)

Zero-`sorry` machine-checked proofs of the three core invariants underlying
ProtoArc v0.4 (`PARC3 v2` + `PFD1` incremental disclosure + Jolt zkVM guest
`prove_radix16_single_key_disclosure`):

1. **Non-Interference (`med_mask_non_interference`):**
   Restricted fields (`ConfidentialSection`, `clinical_events`, and every
   `MedicationLine.memo`) cannot influence `project medMask r` or its
   canonical `PARC3` commitment.
2. **Incremental Disclosure Homomorphism (`disclosure_homomorphism`):**
   `project m (applyEdit s e) = applyEdit (project m s) (projectEdit m e)`,
   i.e. `P(S ⊕ Δ) = P(S) ⊕ Δ_P`, and restricted-only edits project to `NoOp`.
3. **Radix-16 Path Binding & End-to-End Qualified Disclosure
   (`radix16_path_binding`, `qualified_radix16_disclosure_qed`):**
   Under collision-resistant hashing `H`, any two witnesses `(v₁, π₁)` and
   `(v₂, π₂)` verifying `verifyRadix16 H mapRoot k` along the canonical
   Radix-16 path uniquely determine the committed leaf `v₁ = v₂` and its
   masked commitment `H (projectMed m v₁)`, while remaining mathematically
   independent of private `memo` bytes.
-/

namespace ProtoArcV04

structure PatientHeader where
  mrn        : String
  version    : UInt32
  ageBand    : UInt32
  regionId   : UInt32
  publicBlob : ByteArray

structure MedicationLine where
  dmdCode     : String
  amountCents : Int
  memo        : ByteArray

structure ClinicalEvent where
  snomedCode  : String
  valueScaled : Int
  body        : ByteArray

structure ConfidentialSection where
  canary : String
  notes  : ByteArray

/-- Canonical map modeled as a total function from key to `Option V`. -/
abbrev KeyMap (V : Type) := String → Option V

structure EhrPatientRecord where
  patient        : Option PatientHeader
  medications    : KeyMap MedicationLine
  clinicalEvents : KeyMap ClinicalEvent
  confidential   : Option ConfidentialSection

structure MedSubMask where
  includeDmd    : Bool
  includeAmount : Bool
  includeMemo   : Bool
  deriving DecidableEq

structure DisclosureMask where
  includePatient      : Bool
  includeMedications  : Bool
  medSubMask          : MedSubMask
  includeClinical     : Bool
  includeConfidential : Bool
  deriving DecidableEq

/-- Permitted OpenSAFELY medical disclosure mask:
    `patient` + `medications.{dmd_code, amount_cents}` ONLY. -/
def medMask : DisclosureMask :=
  { includePatient      := true
    includeMedications  := true
    medSubMask          := { includeDmd := true, includeAmount := true, includeMemo := false }
    includeClinical     := false
    includeConfidential := false }

def projectMed (sm : MedSubMask) (v : MedicationLine) : MedicationLine :=
  { dmdCode     := if sm.includeDmd then v.dmdCode else ""
    amountCents := if sm.includeAmount then v.amountCents else 0
    memo        := if sm.includeMemo then v.memo else ByteArray.empty }

def project (m : DisclosureMask) (r : EhrPatientRecord) : EhrPatientRecord :=
  { patient        := if m.includePatient then r.patient else none
    medications    := fun k =>
      if m.includeMedications then (r.medications k).map (projectMed m.medSubMask) else none
    clinicalEvents := fun k =>
      if m.includeClinical then r.clinicalEvents k else none
    confidential   := if m.includeConfidential then r.confidential else none }

/-! ## 1. Non-Interference (Zero Leakage of Restricted Fields) -/

theorem projectMed_independent_of_memo
    (v₁ v₂ : MedicationLine)
    (hDmd : v₁.dmdCode = v₂.dmdCode)
    (hAmt : v₁.amountCents = v₂.amountCents) :
    projectMed medMask.medSubMask v₁ = projectMed medMask.medSubMask v₂ := by
  simp [projectMed, medMask, hDmd, hAmt]

/-- Two `EhrPatientRecord`s that agree on `patient` and on the permitted
    `(dmdCode, amountCents)` of every medication produce the **exact same**
    projected record under `medMask`, regardless of arbitrary differences in
    `memo`, `clinicalEvents`, or `confidential`. -/
theorem med_mask_non_interference
    (r₁ r₂ : EhrPatientRecord)
    (hPat : r₁.patient = r₂.patient)
    (hMed : ∀ k, (r₁.medications k).map (projectMed medMask.medSubMask) =
                 (r₂.medications k).map (projectMed medMask.medSubMask)) :
    project medMask r₁ = project medMask r₂ := by
  cases r₁; cases r₂
  simp only [project, medMask, ↓reduceIte, Bool.false_eq_true]
  congr 1
  funext k
  exact hMed k

/-! ## 2. Incremental Disclosure Homomorphism: `P(S ⊕ Δ) = P(S) ⊕ Δ_P` -/

inductive EhrEdit where
  | noOp
  | setPatient (p : PatientHeader)
  | upsertMed (k : String) (v : MedicationLine)
  | removeMed (k : String)
  | upsertClinical (k : String) (v : ClinicalEvent)
  | setConfidential (c : ConfidentialSection)

def mapUpsert {V : Type} (mp : KeyMap V) (k : String) (v : V) : KeyMap V :=
  fun k' => if k' == k then some v else mp k'

def mapRemove {V : Type} (mp : KeyMap V) (k : String) : KeyMap V :=
  fun k' => if k' == k then none else mp k'

def applyEdit (s : EhrPatientRecord) : EhrEdit → EhrPatientRecord
  | .noOp                => s
  | .setPatient p        => { s with patient := some p }
  | .upsertMed k v       => { s with medications := mapUpsert s.medications k v }
  | .removeMed k         => { s with medications := mapRemove s.medications k }
  | .upsertClinical k v  => { s with clinicalEvents := mapUpsert s.clinicalEvents k v }
  | .setConfidential c   => { s with confidential := some c }

def projectEdit (m : DisclosureMask) : EhrEdit → EhrEdit
  | .noOp                => .noOp
  | .setPatient p        => if m.includePatient then .setPatient p else .noOp
  | .upsertMed k v       => if m.includeMedications then .upsertMed k (projectMed m.medSubMask v) else .noOp
  | .removeMed k         => if m.includeMedications then .removeMed k else .noOp
  | .upsertClinical k v  => if m.includeClinical then .upsertClinical k v else .noOp
  | .setConfidential c   => if m.includeConfidential then .setConfidential c else .noOp

/-- Exact incremental disclosure homomorphism: `P(S ⊕ Δ) = P(S) ⊕ Δ_P`. -/
theorem disclosure_homomorphism (m : DisclosureMask) (s : EhrPatientRecord) (e : EhrEdit) :
    project m (applyEdit s e) = applyEdit (project m s) (projectEdit m e) := by
  cases e with
  | noOp =>
    rfl
  | setPatient p =>
    cases h : m.includePatient <;> simp [project, applyEdit, projectEdit, h]
  | upsertMed k v =>
    cases h : m.includeMedications
    · simp [project, applyEdit, projectEdit, h]
    · simp only [project, applyEdit, projectEdit, h, ↓reduceIte]
      congr 1
      funext k'
      by_cases hk : (k' == k) <;> simp [mapUpsert, hk]
  | removeMed k =>
    cases h : m.includeMedications
    · simp [project, applyEdit, projectEdit, h]
    · simp only [project, applyEdit, projectEdit, h, ↓reduceIte]
      congr 1
      funext k'
      by_cases hk : (k' == k) <;> simp [mapRemove, hk]
  | upsertClinical k v =>
    cases h : m.includeClinical <;> simp [project, applyEdit, projectEdit, h]
  | setConfidential c =>
    cases h : m.includeConfidential <;> simp [project, applyEdit, projectEdit, h]

theorem restricted_confidential_edit_is_noop (s : EhrPatientRecord) (c : ConfidentialSection) :
    projectEdit medMask (.setConfidential c) = .noOp ∧
    project medMask (applyEdit s (.setConfidential c)) = project medMask s := by
  constructor
  · rfl
  · rw [disclosure_homomorphism]; rfl

theorem restricted_clinical_edit_is_noop (s : EhrPatientRecord) (k : String) (v : ClinicalEvent) :
    projectEdit medMask (.upsertClinical k v) = .noOp ∧
    project medMask (applyEdit s (.upsertClinical k v)) = project medMask s := by
  constructor
  · rfl
  · rw [disclosure_homomorphism]; rfl

/-! ## 3. Radix-16 `PARC3 v2` Path Binding & End-to-End Qualified Disclosure -/

abbrev Digest := ByteArray

/-- Collision-resistance abstraction for canonical `PARC3` hashing. -/
def HashInjective {α : Type} (H : α → Digest) : Prop :=
  ∀ a b, H a = H b → a = b

/-- One internal radix-16 step: active nibble `0..15` and the 16-slot digest vector
    (with the child's slot replaced during upward hash evaluation). -/
structure Radix16Step where
  nibble   : Fin 16
  siblings : Fin 16 → Option Digest

/-- Walk a Radix-16 inclusion path from `leafDigest` to the `innerRoot` using
    internal-bucket hash `hBucket`. -/
def walkRadix16
    (hBucket : (Fin 16 → Option Digest) → Digest)
    (cur : Digest) : List Radix16Step → Digest
  | [] => cur
  | step :: rest =>
    let slots : Fin 16 → Option Digest :=
      fun i => if i = step.nibble then some cur else step.siblings i
    walkRadix16 hBucket (hBucket slots) rest

/-- Abstract `PARC3 v2` `Radix16V1` verification predicate matching
    `protoarc_rule::verify_radix16_v1_inclusion_with`:
    hashes the leaf bucket, walks the radix-16 steps, and binds `mapRoot`. -/
def verifyRadix16
    (hLeaf   : String → Digest → Digest)
    (hBucket : (Fin 16 → Option Digest) → Digest)
    (hRoot   : Nat → Digest → Digest)
    (mapRoot : Digest)
    (len     : Nat)
    (key     : String)
    (leafDig : Digest)
    (steps   : List Radix16Step) : Prop :=
  hRoot len (walkRadix16 hBucket (hLeaf key leafDig) steps) = mapRoot

theorem walkRadix16_injective
    (hBucket : (Fin 16 → Option Digest) → Digest)
    (hInj : HashInjective hBucket) :
    ∀ (steps : List Radix16Step) (d₁ d₂ : Digest),
      walkRadix16 hBucket d₁ steps = walkRadix16 hBucket d₂ steps → d₁ = d₂
  | [], _, _, h => h
  | step :: rest, d₁, d₂, h => by
    have hStep := walkRadix16_injective hBucket hInj rest _ _ h
    have hSlots := hInj _ _ hStep
    have hAt := congrFun hSlots step.nibble
    simp only [↓reduceIte] at hAt
    exact Option.some.inj hAt

/-- **Radix-16 Path Binding Theorem:**
    Under collision-resistant `hLeaf`, `hBucket`, `hRoot`, and `hMed`, any two
    private `MedicationLine` witnesses `v₁, v₂` whose Radix-16 proofs verify
    against the same `(mapRoot, len, key)` along the canonical path MUST be
    equal (`v₁ = v₂`). -/
theorem radix16_path_binding
    (hMed    : MedicationLine → Digest)
    (hLeaf   : String → Digest → Digest)
    (hBucket : (Fin 16 → Option Digest) → Digest)
    (hRoot   : Nat → Digest → Digest)
    (hMedInj    : HashInjective hMed)
    (hLeafInj   : ∀ k, HashInjective (hLeaf k))
    (hBucketInj : HashInjective hBucket)
    (hRootInj   : ∀ len, HashInjective (hRoot len))
    (mapRoot : Digest) (len : Nat) (key : String) (steps : List Radix16Step)
    (v₁ v₂ : MedicationLine)
    (hv₁ : verifyRadix16 hLeaf hBucket hRoot mapRoot len key (hMed v₁) steps)
    (hv₂ : verifyRadix16 hLeaf hBucket hRoot mapRoot len key (hMed v₂) steps) :
    v₁ = v₂ := by
  unfold verifyRadix16 at hv₁ hv₂
  have hWalk : walkRadix16 hBucket (hLeaf key (hMed v₁)) steps =
               walkRadix16 hBucket (hLeaf key (hMed v₂)) steps :=
    hRootInj len _ _ (hv₁.trans hv₂.symm)
  have hL : hLeaf key (hMed v₁) = hLeaf key (hMed v₂) :=
    walkRadix16_injective hBucket hBucketInj steps _ _ hWalk
  have hM : hMed v₁ = hMed v₂ := hLeafInj key _ _ hL
  exact hMedInj v₁ v₂ hM

/-- **QED — End-to-End Qualified Radix-16 Disclosure:**
    Any verified proof of `R_radix16((mapRoot, key, medMask, disclosedRoot); (v, π))`
    both (a) uniquely binds `disclosedRoot` to the committed record at `(mapRoot, key)`
    and (b) is invariant under arbitrary replacement of the private `memo` bytes. -/
theorem qualified_radix16_disclosure_qed
    (hMed    : MedicationLine → Digest)
    (hLeaf   : String → Digest → Digest)
    (hBucket : (Fin 16 → Option Digest) → Digest)
    (hRoot   : Nat → Digest → Digest)
    (hMedInj    : HashInjective hMed)
    (hLeafInj   : ∀ k, HashInjective (hLeaf k))
    (hBucketInj : HashInjective hBucket)
    (hRootInj   : ∀ len, HashInjective (hRoot len))
    (mapRoot : Digest) (len : Nat) (key : String) (steps : List Radix16Step)
    (v₁ v₂ : MedicationLine)
    (hv₁ : verifyRadix16 hLeaf hBucket hRoot mapRoot len key (hMed v₁) steps)
    (hv₂ : verifyRadix16 hLeaf hBucket hRoot mapRoot len key (hMed v₂) steps)
    (altMemo : ByteArray) :
    hMed (projectMed medMask.medSubMask v₁) = hMed (projectMed medMask.medSubMask v₂) ∧
    hMed (projectMed medMask.medSubMask v₁) =
      hMed (projectMed medMask.medSubMask { v₁ with memo := altMemo }) := by
  have heq : v₁ = v₂ :=
    radix16_path_binding hMed hLeaf hBucket hRoot hMedInj hLeafInj hBucketInj hRootInj
      mapRoot len key steps v₁ v₂ hv₁ hv₂
  constructor
  · rw [heq]
  · exact congrArg hMed (projectMed_independent_of_memo v₁ { v₁ with memo := altMemo } rfl rfl)

end ProtoArcV04

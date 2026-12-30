/- SPDX-License-Identifier: GPL-2.0-only -/
import H2.Contract

namespace HearthProof.H2

private theorem partition (a b : Bytes) (i m n : Nat) (ilo : i ≤ m) (ihi : m ≤ n) :
    Same a b i n ↔ Same a b i m ∧ Same a b m n := by
  constructor
  · intro eq
    exact ⟨fun j lo hi => eq j lo (Nat.lt_of_lt_of_le hi ihi),
           fun j lo hi => eq j (Nat.le_trans ilo lo) hi⟩
  · rintro ⟨left, right⟩ j lo hi
    exact if h : j < m then left j lo h else right j (Nat.le_of_not_lt h) hi

theorem byteLoop : ByteLoop := by
  intro a b n
  induction n with
  | zero =>
    intro i
    simp [byByte, Same]
    intro j lo hi
    omega
  | succ n ih =>
    intro i
    rw [byByte, partition a b i (i+1) (i+(n+1)) (by omega) (by omega)]
    have singleton : Same a b i (i+1) ↔ a i = b i := by
      constructor
      · exact fun h => h i (by omega) (by omega)
      · intro eq j lo hi
        have : j = i := by omega
        exact this.symm ▸ eq
    rw [singleton, show i + (n + 1) = i + 1 + n by omega, ← ih]
    split <;> simp_all

private theorem accumulate (a b : Bytes) (n : Nat) (step : Step) (law : StepLaw a b n step)
    (fuel i : Nat) (ok : Bool) (count : fuel = (n-i)/8) (bound : i ≤ n)
    (aligned : i % 8 = 0) (initial : i = 0 → ok = true) :
    byBlock step fuel i ok = true ↔ ok = true ∧ Same a b i n := by
  induction fuel generalizing i ok with
  | zero =>
    rw [byBlock, law i ok bound aligned initial, Nat.min_eq_left (by omega)]
  | succ fuel ih =>
    have full : i + 8 ≤ n := by omega
    rw [byBlock, ih (i+8) (step i ok) (by omega) full (by omega) (by omega)]
    rw [law i ok bound aligned initial, Nat.min_eq_right full, and_assoc]
    rw [← partition a b i (i+8) n (by omega) full]

theorem blockLoop : BlockLoop := by
  intro a b n step law i ok
  exact accumulate a b n step law _ i ok rfl

theorem boundedComparison : BoundedComparison := by
  intro a b n step bound law
  refine ⟨by omega, ?_⟩
  have h := byteLoop a b n 0
  have k := blockLoop a b n step law 0 true (by omega) rfl (by simp)
  simp only [Nat.zero_add] at h
  simp only [Nat.sub_zero, true_and] at k
  exact Bool.eq_iff_iff.mpr (h.trans k.symm)

theorem tagExact : TagExact := by
  intro x y
  constructor
  · cases x <;> cases y <;> simp only [encode, Front.stop.injEq, Front.suffix.injEq] <;> omega
  · intro eq
    exact congrArg encode eq

theorem substitute : Substitute := by
  intro p q left right query body calls
  unfold runPiece
  rw [← query, body]
  cases h : p.query with
  | none => rfl
  | some i => simp only [calls i h]

theorem prefixExtension : PrefixExtension := by
  intro n f g lf lg equal a
  let v : Fin n → UInt8 := fun i => a i.val
  have agrees : Same a (fromPrefix v) 0 n := by
    intro j _ hi
    simp [fromPrefix, hi, v]
  exact (lf _ _ agrees).trans ((equal v).trans (lg _ _ agrees).symm)

theorem readBounds : ReadBounds := by
  unfold ReadBounds
  omega

end HearthProof.H2

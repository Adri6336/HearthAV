/- SPDX-License-Identifier: GPL-2.0-only
   Exact static summaries, ordered execution and visibility. -/
import C1.Statements

namespace UTD.H9

theorem canExecute : CanExecute := by
  intro p
  induction p with
  | skip => exact ⟨[], [], .skip⟩
  | read => exact ⟨[], [.read], .read⟩
  | write => exact ⟨[], [.write], .write⟩
  | seq a b ha hb =>
    obtain ⟨i, xs, h⟩ := ha
    obtain ⟨j, ys, k⟩ := hb
    exact ⟨i ++ j, xs ++ ys, .seq h k⟩
  | branch a b ha _ =>
    obtain ⟨i, xs, h⟩ := ha
    exact ⟨false :: i, xs, .left h⟩

private theorem possibleOfRun {p cs xs} (h : Run p cs xs) (e : Effect) :
    e ∈ xs → May p e := by
  induction h with
  | skip => simp
  | read => simp [May]
  | write => simp [May]
  | seq _ _ ha hb =>
    intro member
    exact (List.mem_append.mp member).imp ha hb
  | left _ ha => exact fun member => Or.inl (ha member)
  | right _ hb => exact fun member => Or.inr (hb member)

/-- In a sequence, the side without the distinguished effect still needs
    a complete derivation. In a branch it is deliberately unexecuted. -/
private theorem runOfPossible (p : Program) (e : Effect) :
    May p e → ∃ cs xs, Run p cs xs ∧ e ∈ xs := by
  induction p with
  | skip => exact False.elim
  | read =>
    intro h
    exact ⟨[], [.read], .read, List.mem_singleton.mpr h⟩
  | write =>
    intro h
    exact ⟨[], [.write], .write, List.mem_singleton.mpr h⟩
  | seq a b ha hb =>
    intro h
    cases h with
    | inl present =>
      obtain ⟨i, xs, x, mem⟩ := ha present
      obtain ⟨j, ys, y⟩ := canExecute b
      exact ⟨_, _, .seq x y, List.mem_append.mpr (.inl mem)⟩
    | inr present =>
      obtain ⟨j, ys, y, mem⟩ := hb present
      obtain ⟨i, xs, x⟩ := canExecute a
      exact ⟨_, _, .seq x y, List.mem_append.mpr (.inr mem)⟩
  | branch a b ha hb =>
    intro h
    cases h with
    | inl present =>
      obtain ⟨i, xs, x, mem⟩ := ha present
      exact ⟨_, _, .left x, mem⟩
    | inr present =>
      obtain ⟨j, ys, y, mem⟩ := hb present
      exact ⟨_, _, .right y, mem⟩

theorem mayExact : MayExact := by
  intro p e
  refine ⟨runOfPossible p e, ?_⟩
  rintro ⟨cs, xs, run, mem⟩
  exact possibleOfRun run e mem

theorem projectionExact : ProjectionExact := by
  intro xs
  refine ⟨?_, ?_, ?_⟩
  · induction xs with
    | nil => rfl
    | cons a xs ih => simp [observe, everything] at *
  · simp [observe, hideWrites]
  · intro keep e
    exact List.mem_filter

/-- Split at the selected occurrence, rather than choosing an arbitrary
    equal element. Earlier hidden effects remain in the execution prefix. -/
theorem occurrenceWitness : OccurrenceWitness := by
  intro keep xs before e after
  induction xs generalizing before with
  | nil =>
    intro h
    cases before <;> simp [observe] at h
  | cons x xs ih =>
    intro h
    by_cases visible : keep x = true
    · have equation : x :: observe keep xs = before ++ e :: after := by
        simpa only [observe, List.filter_cons, visible, ite_true] using h
      cases before with
      | nil =>
        obtain ⟨rfl, tail⟩ := List.cons.inj equation
        exact ⟨[], xs, rfl, rfl, tail, visible⟩
      | cons y ys =>
        obtain ⟨rfl, tail⟩ := List.cons.inj equation
        obtain ⟨l, r, split, pre, post, kept⟩ := ih ys tail
        refine ⟨x :: l, r, ?_, ?_, post, kept⟩
        · rw [split]; rfl
        · change l.filter keep = ys at pre
          simp only [observe, List.filter_cons, visible, ite_true, pre]
    · have equation : observe keep xs = before ++ e :: after := by
        simpa only [observe, List.filter_cons, visible, Bool.false_eq_true, ite_false] using h
      obtain ⟨l, r, split, pre, post, kept⟩ := ih before equation
      refine ⟨x :: l, r, ?_, ?_, post, kept⟩
      · rw [split]; rfl
      · simpa only [observe, List.filter_cons, visible, Bool.false_eq_true, ite_false] using pre

theorem effectInclusions : EffectInclusions := by
  intro p cs xs run
  exact ⟨fun keep e mem => ((projectionExact xs).2.2 keep e |>.mp mem).1, possibleOfRun run⟩

theorem branchPair : BranchPair := by
  exact ⟨.left .skip, .right .write, .inr rfl, rfl, (by intro impossible; cases impossible),
         .left .skip, .right .skip⟩

end UTD.H9

/- SPDX-License-Identifier: GPL-2.0-only
   Relabel a complete typed history without creating or erasing paths. -/
import C1.Statements

namespace UTD.H8

private theorem undoSubject (f : Renaming) (a : Subject) :
    subjectMap f.back (subjectMap f.fwd a) = a := by
  cases a
  simp [subjectMap, f.left]

private theorem undoObject (f : Renaming) (x : Artifact) :
    objectMap f.back (objectMap f.fwd x) = x := by
  cases x
  simp [objectMap, f.left]

private theorem undoList (f : Renaming) (xs : List Obs) :
    (xs.map (f.fwd .observation)).map (f.back .observation) = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp only [List.map_cons, f.left, ih]

private theorem undoOption (f : Renaming) (s : SortId) (x : Option (Key s)) :
    (x.map (f.fwd s)).map (f.back s) = x := by
  cases x with
  | none => rfl
  | some x => simp [f.left]

private theorem undoReport (f : Renaming) (r : Report) :
    reportMap f.back (reportMap f.fwd r) = r := by
  cases r
  simp only [reportMap, f.left, undoSubject, undoObject, undoOption, undoList]

private def inverse (f : Renaming) : Renaming :=
  ⟨f.back, f.fwd, f.right, f.left⟩

theorem reportExact : ReportExact := by
  intro f g r
  change g.has (reportMap f.back (reportMap f.fwd r)) ↔ g.has r
  rw [undoReport]

theorem noExtraReport : NoExtraReport := by
  intro f g r h
  exact ⟨reportMap f.back r, h, undoReport (inverse f) r⟩

theorem generationSeparation : GenerationSeparation := by
  intro f
  refine ⟨?_, ?_, ?_⟩
  · intro s x y h
    exact (f.left s x).symm.trans ((congrArg (f.back s) h).trans (f.left s y))
  · intro a b hab h
    apply hab
    exact (undoSubject f a).symm.trans ((congrArg (subjectMap f.back) h).trans (undoSubject f b))
  · intro a b hab h
    apply hab
    exact (undoObject f a).symm.trans ((congrArg (objectMap f.back) h).trans (undoObject f b))

theorem metadataPreserved : MetadataPreserved := by
  intro f r offset
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, Iff.rfl, rfl, rfl, rfl, rfl, Iff.rfl⟩

/-- Attribution follows observation references only. Transport the actual
    derivation, including its direct source, with no uniqueness premise. -/
private theorem mapCredit (m : Transform) (g h : History)
    (maps : ∀ r, g.has r → h.has (reportMap m r)) {i : Obs} {o : Origin}
    (proof : Credited g i o) : Credited h (m .observation i) (m .origin o) := by
  induction proof with
  | @direct r o present source =>
    refine Credited.direct (r := reportMap m r) (maps r present) ?_
    change r.origin.map (m .origin) = some (m .origin o)
    rw [source]
    rfl
  | @via r p o present parent _ ih =>
    exact Credited.via (r := reportMap m r) (maps r present)
      (List.mem_map_of_mem parent) ih

theorem originsExact : OriginsExact := by
  intro f g i o
  constructor
  · intro h
    have back := mapCredit f.back (image f g) g (fun _ hr => hr) h
    rw [f.left, f.left] at back
    exact back
  · exact mapCredit f.fwd g (image f g) (fun r => (reportExact f g r).mpr)

theorem edgesExact : EdgesExact := by
  intro f g u k v
  change g.edge (f.back .operation (f.fwd .operation u)) k
    (f.back .operation (f.fwd .operation v)) ↔ g.edge u k v
  rw [f.left, f.left]

/-- Map each directed step of a nonempty path, including intermediate
    operations that are absent from any report in the current view. -/
private theorem mapPath (m : Op → Op) (g h : History)
    (maps : ∀ u k v, g.edge u k v → h.edge (m u) k (m v)) {u v : Op}
    (path : Reach g u v) : Reach h (m u) (m v) := by
  induction path with
  | single edge => exact .single (maps _ _ _ edge)
  | extend _ edge ih => exact .extend ih (maps _ _ _ edge)

theorem pathsExact : PathsExact := by
  intro f g u v
  constructor
  · intro h
    have back := mapPath (f.back .operation) (image f g) g (fun _ _ _ he => he) h
    rw [f.left, f.left] at back
    exact back
  · exact mapPath (f.fwd .operation) g (image f g) (fun a k b => (edgesExact f g a k b).mpr)

theorem acyclicExact : AcyclicExact := by
  intro f g
  constructor
  · intro clean x path
    exact clean (f.fwd .operation x) ((pathsExact f g x x).mpr path)
  · intro clean x path
    exact clean (f.back .operation x)
      (mapPath (f.back .operation) (image f g) g (fun _ _ _ he => he) path)

end UTD.H8

/- SPDX-License-Identifier: GPL-2.0-only
   Unified C1 formal model, frozen separately from the proof terms.
   No operational safety, sensor integrity or Python refinement assumptions. -/

namespace UTD.H8

/-- Identifier sorts are disjoint. An epoch and an object with the same
    numeric representation cannot be substituted for one another. -/
inductive SortId where
  | observation | operation | epoch | object | origin | cue

structure Key (_ : SortId) where
  token : Nat

abbrev Obs := Key .observation
abbrev Op := Key .operation
abbrev Origin := Key .origin

abbrev Transform := (s : SortId) → Key s → Key s

structure Renaming where
  fwd : Transform
  back : Transform
  left : ∀ s x, back s (fwd s x) = x
  right : ∀ s x, fwd s (back s x) = x

structure Subject where
  epoch : Key .epoch
  pid : Nat
  startNs : Nat

structure Artifact where
  object : Key .object
  version : Nat

def subjectMap (f : Transform) (x : Subject) : Subject :=
  { x with epoch := f .epoch x.epoch }

def objectMap (f : Transform) (x : Artifact) : Artifact :=
  { x with object := f .object x.object }

inductive Plane where
  | static | kernel | memory | network | deception | intent | immune | integrity

inductive Phase where
  | possible | attempted | observed | completed | intended

inductive Fact where
  | mayWrite | openForWrite | executableMapping | connection
  | canaryChange | writeRequest | persistenceMatch | objectChange

def meaning : Plane → Phase × Fact
  | .static => (.possible, .mayWrite)
  | .kernel => (.attempted, .openForWrite)
  | .memory => (.observed, .executableMapping)
  | .network => (.observed, .connection)
  | .deception => (.completed, .canaryChange)
  | .intent => (.intended, .writeRequest)
  | .immune => (.observed, .persistenceMatch)
  | .integrity => (.completed, .objectChange)

/-- Reports are typed before projection. Their plane fixes phase and fact.
    Coverage is half-open. Its authenticity and input validity are external. -/
structure Report where
  id : Obs
  op : Op
  plane : Plane
  subject : Subject
  artifact : Artifact
  value : Bool
  eventNs : Nat
  arrivalNs : Nat
  coverage : Nat × Nat
  origin : Option Origin
  parents : List Obs
  cue : Option (Key .cue)

def reportMap (f : Transform) (r : Report) : Report :=
  { r with
    id := f .observation r.id
    op := f .operation r.op
    subject := subjectMap f r.subject
    artifact := objectMap f r.artifact
    origin := r.origin.map (f .origin)
    parents := r.parents.map (f .observation)
    cue := r.cue.map (f .cue) }

def covered (r : Report) : Prop :=
  r.coverage.1 ≤ r.eventNs ∧ r.eventNs < r.coverage.2

def eventBin (offset : Int) (r : Report) : Int :=
  (Int.ofNat r.eventNs + offset) / 60000000000

def readyBin (offset : Int) (r : Report) : Int :=
  max (eventBin offset r) ((Int.ofNat r.arrivalNs + offset - 50000000 - 1) / 60000000000)

inductive Kind where
  | sequence | spawn | handoff

/-- Relations ignore record order and repeated identical deliveries.
    A dependency is an explicitly supplied, typed operation edge. -/
structure History where
  has : Report → Prop
  edge : Op → Kind → Op → Prop

/-- Relabel by inverse lookup. Report attribution and operation edges are
    separate. No reachability or transitive origin set is passed to this map. -/
def image (f : Renaming) (g : History) : History where
  has r := g.has (reportMap f.back r)
  edge u k v := g.edge (f.back .operation u) k (f.back .operation v)

/-- A supported root needs a finite attribution chain back to a direct report. -/
inductive Credited (g : History) : Obs → Origin → Prop where
  | direct {r o} : g.has r → r.origin = some o → Credited g r.id o
  | via {r p o} : g.has r → p ∈ r.parents → Credited g p o → Credited g r.id o

/-- A strict path has at least one edge, even when its endpoints coincide. -/
inductive Reach (g : History) : Op → Op → Prop where
  | single {u v k} : g.edge u k v → Reach g u v
  | extend {u v w k} : Reach g u v → g.edge v k w → Reach g u w

def Acyclic (g : History) : Prop := ∀ x, ¬ Reach g x x

end UTD.H8

namespace UTD.H9

inductive Effect where
  | read | write

inductive Program where
  | skip | read | write
  | seq (a b : Program)
  | branch (a b : Program)

/-- False chooses left, true chooses right. Both choice and effect lists
    distinguish order. Equal branch arms still give different choices. -/
inductive Run : Program → List Bool → List Effect → Prop where
  | skip : Run .skip [] []
  | read : Run .read [] [.read]
  | write : Run .write [] [.write]
  | seq {a b i j xs ys} : Run a i xs → Run b j ys → Run (.seq a b) (i ++ j) (xs ++ ys)
  | left {a b i xs} : Run a i xs → Run (.branch a b) (false :: i) xs
  | right {a b i xs} : Run b i xs → Run (.branch a b) (true :: i) xs

def May : Program → Effect → Prop
  | .skip, _ => False
  | .read, e => e = .read
  | .write, e => e = .write
  | .seq a b, e => May a e ∨ May b e
  | .branch a b, e => May a e ∨ May b e

def observe (keep : Effect → Bool) (xs : List Effect) : List Effect :=
  xs.filter keep

def everything (_ : Effect) : Bool := true

def hideWrites : Effect → Bool
  | .read => true
  | .write => false

end UTD.H9

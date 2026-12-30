/- SPDX-License-Identifier: GPL-2.0-only
   Fixed propositions for the comparator. No theorem in this file. -/
import C1.Model

namespace UTD.H8

def ReportExact : Prop :=
  ∀ (f : Renaming) (g : History) (r : Report),
    (image f g).has (reportMap f.fwd r) ↔ g.has r

def NoExtraReport : Prop :=
  ∀ (f : Renaming) (g : History) (r : Report), (image f g).has r →
    ∃ s, g.has s ∧ reportMap f.fwd s = r

def GenerationSeparation : Prop :=
  ∀ (f : Renaming),
    (∀ s x y, f.fwd s x = f.fwd s y → x = y) ∧
    (∀ a b, a ≠ b → subjectMap f.fwd a ≠ subjectMap f.fwd b) ∧
    (∀ x y, x ≠ y → objectMap f.fwd x ≠ objectMap f.fwd y)

def MetadataPreserved : Prop :=
  ∀ (f : Renaming) (r : Report) (offset : Int),
    let t := reportMap f.fwd r
    meaning t.plane = meaning r.plane ∧ t.value = r.value ∧
    t.subject.pid = r.subject.pid ∧ t.subject.startNs = r.subject.startNs ∧
    t.artifact.version = r.artifact.version ∧ t.coverage = r.coverage ∧
    (covered t ↔ covered r) ∧ t.eventNs = r.eventNs ∧ t.arrivalNs = r.arrivalNs ∧
    eventBin offset t = eventBin offset r ∧ readyBin offset t = readyBin offset r ∧
    (eventBin offset t < readyBin offset t ↔ eventBin offset r < readyBin offset r)

def OriginsExact : Prop :=
  ∀ (f : Renaming) (g : History) (i : Obs) (o : Origin),
    Credited (image f g) (f.fwd .observation i) (f.fwd .origin o) ↔ Credited g i o

def EdgesExact : Prop :=
  ∀ (f : Renaming) (g : History) (u : Op) (k : Kind) (v : Op),
    (image f g).edge (f.fwd .operation u) k (f.fwd .operation v) ↔ g.edge u k v

def PathsExact : Prop :=
  ∀ (f : Renaming) (g : History) (u v : Op),
    Reach (image f g) (f.fwd .operation u) (f.fwd .operation v) ↔ Reach g u v

def AcyclicExact : Prop :=
  ∀ (f : Renaming) (g : History), Acyclic (image f g) ↔ Acyclic g

end UTD.H8

namespace UTD.H9

def CanExecute : Prop :=
  ∀ p, ∃ cs xs, Run p cs xs

def MayExact : Prop :=
  ∀ p e, May p e ↔ ∃ cs xs, Run p cs xs ∧ e ∈ xs

def ProjectionExact : Prop :=
  ∀ xs, observe everything xs = xs ∧ Effect.write ∉ observe hideWrites xs ∧
    ∀ (keep : Effect → Bool) e, e ∈ observe keep xs ↔ e ∈ xs ∧ keep e = true

/-- The whole observed prefix and suffix must match, including repeated effects. -/
def OccurrenceWitness : Prop :=
  ∀ (keep : Effect → Bool) xs before e after,
    observe keep xs = before ++ e :: after →
    ∃ left right, xs = left ++ e :: right ∧ observe keep left = before ∧
      observe keep right = after ∧ keep e = true

def EffectInclusions : Prop :=
  ∀ p cs xs, Run p cs xs →
    (∀ keep e, e ∈ observe keep xs → e ∈ xs) ∧
    (∀ e, e ∈ xs → May p e)

def BranchPair : Prop :=
  let p := Program.branch .skip .write
  Run p [false] [] ∧ Run p [true] [.write] ∧ May p .write ∧
  observe hideWrites [] = observe hideWrites [.write] ∧
  observe everything [] ≠ observe everything [.write] ∧
  Run (.branch .skip .skip) [false] [] ∧ Run (.branch .skip .skip) [true] []

end UTD.H9

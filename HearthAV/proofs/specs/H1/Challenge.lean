/-!
H1 checks the proof gate on an abstract observation policy. Each state has
its own type of observations. An observation may be unavailable, including
when that type is empty. These statements make no claim about live sensors.

The two holes are trusted challenge statements for Lake's comparator.
Solutions must independently prove both statements without importing this file.
-/

/-- A response requiring a supported current observation must be withheld
    when every current observation lacks support. -/
theorem HearthProof.H1.withholdResponse.{u, v}
    (State : Type u) (Observation : State → Type v)
    (current supports : (s : State) → Observation s → Prop)
    (respond : State → Prop)
    (policy : ∀ s, respond s → ∃ o : Observation s, current s o ∧ supports s o)
    (s : State) (missing : ∀ o : Observation s, current s o → ¬ supports s o) :
    ¬ respond s := by sorry

/-- Expanding the set of available observations preserves a supported
    witness when the support predicate stays fixed. -/
theorem HearthProof.H1.retainWitness.{u, v}
    (State : Type u) (Observation : State → Type v)
    (earlier later supports : (s : State) → Observation s → Prop)
    (retain : ∀ s o, earlier s o → later s o)
    (s : State) (witness : ∃ o : Observation s, earlier s o ∧ supports s o) :
    ∃ o : Observation s, later s o ∧ supports s o := by sorry

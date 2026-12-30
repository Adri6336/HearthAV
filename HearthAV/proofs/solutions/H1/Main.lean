/- The evidence policy requires a supported witness for each response.
   All facts about observations are assumptions of the two theorems. -/

theorem HearthProof.H1.withholdResponse.{u, v}
    (State : Type u) (Observation : State → Type v)
    (current supports : (s : State) → Observation s → Prop)
    (respond : State → Prop)
    (policy : ∀ s, respond s → ∃ o : Observation s, current s o ∧ supports s o)
    (s : State) (missing : ∀ o : Observation s, current s o → ¬ supports s o) :
    ¬ respond s := by
  intro response
  obtain ⟨o, present, supported⟩ := policy s response
  exact missing o present supported

theorem HearthProof.H1.retainWitness.{u, v}
    (State : Type u) (Observation : State → Type v)
    (earlier later supports : (s : State) → Observation s → Prop)
    (retain : ∀ s o, earlier s o → later s o)
    (s : State) (witness : ∃ o : Observation s, earlier s o ∧ supports s o) :
    ∃ o : Observation s, later s o ∧ supports s o := by
  obtain ⟨o, present, supported⟩ := witness
  exact ⟨o, retain s o present, supported⟩

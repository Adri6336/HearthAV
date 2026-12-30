/- SPDX-License-Identifier: GPL-2.0-only
   The relative classifier tests the argument offset when it calls Python.
   Its two sides may independently skip the call. -/
import H2.Contract

namespace HearthProof.H2

def UsesOnly (p : Piece) (k : Nat) : Prop := ∀ j, p.query = some j → j = k

/-- Equal results for each shared constant continuation suffice even if
exactly one side actually issues a query. -/
def FixedSubstitution : Prop :=
  ∀ p q k left right, UsesOnly p k → UsesOnly q k →
    (∀ bit, runPiece p (fun _ => bit) = runPiece q (fun _ => bit)) →
    left k = right k → runPiece p left = runPiece q right

end HearthProof.H2

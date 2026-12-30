/- SPDX-License-Identifier: GPL-2.0-only -/
import H2.FixedContract
import H2.Solution

namespace HearthProof.H2

private theorem freezeAnswer (p : Piece) (k : Nat) (answer : Nat → Bool) (atK : UsesOnly p k) :
    runPiece p answer = runPiece p (fun _ => answer k) := by
  refine substitute p p answer _ rfl (fun _ => rfl) ?_
  intro j call
  exact congrArg answer (atK j call)

theorem fixedSubstitution : FixedSubstitution := by
  intro p q k left right lp rq allBits agree
  calc
    runPiece p left = runPiece p (fun _ => left k) := freezeAnswer p k left lp
    _ = runPiece q (fun _ => left k) := allBits (left k)
    _ = runPiece q (fun _ => right k) := by rw [agree]
    _ = runPiece q right := (freezeAnswer q k right rq).symm

end HearthProof.H2

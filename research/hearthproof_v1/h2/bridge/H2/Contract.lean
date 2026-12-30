/- SPDX-License-Identifier: GPL-2.0-only
   Supplemental composition statements for the H2 review.
   The CBMC-to-Lean interpretation and C source extraction remain external. -/
namespace HearthProof.H2

abbrev Bytes := Nat → UInt8
def Same (a b : Bytes) (lo hi : Nat) : Prop :=
  ∀ j, lo ≤ j → j < hi → a j = b j

/-- Equivalent to returning on the first differing byte. -/
def byByte (a b : Bytes) : Nat → Nat → Bool
  | 0, _ => true
  | n+1, i => if a i = b i then byByte a b n (i+1) else false

/-- At a full block the step returns whether the updated accumulator is zero.
At the last cut it returns the result of the entire residual (0 to 7 bytes). -/
abbrev Step := Nat → Bool → Bool
def StepLaw (a b : Bytes) (n : Nat) (step : Step) : Prop :=
  ∀ i ok, i ≤ n → i % 8 = 0 → (i = 0 → ok = true) →
    (step i ok = true ↔ ok = true ∧ Same a b i (min n (i+8)))

def byBlock (step : Step) : Nat → Nat → Bool → Bool
  | 0, i, ok => step i ok
  | fuel+1, i, ok => byBlock step fuel (i+8) (step i ok)

/-- The suffix offset is stored as actual offset minus one. -/
inductive Front where
  | stop (outcome : Fin 2)
  | suffix (offset : Fin 127) (core managed execute write read : Fin 2)

def encode : Front → Nat
  | .stop v => v.val
  | .suffix i c m x w r =>
      32 * (i.val + 1) + 16 * c.val + 8 * m.val + 4 * x.val + 2 * w.val + r.val

/-- A split body may return immediately, or consult one Boolean continuation. -/
structure Piece where
  query : Option Nat
  finish : Bool → Nat

def runPiece (p : Piece) (answer : Nat → Bool) : Nat :=
  p.finish (match p.query with | none => false | some i => answer i)

def fromPrefix {n : Nat} (a : Fin n → UInt8) : Bytes :=
  fun j => if hj : j < n then a ⟨j, hj⟩ else 0

def LocalTo (f : Bytes → Nat) (n : Nat) : Prop :=
  ∀ a b, Same a b 0 n → f a = f b

def ByteLoop : Prop := ∀ a b n i, byByte a b n i = true ↔ Same a b i (i+n)

def BlockLoop : Prop :=
  ∀ a b n step, StepLaw a b n step →
    ∀ i ok, i ≤ n → i % 8 = 0 → (i = 0 → ok = true) →
      (byBlock step ((n-i)/8) i ok = true ↔ ok = true ∧ Same a b i n)

def BoundedComparison : Prop :=
  ∀ a b n step, n ≤ 4096 → StepLaw a b n step →
    n/8 ≤ 512 ∧ byByte a b n 0 = byBlock step (n/8) 0 true

def TagExact : Prop := ∀ x y, encode x = encode y ↔ x = y

def Substitute : Prop :=
  ∀ p q left right, p.query = q.query → (∀ bit, p.finish bit = q.finish bit) →
    (∀ i, p.query = some i → left i = right i) → runPiece p left = runPiece q right

def PrefixExtension : Prop :=
  ∀ n f g, LocalTo f n → LocalTo g n →
    (∀ v : Fin n → UInt8, f (fromPrefix v) = g (fromPrefix v)) → ∀ a, f a = g a

def ReadBounds : Prop :=
  ∀ (home version : Nat), 1 ≤ home → home ≤ 127 → version ≤ 7 →
    home + 33 ≤ 160 ∧ version + 15 + 256 ≤ 278 ∧
    17 + version + 15 + 256 ≤ 295 ∧ home + 295 ≤ 4096

end HearthProof.H2

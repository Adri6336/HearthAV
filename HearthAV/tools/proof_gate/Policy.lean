/- SPDX-License-Identifier: GPL-2.0-only
   Trusted H1 input policy. Only parse the submission as data. Its imports,
   commands and tactics must never run in this process. Lake elaborates the
   admitted file from the same snapshot inside its own sandbox. -/
import Lean.Elab.Command

open Lean

namespace HearthProof.Policy

private def banned : List String := [
  "sorry", "sorryAx", "admit", "axiom", "native_decide", "ofReduceBool",
  "ofReduceNat", "trustCompiler", "unsafe", "implemented_by", "extern",
  "run_tac", "run_elab", "run_meta", "addDecl", "modifyEnv", "include_str"
]

-- Inspect syntax rather than scanning comments. The comparator separately
-- checks all axioms in the exported transitive dependency closure.
private partial def prohibited (stx : Syntax) : Bool :=
  match stx with
  | .missing => true
  | .atom _ s => banned.contains s.trimAscii.toString
  | .ident _ _ n _ => n.components.any fun part => banned.contains part.toString
  | .node _ _ children => children.any prohibited

private def inspect (env : Environment) (source : String) : IO String := do
  let ctx := Parser.mkInputContext source "Main.lean"
  let (header, initial, messages) ← Parser.parseHeader ctx
  if messages.hasErrors then return "syntax"
  if header.raw.getArgs.any (·.getNumArgs != 0) then return "imports"
  let mut state := initial
  let mut names := [`HearthProof.H1.withholdResponse, `HearthProof.H1.retainWitness]
  repeat
    let (cmd, next, msgs) := Parser.parseCommand ctx { env, options := {} } state {}
    if msgs.hasErrors then return "syntax"
    if cmd.isOfKind ``Parser.Command.eoi then break
    if next.pos <= state.pos then return "syntax"
    state := next
    if cmd.isOfKind ``Parser.Command.moduleDoc then continue
    unless cmd.isOfKind ``Parser.Command.declaration &&
        cmd[1].isOfKind ``Parser.Command.theorem do return "declaration"
    -- A documentation comment is the only permitted modifier.
    if (cmd[0].getArgs.extract 1).any (·.getNumArgs != 0) then return "modifier"
    let name := cmd[1][1][0].getId
    if !names.contains name then return "name"
    names := names.erase name
    if prohibited cmd[1] then return "directive"
  return if names.isEmpty then "ok" else "incomplete"

run_cmd do
  let input ← IO.FS.readFile "Submission.txt"
  IO.println ("H1_POLICY " ++ (← inspect (← getEnv) input))

end HearthProof.Policy

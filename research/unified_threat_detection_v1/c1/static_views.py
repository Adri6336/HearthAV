"""Read-only analyzer comparison on inert syntax for exactly the supported grammar."""

import ast
from pathlib import Path

import hearthprobe_acg
import hearthprobe_acg_rules
import hearthshell_python_ast

from wire import canonical, digest

# Fixed tokens only. No fixture string is interpolated into source.
LEAVES = {
    "skip": "pass",
    "read": 'Path("fixture.invalid").read_bytes()',
    "write": 'Path("fixture.invalid").write_bytes(b"")',
}


def _syntax(program, path="", pad=""):
    if type(program) is str and program in LEAVES:
        return pad + LEAVES[program] + "\n"
    if not (len(path) < 2 and type(program) is list and len(program) == 3
            and program[0] in ("seq", "branch")):
        return None
    inner = pad + ("    " if program[0] == "branch" else "")
    left = _syntax(program[1], path + "L", inner)
    right = _syntax(program[2], path + "R", inner)
    if left is None or right is None:
        return None
    if program[0] == "seq":
        return left + right
    return f"{pad}if choice_root{path}:\n{left}{pad}else:\n{right}"


def compare(index, program):
    """Project potential effects from two narrow views. Preserve the public ACG reply."""
    text = _syntax(program)
    if text is None:
        return None
    source = text.encode("ascii")
    layer = hearthshell_python_ast._LayerAnalyzer()
    layer.run(ast.parse(text, filename="fixture.py"))
    shell = [name for name, paths in (("read", layer.opened_reads), ("write", layer.opened_writes))
             if "fixture.invalid" in paths]
    predicates = [name for name, pattern in (("read", hearthprobe_acg_rules._READ_BYTES_RE),
                                             ("write", hearthprobe_acg_rules._WRITE_BYTES_RE))
                  if pattern.search(text)]
    public = hearthprobe_acg.analyze_script_acg(Path("fixture.py"), [("raw", source)], len(source))
    return {
        "index": index, "program_sha256": digest(canonical(program)), "source_sha256": digest(source),
        "shell": shell, "acg_predicates": predicates, "acg_public": public,
    }

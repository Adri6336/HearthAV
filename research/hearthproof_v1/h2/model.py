"""Build H2 CBMC translation units with auditable cuts on the pinned policy source."""

from dataclasses import dataclass
import re

from pins import HERE

PROOFS = HERE / "proofs"
SAFETY = (
    "--c11", "--arch", "x86_64", "--os", "linux", "--LP64", "--little-endian",
    "--bounds-check", "--pointer-check", "--pointer-primitive-check",
    "--signed-overflow-check", "--unsigned-overflow-check", "--pointer-overflow-check",
    "--enum-range-check", "--undefined-shift-check", "--div-by-zero-check",
    "--unwinding-assertions", "--object-bits", "20", "--no-array-field-sensitivity",
    "--slice-formula", "--trace", "--json-ui",
)
# Start the longest jobs first. No read or write of any proof-result cache.
# (task, global unwind, optional host and word-loop ceilings, use UF array theory, claims)
OBLIGATIONS = (
    ("leaf", 257, None, False, ("leaf",)),
    ("relative", 65, None, False, ("python_call", "relative")),
    ("quarantine", 129, (34, 5), False, ("quarantine",)),
    ("secret", 33, (33, 5), False, ("secret",)),
    ("front", 129, (17, 3), True, ("owned_relative", "front")),
    ("home", 129, None, True, ("home",)),
    ("version", 17, (17, 3), True, ("owned_leaf", "version")),
    ("step", 9, None, True, ("advance", "progress", "step_equivalence")),
    ("literal", 65, (65, 9), False, ("literal",)),
    ("image", 1, None, False, ("image",)),
)


@dataclass(frozen=True)
class Job:
    id: str
    kind: str
    arm: str
    files: dict[str, str]
    options: tuple[str, ...]
    claims: tuple[str, ...]
    failures: tuple[str, ...] = ()


def options(unwind, widths=None, uf=False):
    args = ["--unwind", str(unwind)]
    if widths:
        host, bpf = widths
        args.extend(("--unwindset", f"host_hearth_streq.0:{host},bpf_hearth_streq.0:{bpf}"))
    if uf:
        args.append("--arrays-uf-always")
    return tuple(args)


def once(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f"non-unique model anchor: {before!r}")
    return text.replace(before, after)


def function(text, name):
    start = text.index(f"int {name}(")
    return text[text.rindex("\n", 0, start) + 1:text.index("\n}", start) + 2]


def substitute_body(text, name, replacement):
    fn = function(text, name)
    return once(text, fn, fn[:fn.index("{") + 1] + "\n    " + replacement + "\n}")


def namespaced(policy):
    """Only the #ifdef and local symbol names differ between the two includes."""
    names = re.findall(r"^static __always_inline (?:int|__u32) (\w+)\(", policy, re.M)
    lines = ['#include "abi.h"']
    for arm in ("host", "bpf"):
        if arm == "bpf":
            lines.append("#define __bpf__")
        lines.extend(f"#define {name} {arm}_{name}" for name in names)
        lines.append('#include "policy.h"')
        lines.extend(f"#undef {name}" for name in names + ["STARTS", "EXACT", "TREE"])
    return "\n".join([*lines, "#undef __bpf__", ""])


def common(policy):
    # Limit comparison substitution to the literal operators checked by literal.c.
    words = re.findall(r'"([^"\n]*)"', policy)
    if not words or max(len(word) + 1 for word in words) > 64 or any("\\" in w for w in words):
        raise ValueError("unexpected policy comparison width")
    return {
        "abi.h": (PROOFS / "abi.h").read_text(),
        "dual.h": namespaced(policy),
        "policy.h": policy,
    }


def word_step(policy):
    """Expose one iteration and the untouched tail with a symbolic incoming accumulator."""
    fn = function(policy, "hearth_streq")
    head = "for (; i + 8 <= n; i += 8) {"
    body = fn[fn.index(head):fn.index("#else")].rstrip()
    body = once(body, head, "if (i + 8 <= n) {")
    return once(body, "diff |= a ^ b;\n    }\n    if (i + 4", """diff |= a ^ b;
        i += 8;
        __CPROVER_assert(i <= n && i % 8 == 0 && i == start + 8, "H2.advance");
        return !diff;
    }
    if (i + 4""") + "\n"


def split(policy, name, cut, callback):
    """Return the original prefix with a call marker and the complete remaining body."""
    fn = function(policy, name)
    marker = fn.index(cut) + len(cut)
    suffix = fn[marker:-1]
    # Only the ignored clang pragma in the Python scan may differ after this cut.
    shared = suffix.replace("#ifdef __bpf__\n#pragma clang loop unroll(disable)\n#endif\n", "")
    if "#" in shared:
        raise ValueError(f"unaccounted conditional compilation in {name}")
    return once(policy, fn, fn[:marker] + "\n    return " + callback + ";\n}"), shared


def proof_files(inputs, name):
    p, s = inputs["policy.h"], inputs["spec.h"]
    files = {**common(p), "gate.h": inputs["gate.h"], "spec.h": s,
             "main.c": (PROOFS / f"{name}.c").read_text()}
    if name == "step":
        files["transition.inc"] = word_step(p)
    if name in {"version", "leaf"}:
        prefix, suffix = split(p, "is_python_site_persist",
                               "const char *leaf = sp + 14;", "observe_leaf(leaf)")
        if name == "version":
            files["policy.h"] = prefix
            files["spec.h"] = substitute_body(s, "spec_python_leaf", "return observe_leaf(leaf);")
        else:
            files["leaf.inc"] = suffix
    if name in {"front", "relative"}:
        prefix, suffix = split(p, "classify_access", "const char *rel = path + len;",
                               "route(rel, rule->core != 0, managed_readers(rule), exec, writing, reading)")
        if name == "front":
            files["policy.h"] = prefix
            files["spec.h"] = substitute_body(s, "spec_relative",
                "return route(r, core, managed, exec, writing, reading);")
        else:
            files["relative.inc"] = suffix
            files["helpers.inc"] = "\n".join(function(p, f) for f in (
                "managed_readers", "is_hearth_state_secret")) + "\n"
            files["spec.h"] = substitute_body(s, "spec_python", "return observe_python(p);")
    if name in {"leaf", "relative"}:
        files["names.inc"] = p[p.index("#define STARTS"):p.index("static __always_inline int managed_readers")]
    return files


def proof_jobs(inputs):
    for name, depth, widths, uf, claims in OBLIGATIONS:
        yield Job(name, "proof", "both", proof_files(inputs, name), options(depth, widths, uf),
                  tuple("H2." + c for c in claims))

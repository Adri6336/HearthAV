"""P-B seeded fault tests. Only emit guarded CBMC units in a private scratch directory."""

import json

from model import Job, common, function, once, options

# Local, single-site negative controls from the existing, frozen C0 descriptions.
# Bind each edit to the named function only. No loader or on-disk patch command.
SITES = {
    "PB-01": ("i < n; i++", "i + 1 < n; i++"),
    "PB-02": ("diff |= a ^ b;\n    }\n    if (i + 4",
              "diff |= (a ^ b) & 0x00ffffffffffffffULL;\n    }\n    if (i + 4"),
    "PB-03": ("diff |= a ^ b;\n        i += 4;", "i += 4;"),
    "PB-04": ("diff |= a ^ b;\n        i += 2;", "i += 2;"),
    "PB-05": ("if (i < n)\n        diff |= (__u8)s[i] ^ (__u8)lit[i];", ""),
    "PB-06": ("j >= len ||", "j + 1 >= len ||"),
    "PB-07": ("if (i >= len) break;", "if (i > len) break;"),
    "PB-08": ("len >= HOME_SIZE) return 0;\n    if (!home_prefix_match",
              "len >= HOME_SIZE - 1) return 0;\n    if (!home_prefix_match"),
    "PB-09": ('".local/state/hearthav/quarantine/"', '".local/state/hearthav/quarantine"'),
    "PB-10": ("0170022", "0170002"),
    "PB-11": ("0170022", "0170020"),
    "PB-12": ("(mode & 0170022) != 0100000",
              "((mode & 0170022) != 0100000 && (mode & 0170022) != 0120000)"),
    "PB-13": ("(mode & 0170022) != 0100000",
              "((mode & 0170022) != 0100000 && (mode & 0170022) != 0010000)"),
    "PB-14": ("writing || uid ||", "writing ||"),
    "PB-15": ("writing || uid ||", "uid ||"),
    "PB-16": ("return len >= 4 && w0 == '.'", "return 0 && len >= 4 && w0 == '.'"),
    "PB-17": ("return len >= 4", "return (w1 == '.' && w2 == 'p' && w3 == 'y') || len >= 4"),
    "PB-18": ("return len >= 4", "return (w1 == '.' && w2 == 's' && w3 == 'o') || len >= 4"),
    "PB-19": ('EXACT(leaf, "usercustomize.py")', 'STARTS(leaf, "usercustomize.py")'),
    "PB-20": ('writing && TREE(rel, "Documents")', 'TREE(rel, "Documents")'),
    "PB-21": ("is_python_site_persist(sub + 10)", "0"),
    "PB-22": ('STARTS(rel, "Downloads/")', 'STARTS(rel, "Downloads")'),
}
ARMS = ("host", "bpf")


def seeded_header(policy, case):
    fn = function(policy, case["fn"])
    edited = once(fn, *SITES[case["id"]])
    return ('#ifndef __CPROVER__\n#error "Only for a frozen P-B checker test"\n#endif\n'
            + once(policy, fn, edited))


def invocation(fn, args, prefix):
    """Use the pinned P-B calling convention, including zero padding for shorter names."""
    if fn == "unsafe_managed_image":
        uid, mode, writing = args
        return "", f"{uid}, {mode}, {writing}"
    if fn == "hearth_streq":
        a, b, n = args
        return "", f"{json.dumps(a)}, {json.dumps(b)}, {n}"
    if fn == "is_python_site_persist":
        return f"char {prefix}_path[278] = {json.dumps(args[0])};", f"{prefix}_path"
    if fn == "classify_access":
        home, path = "/home/user/", "/home/user/" + args[0]
        suffix = ", " + ", ".join(map(str, args[1:]))
    else:
        home, path = args
        suffix = f", {len(home)}" if fn == "home_prefix_match" else ""
    declaration = (
        f"struct policy {prefix}_rule = {{.core=1, .home={json.dumps(home)}, .home_len={len(home)}}};\n"
        f"char {prefix}_path[422] = {json.dumps(path)};"
    )
    return declaration, f"&{prefix}_rule, {prefix}_path{suffix}"


def probe(case):
    """Trace both witnesses and both twins before evaluating any property."""
    statements = ['#include "dual.h"', "int main(void) {"]
    labels, variables, checks = [], [], []
    for key, expectation in (("witness", "expect"), ("twin", "twin_expect")):
        definitions, args = invocation(case["fn"], case[key], key)
        statements.append(definitions)
        for arm in ARMS:
            variable = f"{arm}_{key}"
            label = f"{case['id']}.{arm}.{key}"
            statements.append(f"int {variable} = {arm}_{case['fn']}({args});")
            variables.append(variable)
            labels.append(label)
            checks.append(f'__CPROVER_assert({variable} == {case[expectation]}, "{label}");')
    statements.append(f'__CPROVER_output("{case["id"]}", {", ".join(variables)});')
    # Check twins independently, even if a witness has a failing assertion.
    return "\n".join([*statements, *reversed(checks), "}", ""]), tuple(labels)


def jobs(inputs):
    cases = json.loads(inputs["cases.json"])
    if [c["id"] for c in cases] != list(SITES):
        raise ValueError("P-B inventory mismatch")
    policy = inputs["policy.h"]
    for case in cases:
        source, claims = probe(case)
        files = {**common(policy), "gate.h": inputs["gate.h"], "main.c": source}
        cid = case["id"]
        depth = 257 if case["fn"] in ("classify_access", "is_python_site_persist") else 129
        limits = options(depth) if case["fn"] == "home_prefix_match" else options(depth, (65, 9))
        if case["fn"] == "unsafe_managed_image":
            limits = options(1)
        yield Job(f"{cid}-clean", "clean", "both", files, limits, claims)
        failures = tuple(f"{cid}.{a}.witness" for a in ARMS if case["branch"] in ("both", a))
        seeded = {**files, "policy.h": seeded_header(policy, case)}
        yield Job(cid, "mutation", case["branch"], seeded, limits, claims, failures)

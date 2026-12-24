# SPDX-License-Identifier: GPL-2.0-only
"""C declaration fixtures and an independent source-to-ledger inventory check."""
import json
from pathlib import Path
import re
import unittest

from tools import gen_docs


class ContractExtraction(unittest.TestCase):
    def records(self, source, filename="HearthAV/core/bpf/example.bpf.c"):
        return list(gen_docs._c_contracts(source, filename))

    def test_multiline_assertions_ignore_comments_literals_and_definitions(self):
        rows = self.records(r'''// _Static_assert(1, "comment");
/* _Static_assert(2,
   "comment"); */
const char *text = "_Static_assert(3, \"string\"); // keep";
#define CHECK(x) \
    _Static_assert(x, "macro")
_Static_assert(
    offsetof(struct pair, second) == 4 && /* , ) ; */
    sizeof(struct pair) == 8, "size, \"pair\""); _Static_assert(')' != ',', "char");
''')
        self.assertEqual([kind for kind, _ in rows], ["static_asserts"] * 2)
        self.assertEqual([r["line"] for _, r in rows], [7, 9])
        self.assertEqual(rows[0][1]["assertion"], "offsetof(struct pair, second) == 4 && sizeof(struct pair) == 8")
        self.assertEqual(rows[0][1]["label"], r'size, \"pair\"')

    def test_wrapped_and_direct_maps_keep_identifiers_once(self):
        source = '''#define STATE(name,t) MAP(name,ARRAY,int,t,1,0)
STATE(enabled, unsigned int);
TRACK(sessions, int, struct session, MAX(8, 16));
CONFIG(allow, int, int,
       4);
MAP(count, HASH, int, long, 3, 0); RING(buffer, 4);
LPM(v4, struct key) initial SEC(".maps");
SLOTS(outer,v4) = {.values = {&initial}};
struct { int key; } direct SEC (
    ".maps");
'''
        rows = self.records(source)
        self.assertEqual([kind for kind, _ in rows], ["bpf_maps"] * 8)
        self.assertEqual([r["name"].split()[0] for _, r in rows],
                         ["enabled", "sessions", "allow", "count", "buffer", "initial", "outer", "direct"])
        self.assertEqual([r["line"] for _, r in rows], [2, 3, 4, 6, 6, 7, 8, 9])
        # The embedded CPython launchers have an unrelated CONFIG macro.
        self.assertEqual(self.records("CONFIG(PyConfig_Read(&config));", "HearthAV/lsm/desk.c"), [])

    def test_hooks_use_their_own_function_names(self):
        rows = self.records(r'''#define HOOK(name, family, op) SEC("cgroup/" #name) \
    int cg_##name(void) {}
HOOK(connect4, 2, OP_CONNECT)
SEC("cgroup/connect4")
int dns_connect4(void) {}
SEC("lsm/file_open") int BPF_PROG(check_open, void *f) {}
char LICENSE[] SEC("license") = "GPL";''')
        self.assertEqual([kind for kind, _ in rows], ["bpf_hooks"] * 3)
        self.assertEqual([(r["section"], r["function"]) for _, r in rows],
                         [("cgroup/connect4", "cg_connect4"), ("cgroup/connect4", "dns_connect4"),
                          ("lsm/file_open", "check_open")])

    def test_unknown_declarations_report_the_origin(self):
        for form in ('_Static_assert(1, LABEL);', '_Static_assert(1, "unfinished"',
                     'UNKNOWN_MAP(name, t);', 'STATE(only_name);', 'SEC(section)',
                     'SEC("lsm/one")', 'HOOK(bind4,2,OP_BIND)'):
            with self.subTest(form=form), self.assertRaisesRegex(ValueError, r"example\.bpf\.c:2:"):
                self.records("\n" + form)

    def test_live_ledger_accounts_for_declarations(self):
        root = Path(__file__).resolve().parent
        graph = root / "docs/generated/codebase_graph.json"
        if not graph.exists():
            self.skipTest("Source-only staging has no generated graph")
        ledger = json.loads(graph.read_text(encoding="utf-8"))["abi_bpf_ipc"]
        # An independent check of in-tree conventions. Compare source sites, not a fixed total.
        assertions = []
        wrappers = []
        for path in root.rglob("*.[ch]"):
            if ({"target", "docs", "__pycache__"}.intersection(path.relative_to(root).parts)
                    or path.name.startswith("test_")):
                continue
            rel = path.relative_to(root.parent).as_posix()
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if re.match(r"\s*_Static_assert\b", line):
                    assertions.append((rel, number))
                if rel.startswith("HearthAV/core/bpf/") and re.match(
                        r"\s*(?:CONFIG|TRACK|STATE|SLOTS|MAP|RING)\s*\(", line):
                    wrappers.append((rel, number))
        self.assertCountEqual(assertions, [(a["file"], a["line"]) for a in ledger["static_asserts"]])
        self.assertCountEqual(wrappers, [(m["file"], m["line"]) for m in ledger["bpf_maps"] if " (" in m["name"]])

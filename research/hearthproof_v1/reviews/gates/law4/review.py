"""Check frozen C helper logic with synthetic descriptors, accounts and reply queues only."""

import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import CASES, EXEC, FLAGS, HEADER, HERE, INPUT, blob, check, digest


def section(text, start, end):
    pos = text.index(start)
    return text[pos:text.index(end, pos)]


def build(folder, name, body):
    (folder / (name + ".inc" if name != "roots" else "setup.inc")).write_text(body)
    (folder / (name + ".c")).write_bytes((HERE / (name + ".c")).read_bytes())
    subprocess.run(["cc", *FLAGS, "-o", name, name + ".c"], cwd=folder, check=True, timeout=30)
    # These tests use no live services, host descriptors, permission marks or credentials.
    symbols = subprocess.check_output(["nm", "-u", name], cwd=folder).decode()
    for forbidden in (" fanotify", " open", " readlink", " statx", " fstat", " statvfs",
                      " setres", " socket", " connect", " syscall", " getpwnam", " prctl"):
        check(forbidden not in symbols, ("unmocked call", forbidden))
    return digest(body.encode())


def run(folder, program, *args):
    return subprocess.run([str(folder / program), *args], stdin=subprocess.DEVNULL,
                          cwd=folder, capture_output=True, timeout=5)


def root_checks(folder, gate, shield):
    (folder / "manager_root.h").write_bytes(blob("after", HEADER))
    code = (section(gate, "static const char *suffix(", "// Only a short prefix") +
            section(gate, "#define STAT_FLAGS", "static void drop(") +
            section(shield, "static uint64_t input_mount(", "// Read the kernel"))
    results = {"tested_source_sha256": build(folder, "roots", code)}
    for group in ("manager", "exec_layout", "input_layout"):
        results[group] = {}
        for case, expected in CASES[group].items():
            got = run(folder, "roots", group, case)
            check(got.returncode == expected, (group, case, got.returncode, expected, got.stderr))
            results[group][case] = got.returncode
    return results


def arguments(folder, gate, shield, side):
    gate_front = section(gate, "int main(", "const char *notify =")
    shield_front = section(shield, "int main(", "const char *socket_path=")
    code = ("#define main exec_arguments\n" + gate_front + "return 0;\n}\n#undef main\n"
            "#define main shield_arguments\n" + shield_front +
            "return inputs ? 0 : 3;\n}\n#undef main\n")
    results = {"tested_source_sha256": build(folder, "arguments", code)}
    for name, (path, *rest) in CASES["units"].items():
        for source in ("before", "after"):
            command, = [s.split("=", 1)[1] for s in blob(source, path).decode().splitlines() if s.startswith("ExecStart=")]
            args = shlex.split(command.replace("%i", "fern"))
            code = run(folder, "arguments", name, *args).returncode
            check(code == (0 if source == side else 2), (side, source, name, code))
            results[name + "_unit_" + source] = code
    normal = run(folder, "arguments", "input", "hearth-shield", "fern")
    check(normal.returncode == 3, "regular shield branch lost")
    results["ordinary_shield_route"] = normal.returncode
    return results


def event_logic(gate, shield, side):
    shared = (section(gate, "static const char *suffix(", "// A separate account") +
              "#define answer exec_answer\n" + section(gate, "static ssize_t descriptor_path(", "#define STAT_FLAGS") +
              "#undef answer\n" + section(shield, "static int input_interpreter(", "static void input_filter("))
    if side == "after":
        return (shared + section(shield, "static void answer(int proc)", "static void drop(") +
                "static void fixture_input(int proc) { answer(proc); }\n"
                "static void fixture_shield(void) { answer(-1); }\n")
    # The earlier interpreter loop had no helper. Keep its queue body byte-for-byte in a one-step loop.
    batch = section(shield, "        _Alignas(struct fanotify_event_metadata) unsigned char data[8192];",
                    "\n    }\n}\n\nint main(")
    return (shared + section(shield, "static void answer(void)", "static void drop(") +
            "static void fixture_input(int proc) { do {\n" + batch + "\n} while(0); }\n"
            "static void fixture_shield(void) { answer(); }\n")


def expected(mode, action, answers):
    rounds = 2 if action in ("repeat", "stale_twice") else 1
    replies = "".join("D" if choice == "deny" else "A" for choice in answers) * rounds
    if action in ("stale", "stale_twice", "interrupted", "empty_queue"):
        replies = ""
    if action == "cancel_first":
        replies = "X" + replies[1:]
    unknown = 0
    if action.startswith("stale"):
        unknown = 1 if mode == "shield" else rounds
    if action in ("unreadable_owner", "unreadable_other", "no_link", "departed"):
        unknown = 1
    return {"reads": rounds, "replies": replies, "attempts": len(replies) + (action == "retry_write"),
            "closes": len(replies), "unknown": unknown, "overflow": int(action == "overflow"),
            "denied": replies.count("D"), "allowed_counter": replies.count("A") if mode == "exec" else 0}


def event_checks(folder, gate, shield, side):
    code_hash = build(folder, "events", event_logic(gate, shield, side))
    outcomes = {}
    for mode, record in CASES["events"].items():
        sequences = {s: (record["paths"], record["decisions"]) for s in CASES["event_sequences"]}
        if mode == "input":
            sequences.update({key: ([record["paths"][0]], [decision]) for key, decision in CASES["proc_status"].items()})
        for action, (paths, answers) in sequences.items():
            trial = run(folder, "events", mode, action, str(record["read_limit"]), *paths)
            check(trial.returncode == 0, (mode, action, trial.returncode, trial.stderr))
            observed = json.loads(trial.stdout)
            want = expected(mode, action, answers)
            check(observed == want, (mode, action, observed, want))
            outcomes[mode + "/" + action] = observed
    return code_hash, outcomes


def startup_order(gate, shield):
    def ordered(text, markers):
        position = 0
        for m in markers:
            position = text.index(m, position) + len(m)
    ordered(gate, ["int main(", "if (!manager_root())", "int dir = setup_home();", "fanotify_init(", "arm();",
                   "fanotify_mark(gate, FAN_MARK_ADD|FAN_MARK_MOUNT|FAN_MARK_ONLYDIR,",
                   "FAN_OPEN_EXEC_PERM, dir, NULL", "close(dir);", "drop();", "confine();", "listen_gate();"])
    ordered(gate, ["void listen_gate(", "if (!same_home())", "report();", "answer();"])
    ordered(shield, ["static int input_gate(", "int root=input_root(", "fanotify_init(",
                     "fanotify_mark(barrier,FAN_MARK_ADD|FAN_MARK_MOUNT|FAN_MARK_ONLYDIR,",
                     "FAN_OPEN_PERM,root,NULL", "close(root);", "setresgid(", "setresuid(", "drop();",
                     "input_filter(proc,base);", "info.stx_mnt_id!=original", "READY=1", "answer(proc);",
                     "int main(", "if(inputs) return manager_root() ? input_gate(", "answer(-1);"])


def main():
    result = {"controls_sha256": digest((HERE / "controls.json").read_bytes())}
    events = {}
    for side in ("before", "after"):
        gate = blob(side, EXEC).decode()
        shield = blob(side, INPUT).decode()
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            results = {"commit": CASES[side], "arguments": arguments(directory, gate, shield, side)}
            if side == "after":
                startup_order(gate, shield)
                results["startup_source_order"] = "matched"
                results["candidate_setup"] = root_checks(directory, gate, shield)
            results["event_source_sha256"], events[side] = event_checks(directory, gate, shield, side)
            result[side] = results
    check(events["before"] == events["after"], "changed event responses")
    result["identical_events"] = events["after"]
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

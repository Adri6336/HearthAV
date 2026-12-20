#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic ordinary writing projects for a trusted Python file-policy checkout.

No document, generated source, compiler, AV service or signature engine is run.
The output excludes paths, fixture bytes, event descriptions and identities.
"""
import argparse
import ast
from collections import Counter
from contextlib import closing
import csv
from datetime import date, timedelta
import io
import json
import os
from pathlib import Path
import random
import sys
import tempfile
import time
import tracemalloc
import xml.etree.ElementTree as ET
import zlib


# Title, ordinary activity, room, number of records, locale, localized UI labels.
PARTS = {
    "discovery": (20261220, (
        ("Weaving Club", "choose yarn colours", "Loom room", 6, "de", "Woche|Raum|Anzahl|Öffnen"),
        ("Local Trains", "compare daily departures", "Station hall", 14, "fr", "Semaine|Salle|Nombre|Ouvrir"),
        ("Pottery Studio", "label the finished bowls", "Clay room", 25, "es", "Semana|Sala|Cantidad|Abrir"),
        ("Market Days", "plan the produce stalls", "Town square", 50, "ja", "週|部屋|件数|開く"),
    )),
    "holdout": (20261221, (
        ("Canoe Club", "organize the paddle racks", "Boat shed", 7, "pl", "Tydzień|Pokój|Liczba|Otwórz"),
        ("Aquarium Notes", "count visits to the reef display", "North hall", 11, "zh", "星期|房间|数量|打开"),
        ("Bird Survey", "record sightings along the trail", "Field centre", 18, "it", "Settimana|Sala|Numero|Apri"),
        ("Woodworking Group", "share furniture sketches", "Workshop", 23, "nl", "Week|Kamer|Aantal|Openen"),
        ("Language Exchange", "pair conversation partners", "Reading room", 30, "pt", "Semana|Sala|Número|Abrir"),
        ("Star Atlas", "annotate the winter sky charts", "Observatory", 44, "sv", "Vecka|Rum|Antal|Öppna"),
    )),
}
FAMILIES = ("office", "editorial", "source", "localization", "build", "reference")


def pretty(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


def project(seed, spec, edit):
    title, action, room, n, language, translations = spec
    slug = title.lower().replace(" ", "-")
    version = f"1.0.{int(edit)}"
    rng = random.Random(f"hearth-writing-v1/{seed}/{slug}")
    first = date(2026, 1, 5) + timedelta(days=rng.randrange(7) + int(edit))
    rows = [(str(first + timedelta(days=7*i)), rng.randint(3, 75)) for i in range(n)]
    when = rows[0][0]
    total = sum(c for _, c in rows)
    label = f"{title} {version}"
    entries = "\n".join(f"{day}    {count:3}    {room}" for day, count in rows)
    minutes = "\n".join(f"On {day} we will {action} with {count} participants." for day, count in rows)
    table = io.StringIO()
    writer = csv.writer(table)
    writer.writerow(["Date", "Programme", "Location", "Count"])
    writer.writerows((d, title, room, c) for d, c in rows)
    yield "office", "Meetings.txt", f"{title}\nLocation: {room}\n\n{minutes}\n"
    yield "office", "Agenda.md", (f"# {title} agenda\n\nWe meet in {room} to {action}.\n\n"
                                  + "\n".join(f"- [ ] {d} ({c} places)" for d, c in rows) + "\n")
    yield "office", "Calendar.csv", table.getvalue()
    yield "office", "Minutes.rtf", ("{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\f0\\fs22 "
                                    + title + "\\par\n" + minutes.replace("\n", "\\par\n") + "\\par}\n")

    yield "editorial", "README.md", (
        f"# {title}\n\nThe weekly programme starts on {when}. We meet in {room} to {action}.\n\n"
        "## Using the calendar\n\nChoose a date and read the number of places next to the room name. "
        "Save a copy of the table for your group. Send schedule corrections to the coordinator.\n\n"
        f"## Dates\n\n~~~text\n{entries}\n~~~\n")
    yield "editorial", "Getting started.rst", (
        f"{title}\n{'='*len(title)}\n\nFirst meeting\n-------------\n\n"
        f"Choose **{when}** to see the first session. Participants will {action}.\n"
        "Open the calendar tab and select a week. The printable view includes the location and total.\n"
        f"Use the back button to return to the full list of {n} sessions.\n")
    yield "editorial", "LICENSE.txt", (
        f"Community material for {label}\n\nCopyright 2026, {title} contributors.\n"
        "You may copy, adapt and share the example tables and accompanying software. "
        "Keep this notice with your copy, including when you distribute a translation. "
        "The material is offered without a promise of accuracy or fitness for a particular purpose. "
        "Consult the programme coordinator for the current meeting dates.\n")
    yield "editorial", "CHANGELOG.md", (
        f"# Changes to {title}\n\n## {version} ({when})\n\n"
        f"- Updated the room to {room}.\n- Added a printable summary for {total} places.\n"
        f"- Checked the {language} translation for the calendar page.\n")

    yield "source", "src/calendar_table.py", (
        f'"""Weekly attendance for {title}."""\nfrom statistics import median\n\n'
        "SCHEDULE = [\n" + "".join(f'    ("{d}", {c}),\n' for d, c in rows) + "]\n\n"
        "def attendance(schedule):\n    counts = [count for day, count in schedule]\n"
        "    return sum(counts), median(counts) if counts else 0\n")
    yield "source", "src/schedule.js", (
        f"// {title} · {when}\nexport const programme = " + pretty(rows).rstrip() + ";\n"
        "export function places(items) {\n  return items.reduce((sum, row) => sum + row[1], 0);\n}\n"
        "export function byDate(items) {\n  return [...items].sort((a, b) => a[0].localeCompare(b[0]));\n}\n")
    yield "source", "src/lib.rs", (
        f'//! Weekly calendar for {title}.\npub const FIRST_DAY: &str = "{when}";\n'
        "pub fn total(weeks: &[u32]) -> u64 {\n    weeks.iter().map(|&n| u64::from(n)).sum()\n}\n\n"
        "pub fn busiest(weeks: &[u32]) -> Option<u32> {\n    weeks.iter().copied().max()\n}\n")
    yield "source", "src/summary.c", (
        f"/* {label} */\n#include <stddef.h>\n\n"
        "double mean_places(const unsigned *places, size_t length) {\n    double total = 0;\n"
        "    for (size_t i = 0; i < length; ++i) {\n        total += places[i];\n    }\n"
        "    return length == 0 ? 0 : total / length;\n}\n")

    terms = dict(zip(("Week", "Room", "Count", "Open"), translations.split("|")))
    yield "localization", "locale/labels.json", pretty(dict(project=label, language=language, labels=terms))
    yield "localization", "locale/calendar.po", (
        'msgid ""\nmsgstr ""\n' + f'"Project-Id-Version: {label}\\n"\n"Language: {language}\\n"\n'
        '"Content-Type: text/plain; charset=UTF-8\\n"\n'
        + "".join(f'\nmsgid "{key}"\nmsgstr "{value}"\n' for key, value in terms.items()))
    yield "localization", "locale/calendar.ts", (
        f'<TS version="2.1" language="{language}"><context><name>{label}</name>'
        + "".join(f"<message><source>{key}</source><translation>{value}</translation></message>"
                  for key, value in terms.items()) + "</context></TS>\n")
    yield "localization", "locale/strings.xml", (
        f'<resources>\n  <string name="title">{label}</string>\n'
        + "".join(f'  <string name="{key.lower()}">{value}</string>\n' for key, value in terms.items())
        + "</resources>\n")

    yield "build", "pyproject.toml", (
        f'[project]\nname = "{slug}"\nversion = "{version}"\n'
        f'description = "Calendar for {title}"\nrequires-python = ">=3.10"\n'
        '\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\n')
    yield "build", "Cargo.toml", (
        f'[package]\nname = "{slug}"\nversion = "{version}"\nedition = "2021"\n'
        'publish = false\n\n[lib]\npath = "src/lib.rs"\n')
    yield "build", "package.json", pretty(dict(name=slug, version=version, private=True, type="module",
                                                main="src/schedule.js", description=f"{title} calendar"))
    yield "build", "CMakeLists.txt", (
        "cmake_minimum_required(VERSION 3.16)\n"
        f"project({slug} VERSION {version} LANGUAGES C)\n"
        "add_library(attendance STATIC src/summary.c)\n")

    yield "reference", "docs/guide.html", (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title></head>'
        f'<body><h1>{title}</h1><p>Weekly seats in {room}</p><table><tr><th>Day</th><th>Seats</th></tr>'
        + "".join(f"<tr><td>{d}</td><td>{c}</td></tr>" for d, c in rows) + "</table></body></html>\n")
    yield "reference", "docs/api.md", (
        f"# {label} calendar interface\n\n"
        "Use the attendance helper with a list of dates and seat counts. It returns the total and the median.\n\n"
        "~~~python\nfrom calendar_table import attendance\n"
        f"schedule = {rows[:3]!r}\nseats, typical = attendance(schedule)\n~~~\n")
    yield "reference", "docs/calendar.1", (
        f'.TH CALENDAR 1 "{when}" "{label}"\n.SH NAME\ncalendar \\- display weekly meetings\n'
        ".SH SYNOPSIS\n.B calendar\n.RI [ week ]\n.SH DESCRIPTION\n"
        f"Show the dates and the number of places for {title} in {room}.\n")
    yield "reference", "docs/examples.py", (
        f'"""Example schedule for {title}."""\nfrom datetime import date, timedelta\n\n'
        f'start = date.fromisoformat("{when}")\n'
        f'weeks = [start + timedelta(weeks=i) for i in range({n})]\n'
        'labels = [day.strftime("%A %d %B") for day in weeks]\n')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def corpus(partition):
    seed, projects = PARTS[partition]
    result = {}
    for spec in projects:
        for edit in (False, True):
            rows = list(project(seed, spec, edit))
            require(Counter(row[0] for row in rows) == dict.fromkeys(FAMILIES, 4), "Missing fixture")
            for family, name, text in rows:
                if name.endswith(".py"):
                    ast.parse(text)
                elif name.endswith(".json"):
                    json.loads(text)
                elif name.endswith((".xml", ".ts")):
                    ET.fromstring(text)
                elif name.endswith(".csv"):
                    require(len(list(csv.reader(io.StringIO(text)))) == 1 + spec[3], "CSV row count")
                key = (spec[0], family, name)
                payload = text.encode("utf-8")
                versions = result.setdefault(key, [])
                require(len(versions) == int(edit) and 0 < len(payload) <= 32768, "Invalid fixture")
                versions.append(payload)
    require(len(result) == 24 * len(projects) and all(len(v) == 2 for v in result.values()), "Wrong case count")
    return result


def checksum(cases):
    value = 0
    for key, versions in cases.items():
        value = zlib.crc32("\n".join(key).encode() + b"\0", value)
        for data in versions:
            value = zlib.crc32(data + b"\0", value)
    return f"{value:08x}"


def validate():
    contents = set()
    info = {}
    for partition in PARTS:
        cases = corpus(partition)
        for versions in cases.values():
            for data in versions:
                require(data not in contents, "Repeated bytes across projects, revisions or partitions")
                contents.add(data)
        info[partition] = dict(files=len(cases), seed=PARTS[partition][0], crc32=checksum(cases),
                               version_bytes=[sum(len(v[i]) for v in cases.values()) for i in (0, 1)])
    return info


class Reader:
    """Count the signature adapter call and verify its descriptor, without a worker."""
    def __init__(self, expected):
        self.expected = expected
        self.calls = 0

    def scan(self, fd):
        self.calls += 1
        require(os.pread(fd, len(self.expected)+1, 0) == self.expected, "Unexpected descriptor bytes")


def check_file(scanner, path, payload):
    before = scanner.stamp(path.stat())
    reader = Reader(payload)
    wall = time.perf_counter_ns()
    cpu = time.process_time_ns()
    findings, fingerprint, after = scanner.inspect_file(path, reader)
    cpu = time.process_time_ns() - cpu
    wall = time.perf_counter_ns() - wall
    require(reader.calls == 1 and before == after == scanner.stamp(path.stat()), "Incomplete file check")
    return tuple(findings), fingerprint, cpu, wall


def stored(log):
    require(log.integrity().get("valid") is True, "History check failed")
    count = log.db.execute("SELECT count(*) FROM events").fetchone()[0]
    require(len(log.recent(250)) == min(250, count), "Activity count mismatch")
    return count


def measure(scanner, classify, log, files, revision):
    before = stored(log)
    cpu = Counter()
    projects = set()
    verdicts = {}
    levels = Counter({level: 0 for level in ("review", "match", "limit", "error", "gap")})
    callbacks = Counter()
    reasons = Counter()
    wall = 0
    for key, path, pair in files:
        title, group, _ = key
        findings, fingerprint, elapsed, duration = check_file(scanner, path, pair[revision])
        cpu[group] += elapsed
        wall += duration
        verdicts[key] = findings
        if findings:
            projects.add(title)
        levels.update({level for level, _ in findings})
        levels["gap"] += scanner.incomplete(findings)
        for level, reason in findings:
            callbacks[level] += 1
            reasons[f"{group}/{classify(level, reason)[1]}"] += 1
            require(log.emit(level, path, reason, fingerprint) is not False, "Unexpected approval")
    after = stored(log)
    return verdicts, dict(checked=len(verdicts), affected_projects=len(projects),
                          affected_files=sum(bool(v) for v in verdicts.values()), file_counts=dict(levels),
                          review_requests=callbacks["review"], all_requests=sum(callbacks.values()),
                          requests_by_family_rule=dict(reasons), new_rows=after-before, stored_rows=after,
                          cpu_ms=round(sum(cpu.values())/1e6, 3), wall_ms=round(wall/1e6, 3),
                          family_cpu_ms={k: round(v/1e6, 3) for k, v in sorted(cpu.items())})


def history_control(log, home):
    """A separate accounting control after scoring. The content IDs are fixed placeholders."""
    increments = []
    before = stored(log)
    for marker in ("1", "1", "2"):
        log.emit("review", home/"Example note.txt", "Synthetic proofreading example.", marker*64)
        after = stored(log)
        increments.append(after-before)
        before = after
    require(increments == [1, 0, 1], "Review accounting control failed")
    return increments


def run(home, source, partition):
    sys.path.insert(0, str(source))
    import scanner
    import events
    from alert_rules import classify

    require(scanner.HOME == home and events.STATE.is_relative_to(home), "Expected temporary state")
    scanner._load_probe()
    cases = corpus(partition)
    rng = random.Random(f"hearth-writing-v1/{PARTS[partition][0]}/order")
    files = []
    for key, pair in cases.items():
        title, group, name = key
        path = home/"notes"/title/group/name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(pair[0])
        files.append((key, path, pair))
    rng.shuffle(files)
    result = {"signature_calls": 0, "projects": len(PARTS[partition][1])}
    with closing(events.Log(desktop=False)) as log:
        require(stored(log) == 0, "Nonempty history")
        first, result["initial"] = measure(scanner, classify, log, files, 0)
        repeated, result["repeat"] = measure(scanner, classify, log, reversed(files), 0)
        result["unchanged_disagreements"] = sum(first[k] != repeated[k] for k in first)
        for key, path, pair in files:
            path.write_bytes(pair[1])
        edited, result["edited"] = measure(scanner, classify, log, files, 1)
        result["edited_disagreements"] = sum(first[k] != edited[k] for k in first)
        require(len(first) == len(repeated) == len(edited) == len(cases), "Incomplete pass")
        sample = [row for row in files if row[0][0] == PARTS[partition][1][0][0]]
        tracemalloc.start()
        try:
            for key, path, pair in sample:
                require(check_file(scanner, path, pair[1])[0] == edited[key], "Memory sample verdict changed")
            result["warm_peak_python_bytes"] = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        result["memory_sample_files"] = len(sample)
        result["control_new_rows"] = history_control(log, home)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--partition", required=True, choices=tuple(PARTS))
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2]/"HearthAV")
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("Use an ordinary unprivileged account.")
    os.umask(0o077)
    result = dict(partition=args.partition, label="benign", python=sys.version.split()[0],
                  **validate()[args.partition])
    if not args.validate_only:
        source = args.source.resolve(strict=True)
        require((source/"scanner.py").is_file() and source != Path("/usr/lib/hearthav"),
                "Choose trusted local application sources")
        with tempfile.TemporaryDirectory(prefix="hearth-writing-") as root:
            os.environ.update(HOME=root, XDG_CONFIG_HOME=root, XDG_CACHE_HOME=root, XDG_STATE_HOME=root)
            result.update(run(Path(root).resolve(), source, args.partition))
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()

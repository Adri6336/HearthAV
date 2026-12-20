# SPDX-License-Identifier: GPL-2.0-only
"""Shadow-mode endurance checks for the disconnected systemd guest."""
import json


def checks(minutes):
    # Use boot time rather than adding the cost of each batch to the period.
    # Collect after the interval so that telemetry and transient FDs settle.
    return r"""
seconds() { awk '{print int($1)}' /proc/uptime; }
sample() {
    target=$1
    set -- /proc/"$target"/fd/*
    rss=$(awk '/^VmRSS:/ {print $2}' /proc/"$target"/status)
    echo "$rss $#"
}
maps() {
    # Some short-lived FDs may disappear during enumeration.
    for attempt in 1 2 3; do
        if total=$(awk '/^map_type:/ {m++} END {print m+0}' /proc/"$pid"/fdinfo/* 2>/dev/null); then
            echo "$total"
            return
        fi
    done
    return 1
}
gate_ready
due=$(( $(seconds) + 60 ))
tick=1
while test "$tick" -le MINUTES; do
    if test "$tick" -gt 1 && test $(((tick-1)%60)) -eq 0; then
        old=$pid
        systemctl restart hearthd.service
        gate_ready
        pid=$(systemctl show --value -p MainPID hearthd.service)
        test "$pid" -gt 1 && test "$pid" != "$old" || exit 1
        # Full verifier startup can exceed a minute under software emulation.
        # Each generation must still get the full observation interval.
        due=$(( $(seconds) + 60 ))
    fi
    as_user /home/alex/Downloads/guest-clean
    as_user /home/alex/Downloads/guest-clean
    as_user /home/alex/Downloads/guest-check flow
    remaining=$((due-$(seconds)))
    due=$((due+60))
    test "$remaining" -gt 0
    sleep "$remaining"
    gate=$(ctl gate-status)
    wall=$(ctl wall-status)
    view=$(ctl wall-crossview)
    held=$(systemctl show -p NFileDescriptorStore --value hearthd.service)
    total=$(maps)
    daemon_stats=$(sample "$pid")
    gate_stats=$(sample "$helper")
    worker_stats=$(sample "$worker")
    cpu=$(awk '/^usage_usec / {print $2}' /sys/fs/cgroup/system.slice/hearthd.service/cpu.stat)
    echo "SOAK_STATS $tick $(seconds) $pid $held $total $daemon_stats $gate_stats $worker_stats $cpu"
    echo "SOAK_GATE $gate"
    echo "SOAK_WALL $wall"
    echo "SOAK_VIEW $view"
    tick=$((tick+1))
done
echo HEARTH_SOAK_DONE
""".replace("MINUTES", str(minutes))


def verify(text, minutes):
    """Fail on missing observations, degraded scans, kernel losses or unplanned restarts."""
    lines = text.splitlines()
    if "HEARTH_SOAK_DONE" not in lines:
        raise SystemExit("Incomplete endurance run")
    columns = [[s[len(tag):] for s in lines if s.startswith(tag)]
               for tag in ("SOAK_STATS ", "SOAK_GATE ", "SOAK_WALL ", "SOAK_VIEW ")]
    if not 1 <= minutes <= 1440 or any(len(col) != minutes for col in columns):
        raise SystemExit("Missing or duplicate endurance rows")
    samples = []
    generations = set()
    checked = fast = hits = flows = reviews = 0
    for tick, (stats, gate, wall, view) in enumerate(zip(*columns), 1):
        row = tuple(map(int, stats.split()))
        n, now, pid, held, maps, rss, fds, grss, gfds, wrss, wfds, cpu = row
        batch = (tick - 1) % 60 + 1
        if (n != tick or min(row) <= 0 or held <= 8 or rss > 128 * 1024
                or (samples and (row[3:5] != samples[0][3:5] or now <= samples[-1][1]))):
            raise SystemExit(f"Unexpected resources or schedule at minute {tick}")
        if batch == 1:
            if pid in generations:
                raise SystemExit(f"Missing hourly restart at minute {tick}")
            generations.add(pid)
        elif pid != samples[-1][2] or cpu < samples[-1][-1]:
            raise SystemExit(f"Unexpected service restart at minute {tick}")
        samples.append(row)
        report, network, cross = map(json.loads, (gate, wall, view))
        account, = report["accounts"]
        if (any(not obj["healthy"] or not obj["active"] for obj in (report, account))
                or account["mode"] != "shadow"
                or account["checked"] != 3 * batch or account["reviews"] != batch
                or account["hits"] < batch or account["uid"] != 1000
                or any(account[k] for k in ("incomplete", "timeouts", "overflows", "denied"))):
            raise SystemExit(f"Incomplete Gate observation at minute {tick} "
                             f"({account['checked']} checked, {account['timeouts']} timeouts, "
                             f"{account['overflows']} overflows)")
        kernel = network["kernel"]
        if (not network["healthy"] or not network["active"] or network["mode"] != "shadow"
                or any(kernel[k] for k in ("dropped", "rejected", "denied", "throttled", "xdp_dropped"))
                or not kernel["xdp_interfaces"] or network["analysis"]["ssh"] < 2 * batch
                or cross["matched"] < batch or cross["gate_reviews"] != batch):
            raise SystemExit(f"Incomplete Wall observation at minute {tick}")
        if batch == 60 or tick == minutes:
            checked += account["checked"]
            hits += account["hits"]
            fast += account["fast"]
            flows += cross["matched"]
            reviews += cross["gate_reviews"]
    for i, role in ((5, "daemon"), (7, "gate"), (9, "worker")):
        low, high = min(s[i+1] for s in samples), max(s[i+1] for s in samples)
        if high > low + 4:
            raise SystemExit(f"Check {role} descriptor growth ({low} to {high})")
        print(f"SOAK_RESOURCES_{role.upper()} peak_rss_kib={max(s[i] for s in samples)} fd_range={low}..{high}")
    print(f"SOAK_RESULT minutes={minutes} restarts={len(generations)-1} maps={maps} stored={held} "
          f"checked={checked} hits={hits} fast={fast} matched={flows} correlated={reviews}")
    print("HEARTH_DEFENSE_SOAK_PASS")

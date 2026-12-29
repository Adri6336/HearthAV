#!/usr/bin/env python3
"""Finite queue model. No IO, network timing, persistence or endpoint execution."""
from collections import Counter, deque
import json

CAPACITY = 1000
DRAIN = 120
CONNECTED = 100
SOURCES = ("bulk", "critical")


def simulate(rates, offline, policy, order):
    limits = {"shared": {"shared": CAPACITY}, "fixed": {"bulk": 900, "critical": 100},
              "reserve": {"bulk": 900, "critical": CAPACITY}}[policy]
    queues = {k: deque() for k in limits}
    generated, refused, accepted = Counter(), Counter(), Counter()
    received = set()
    max_age = Counter()
    peak = retries = 0
    first_empty = None
    for tick in range(offline + CONNECTED):
        for src in order:
            name = "shared" if policy == "shared" else src
            queue = queues[name]
            for _ in range(rates[src]):
                generated[src] += 1
                key = (src, generated[src])
                if len(queue) == limits[name] or sum(map(len, queues.values())) >= CAPACITY:
                    refused[src] += 1
                else:
                    queue.append((tick, key))
        peak = max(peak, sum(map(len, queues.values())))
        if tick < offline:
            continue
        for _ in range(DRAIN):
            # Split queues favor bulk on ties. Shared FIFO keeps admission order.
            nonempty = [q for q in queues.values() if q]
            if not nonempty:
                break
            queue = min(nonempty, key=lambda q: q[0][0])
            born, key = queue.popleft()
            src, seq = key
            # Every 11th source sequence has its first acknowledgement lost.
            # Charge one service slot per attempt, including retries.
            if key in received:
                retries += 1
                continue
            max_age[src] = max(max_age[src], tick-born)
            received.add(key)
            accepted[src] += 1
            if seq % 11 == 0:
                queue.appendleft((born, key))
        if first_empty is None and not any(queues.values()):
            first_empty = tick-offline+1
    if any(queues.values()):
        raise RuntimeError("did not drain within the fixed horizon")
    if generated != accepted + refused or len(received) != sum(accepted.values()):
        raise ValueError("unaccounted records")
    return {"rates": rates, "outage_ticks": offline, "admission_order": order, "policy": policy,
            "peak": peak, "generated": dict(generated), "unique_received": dict(accepted),
            "refused": {s: refused[s] for s in SOURCES}, "retry_attempts": retries,
            "max_first_receipt_age_ticks": dict(max_age), "connected_ticks_to_empty": first_empty}


if __name__ == "__main__":
    runs = [simulate(dict(zip(SOURCES, rates)), outage, policy, order)
            for rates in [(90, 2), (60, 20)] for outage in (0, 10, 30, 60)
            for policy in ("shared", "fixed", "reserve") for order in (SOURCES, SOURCES[::-1])]
    print(json.dumps({"attempts_per_tick": DRAIN, "capacity": CAPACITY,
                      "connected_ticks": CONNECTED, "runs": runs}, indent=2, sort_keys=True))

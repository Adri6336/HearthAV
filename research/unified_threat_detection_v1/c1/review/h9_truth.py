"""H9 operational semantics by an independent worklist of ordered derivations."""

from itertools import product


def programs(depth):
    """Ordered syntax. Every binary tree has a unique constructor and children."""
    values = ["skip", "read", "write"]
    if depth:
        children = programs(depth - 1)
        for tag, left, right in product(("seq", "branch"), children, children):
            values.append([tag, left, right])
    return values


def executions(program):
    """Step the first pending command until no instructions remain."""
    stack = [([program], [], [])]
    while stack:
        pending, choices, effects = stack.pop()
        if not pending:
            yield choices, effects
            continue
        head, *rest = pending
        if head == "skip":
            stack.append((rest, choices, effects))
        elif head in ("read", "write"):
            stack.append((rest, choices, [*effects, head]))
        elif head[0] == "seq":
            stack.append(([head[1], head[2], *rest], choices, effects))
        elif head[0] == "branch":
            for direction in (1, 0):
                stack.append(([head[1 + direction], *rest], [*choices, direction], effects))
        else:
            raise ValueError("unexpected program in the supported grammar")


def finite():
    """Compute may-effects from actual derivations, retaining every path."""
    for number, program in enumerate(programs(2)):
        runs = list(executions(program))
        possible = sorted({effect for _, effects in runs for effect in effects})
        yield ("may", number), {"api": "summarize", "args": [program]}, possible
        yield ("unsupported", number), {"api": "summarize", "args": [["unsupported", program]]}, None
        for index, (choices, effects) in enumerate(runs):
            yield ("execution", number, index), {"api": "realize", "args": [program, choices]}, effects
            for mask in ("full", "hidden"):
                visible = [e for e in effects if mask == "full" or e != "write"]
                records = [{"effect": effect, "phase": "completed"} for effect in visible]
                yield (mask, number, index), {"api": "observe", "args": [records]}, visible

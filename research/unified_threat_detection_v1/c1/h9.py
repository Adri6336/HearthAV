"""H9 pure summaries, derivations and visible observations for the finite grammar."""

EFFECTS = ("read", "write")


def _may(program, remaining):
    if type(program) is str:
        if program == "skip":
            return set()
        if program in EFFECTS:
            return {program}
    if not (remaining and type(program) is list and len(program) == 3
            and program[0] in ("seq", "branch")):
        return None
    left = _may(program[1], remaining - 1)
    right = _may(program[2], remaining - 1)
    if left is None or right is None:
        return None
    return left | right


def summarize(program):
    """Compute possible effects from syntax only. None denotes unsupported input."""
    effects = _may(program, 2)
    return None if effects is None else sorted(effects)


def _derive(program, choices):
    if type(program) is str:
        return [] if program == "skip" else [program]
    if program[0] == "seq":
        return _derive(program[1], choices) + _derive(program[2], choices)
    return _derive(program[1 + next(choices)], choices)


def realize(program, choices):
    """Follow one complete derivation, consuming bits at visited branches only."""
    if not (type(choices) is list and all(type(b) is int and b in (0, 1) for b in choices)):
        return None
    if _may(program, 2) is None:  # Validate both arms, including any unvisited arm.
        return None
    bits = iter(choices)
    try:
        effects = _derive(program, bits)
    except StopIteration:
        return None
    return effects if next(bits, None) is None else None


def observe(records):
    """Read the visible completion stream without access to a program or path."""
    if type(records) is not list:
        return None
    effects = []
    for record in records:
        if not (type(record) is dict and record.keys() == {"phase", "effect"}
                and record["phase"] == "completed" and record["effect"] in EFFECTS):
            return None
        effects.append(record["effect"])
    return effects

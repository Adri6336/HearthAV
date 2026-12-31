"""Fixed, inert functional controls for the independent HearthAV review."""

from hashlib import sha256
from itertools import product
import json


def shell_cases():
    """Yield a label, an inert input string and any absolute expectations."""
    prefixes = ("plum", "14", "cafe\u0301", "雪山", "petal#7", "t{u}v", "leaf" * 1379, "ç" * 2047)
    delimiters = (" ", "\t", "\n", ";", "&", "|", "(", ")", "<", ">", "<<", ">>", "<&", ">&",
                  "&&", "||", "|&", "<>", ">|", "&>", ";;", ";&", ";;&", "&>>", "<<<", "<<-", "((", "))")
    for prefix, sep in product(prefixes, delimiters):
        yield "boundary", prefix + sep + "cobalt", {"token": (prefix, "cobalt", len(prefix + sep),
                                                               2 if sep == "\n" else 1)}
    for prefix, ending in product(prefixes, (
            "''", "'fern''stone'", "'\n'", "'twig", "'pin'''", '"rose"', '"$tone"', "\\ ",
            "\\\n", "\\'", "\\{o,p}", "#tail", "{a:b}", "{z..b..2}", "{m,{n,o}}",
            "{m..n}", "{}", "{{}}", "{{x}", "{,}", "{x}", "{x,y}", "{x..}", "[rst]", "[", "*",
            "*?", "?", "$leaf", "\x24{leaf:-fern}", "$((8-1))", "$(echo sage)", "<(echo led)", ">(echo lime)",
            "$'b\\n'", '$"poppy"', "\x60echo fern\x60", "\\", "π", "$", "=", "=" + "(echo rose)")):
        yield "word", "echo " + prefix + ending + "sky\n# ivory", {}
    for start, continuation in product(("fern", "墨" * 321), ("''", "'iris'", "'\n'", "'two words'", "'end", "'")):
        inp = start + "'meadow'" + continuation
        yield "quotes", inp, {"quotes": (start, continuation)}
    for sep, count, base in product(("\n", "\r\n"), (1, 2, 4), (
            "import marigold", "fn flower() {}", "$ echo lavender", "│ echo lavender │", "echo —label",
            "heading: bloom", "x_3 = 20", "blue\tcyan\tnavy", "rοse", "山　雪", "echo “iris”",
            "├──────────┤", "  ", "\x60\x60\x60text", "\x60\x60\x60", "colour/", "| echo pearl", "&& echo pearl")):
        for tail in ("# petal", "echo jade", "│ echo violet │", "violet/", "word: lilac"):
            yield "repeated", sep.join([base] * count + [tail]), {}
    for a, b in product(("import ranunculus", "fn glacier() {}", "fern: pale", "h_9 = 70", "pi\ttau\te"),
                        (1, 2, 3)):
        tag = {"import": "source_code_python", "fn": "source_code_rust", "fern:": "yaml_document",
               "h_9": "math_equations", "pi": "tsv_table"}[a.split()[0]]
        yield "veto", "\n".join([a] * b), {"veto": (tag, b > 1 or tag == "math_equations")}
    for head, tail in product(("echo fjord", "echo meridian", "echo 海"), ("| echo clay", "&& echo ash", "|| echo moss")):
        for copies in (1, 3, 11):
            yield "join", head + ("\n" + tail) * copies, {"joined": head + (" " + tail) * copies}
    for before, after in product(("rain", "β", "H_8", "12", "émail", "echo gust"), ("中", "stone", "ń", "pearl")):
        for ch in "\u00a0\u1680\u2001\u2004\u2006\u2007\u2009\u200a\u202f\u205f\u3000‘’‚“”„":
            yield "unicode", before + ch + after, {}
    for count in (2047, 2048, 2049):
        yield "words_limit", "echo " + " ".join(["tea"] * (count - 1)), {"budget": count > 2048}
    for count in (63, 64, 65):
        yield "subscript_limit", "echo " + "$(echo rain)" * count, {"budget": count > 64}
    for n in (65535, 65536, 65537):
        yield "token_limit", "r " * n, {"lexer_budget": n > 65536}
    for n in (131071, 131072, 131073):
        yield "heredoc_limit", "echo <<'FINISH'\n" + "z" * (n - 1) + "\nFINISH\n", {"budget": n > 131072}
    for n, suffix in product((262143, 262144, 262145), ("é", "荳", "🌷")):
        yield "bytes_limit", "echo " + "u" * (n - 5 - len(suffix.encode())) + suffix, {"budget": n > 262144}


def rust_cases():
    """Generate exact contiguous Rust functions with known inclusive spans and source offsets."""
    for size, prelude, eol, final in product(
            (3, 17, 298, 299, 300, 301, 307), ("", "//! Orchard\n", "fn bud() {}\n\n/// A leaf\n"),
            ("\n", "\r\n"), ("", "\n")):
        lines = ['pub fn season() {', '    let _name = r#"winter {snow}"#;']
        lines.extend(["    // seed"] * (size - 3))
        lines.append("}")
        src = (prelude + "\n".join(lines) + final).replace("\n", eol)
        yield "span", src, {"size": size, "first": prelude.count("\n") + 1}
    for size, item in product((2, 298, 299, 300, 301), ("/*\nleaf\n*/", 'let _a = "apple";',
                                                      "let _br = '{';", "// rust", "let _a = 2;")):
        yield "context", "#[cfg(test)]\nmod garden {\nfn tea() {\n" + (item + "\n") * size + "}\n}\n", {}


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def inventory(cases):
    rows = [[name, digest(text.encode()), expect] for name, text, expect in cases()]
    hashes = {row[1] for row in rows}
    if len(hashes) != len(rows):
        raise ValueError("duplicate controls")
    return {"count": len(rows), "ordered_sha256": digest(canonical(rows)),
            "groups": {key: sum(r[0] == key for r in rows) for key in sorted({r[0] for r in rows})}}


if __name__ == "__main__":
    print(json.dumps({"shell": inventory(shell_cases), "rust": inventory(rust_cases)}, indent=2))

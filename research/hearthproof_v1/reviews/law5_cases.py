"""Deterministic paired reviewer fixtures for ADRs 0009 and 0010. Data only."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import sys


@dataclass(frozen=True)
class Pair:
    name: str
    left: str
    right: str
    check: str = "parity"
    threshold: int = 0  # Rust function line threshold, zero for text


def text_pairs():
    # Suffix switches after the same ordinary prefix. No shell is invoked.
    suffixes = {
        "quotes": ("'reed''clay'", "'reed''''clay'"),
        "open": ("'loam''", "'loam'''"),
        "quotes_end": ("'loam'box", "'loam'box'"),
        "double": ('"speckled brown"', '"speckled brown'),
        "escaped": ("\\ wheat", "\\'wheat"),
        "brace": ("{olive:lime}", "{olive,lime}"),
        "bracket": ("[Lm]oss", "[Lmoss"),
        "range": ("{41.43}", "{41..43}"),
        "nested": ("{{east,west},lake}", "{{east,west},lake"),
        "split": ("{lake}{shore}", "{lake,}{shore}"),
        "glob": ("*fern?", "*fern\\?"),
        "param": ("${tile}", "${tile:-cream}"),
        "interpolate": ('"linen $tone"', '"linen ${tone}"'),
        "subscript": ("$((7+15))", "$(printf indigo)"),
        "tick": ("`printf straw`", "\\`printf straw\\`"),
        "assign": ("=blossom", "+=blossom"),
        "comment": ("# swatch", " # swatch"),
        "whitespace": ("\tblue", "\nblue"),
        "operator": (";printf pale", "|printf pale"),
        "conditional": ("&& printf lime", "|| printf lime"),
        "continuation": ("\\\nfinch", "\r\nfinch"),
        "apostrophe": ("knitter’s", "knitter's"),
        "ellipsis": ("...{...}", "…{…}"),
        "ansi": (r"$'sand\tstone'", r"'sand\tstone'"),
    }
    for size, unit in enumerate(("x", "spruce", "pêchė_木" * 9, "v{j}" * 113,
                                 "charcoal#" * 617, "opal--" * 3511)):
        for name, (a, b) in suffixes.items():
            stem = f"printf '%s' loom{size}_{unit}"
            yield Pair(f"literal/{name}/{size}", stem + a, stem + b,
                       "extra_empty_quote" if name == "quotes" else "parity")
    for i, tag in enumerate(("fir", "松", "aqua" * 117)):
        for j, form in enumerate((
            "for shard in {1..3}; do printf %s @; done",
            "if true; then printf @; fi",
            "case @ in lilac) printf yes ;; esac",
            "motif=@ printf 'pattern'",
            "printf @ # mural\nprintf end",
            "printf @\r\n\t# 谷\nprintf finish",
            "printf @ \\\n  'dusk'",
            "printf '%s' \"$(printf @)\"",
            "( printf @ )",
            "printf '%s' @ | sort",
            "printf 'sample' <<'TINT'\n@\nTINT\n",
            "printf 'sample' <<-TINT\n\t@\n\tTINT\n",
        )):
            yield Pair(f"context/{i}/{j}", form.replace("@", tag), form.replace("@", f"'{tag}'''"))
    for j, pad in enumerate(("m", "ø", "雲")):
        prefix = f"printf sheet_{j}_"
        n = 262144 - len(prefix.encode())
        width = len(pad.encode())
        left = prefix + pad * (n // width) + "x" * (n % width)
        yield Pair(f"limit/bytes/{j}", left, left + pad, "byte_limit")
    stem = "printf " + " ".join(f"sheet{i}" for i in range(2047))
    yield Pair("limit/words/0", stem, stem + " sheet2047")
    for i, repeat in enumerate((2, 3, 11, 47)):
        token = f"wool{i}"
        line = f"$ printf '☀ {token}'"
        value = f"printf '☀ {token}'"
        py = f"import warp_{token}"
        rs = f"mod warp_{token};"
        label = f"dye{i}"
        item = f"{token}\tlinen\t{13 + i}"
        for name, (a, b, check) in {
            "prompt": (line, value, "same_normalized"),
            "box": (f"│ {value} │", value + " ", "trim_normalized"),
            "space": (f"printf\u00a0‘{token}’", f"printf '{token}'", "same_normalized"),
            "continued": (line + "\n  | sort", value + " | sort", "same_normalized"),
            "dash": (f"ls —color {token}", f"ls --color {token}", "same_normalized"),
            "multilingual": (f"Σειρά {token}α", f"Σειρά {token} α", "parity"),
            "alphabet": (f"printf '{token}α'", f"printf '{token}β'", "parity"),
            "yaml": (f"{label}: {token}\n  tint: lemon", f"{label} {token}\n  tint lemon", "parity"),
            "ini": (f"[{label}]\nmix = {token}", f"{label}\nmix = {token}", "parity"),
            "tsv": (item, item.replace("\t", " "), "tsv"),
            "equation": (f"d_{i} = 5 + {i}", f"d_{i} ≈ 5 + {i}", "math"),
            "markdown": (f"| {token} | umber |", f" {token} | umber ", "parity"),
            "fence": (f"```text\n{value}\n```", f"```sh\n{value}\n```", "parity"),
            "prose": (f"The sample {token} was warm.", f"The sample {token} was cool.", "parity"),
        }.items():
            yield Pair(f"clipboard/{name}/{i}", "\n".join([a] * repeat), "\n".join([b] * repeat), check)
        for lang, content in (("python", py), ("rust", rs)):
            sep = "\n" + (f"// {label}\n" if lang == "rust" else f"# {label}\n") * i
            yield Pair(f"clipboard/{lang}/{i}", content, content + sep + content, lang)
        rows = [f"$ printf {token}_stripe_{j}" for j in range(repeat)]
        yield Pair(f"clipboard/order/{i}", "\n".join(rows), "\n".join(rows[::-1]), "reverse")


def rust_pairs():
    # Functions are exactly threshold - 1 or threshold lines. Independent LOC oracle.
    for threshold in (4, 19, 73, 300, 321):
        for j, declaration in enumerate(("fn", "pub(crate) fn", "pub async fn", "pub fn")):
            for k, (prefix, suffix) in enumerate((
                ([], []),
                (["//! Cloth samples", "/// Count loops"], [""]),
                (["trait Weave { fn tally(); }", "/* tile */"], ["fn finish() {}"]),
                (["#![forbid(unsafe_code)]", "#[cfg(test)]"], ["", "// border"]),
            )):
                name = f"stitch_{threshold}_{j}_{k}"
                newline = "\r\n" if (j + k) % 2 else "\n"
                lines = [f"{declaration} {name}() {{"]
                pattern = ('    let _ = r##"fn sample() {{ }}"##;', '    // } fold',
                           "    /* { /* fold */ } */", "    let _ = ('{', '}');",
                           "    let _ = Some(1).unwrap();", "    { let _ = 23; }", "")
                lines += [pattern[m % len(pattern)] for m in range(threshold - 3)]
                left = newline.join(prefix + lines + ["}"] + suffix)
                right = newline.join(prefix + lines + ["    // bind", "}"] + suffix)
                yield Pair(f"rust/span/{threshold}/{j}/{k}", left, right, f"span:{name}:{1+len(prefix)}", threshold)
    for size in (1, 17, 97, 413):
        header = "trait Linen { " + " ".join(f"fn tone{i}();" for i in range(size)) + " }"
        valid = header + "\nfn hem() { let _ = \"spring\"; }"
        yield Pair(f"rust/closure/{size}", valid, valid + "\n/* fabric", "parity", 300)
        valid = header + "\nfn rim() { let _ = r#\"tile\"#; }"
        yield Pair(f"rust/raw/{size}", valid, valid + '\nconst H: &str = r#"velvet', "parity", 300)


def all_pairs():
    yield from text_pairs()
    yield from rust_pairs()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def manifest() -> bytes:
    rows = ["pair\tleft_sha256\tright_sha256\tpair_and_oracle_sha256"]
    names, inputs = set(), set()
    for case in all_pairs():
        sides = [digest(text.encode()) for text in (case.left, case.right)]
        if case.name in names or len(set(sides) - inputs) != 2:
            raise ValueError(f"duplicate {case.name}")
        names.add(case.name)
        inputs.update(sides)
        rows.append("\t".join([case.name, *sides, digest(canonical(asdict(case)))]))
    return ("\n".join(rows) + "\n").encode()


if __name__ == "__main__":
    sys.stdout.buffer.write(manifest())

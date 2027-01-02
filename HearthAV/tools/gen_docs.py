#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Thin CLI & compatibility facade for the HearthAV polyglot fitness & doc engine.

Delegates extraction, caching, DSM metrics, ratchet gates, and rendering to
``HearthAV/tools/arch/``. Re-exports historical symbols used by
``HearthAV/tests/docs/test_doc_{generation,graph,abi}.py``.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__:
    from . import python_graph
    from .arch import ANALYZER_VERSION, cache_store, cached_graph, dsm_metrics
    from .arch import extract_c_bpf as _c_mod, extract_py as _py_mod, extract_rust as _rs_mod
    from .arch import extract_trust as _trust_mod, fitness_gates as _gates
    from .arch import manifest_loader as _manifest_mod, render_docs as _render
    from .arch import shipping_closure as _ship_mod
    from .shipments import audit_shipments, python_shipments
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import python_graph
    from arch import ANALYZER_VERSION, cache_store, cached_graph, dsm_metrics
    from arch import extract_c_bpf as _c_mod, extract_py as _py_mod, extract_rust as _rs_mod
    from arch import extract_trust as _trust_mod, fitness_gates as _gates
    from arch import manifest_loader as _manifest_mod, render_docs as _render
    from arch import shipping_closure as _ship_mod
    from shipments import audit_shipments, python_shipments

HEARTH_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = HEARTH_ROOT.parent
MANIFEST_PATH = HEARTH_ROOT / "docs" / "subsystems.json"
OUT_DIR = HEARTH_ROOT / "docs" / "generated"
GENERATED_HEADER = _render.GENERATED_HEADER
_c_contracts = _c_mod._c_contracts


def rel_repo(path: Path) -> str:
    """Return path relative to ``REPO_ROOT`` as POSIX string."""
    return path.resolve().relative_to(REPO_ROOT).as_posix()


def _has_split_manifest() -> bool:
    sub_dir = HEARTH_ROOT / "docs" / "subsystems"
    return sub_dir.is_dir() and any(
        p.is_file() and p.suffix == ".json" and not p.name.startswith(".") for p in sub_dir.iterdir()
    )


def load_manifest() -> dict:
    """Load split ``docs/subsystems/`` manifest if present, else ``MANIFEST_PATH``."""
    if _has_split_manifest():
        return _manifest_mod.load_manifest(HEARTH_ROOT)
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _render_bundle_digest(
    manifest: dict,
    compiled_manifest_text: str | None,
    ship_text: str | None,
    cache,
) -> str:
    """Compute a canonical content-addressed SHA-256 over all inputs affecting rendered docs."""
    import hashlib

    h = hashlib.sha256()
    h.update(f"ver:{ANALYZER_VERSION}\n".encode("utf-8"))
    if compiled_manifest_text is None:
        h.update(hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")).digest())
    else:
        h.update(hashlib.sha256(compiled_manifest_text.encode("utf-8")).digest())
    h.update(hashlib.sha256((ship_text or "").encode("utf-8")).digest())
    for pkey, (sz, dig) in sorted(cache._hash_memo.items()):
        h.update(f"f:{pkey}:{sz}:{dig}\n".encode("utf-8"))
    for key, rec in sorted(cache.entries.items()):
        if key == "render:outputs_sha256":
            continue
        h.update(f"e:{key}:{rec['size']}:{rec['sha256']}:{rec['ctx']}\n".encode("utf-8"))
    return h.hexdigest()


def _verify_cached_output_digests(expected_map: dict[str, str], cache) -> list[str]:
    """Verify every generated doc on disk via O_NOFOLLOW full-file SHA-256 read."""
    stale: list[str] = []
    for fname, exp_sha in sorted(expected_map.items()):
        out_path = OUT_DIR / fname
        try:
            _, actual_sha = cache.hash_file(out_path)
        except OSError:
            stale.append(rel_repo(out_path))
            continue
        if actual_sha != exp_sha:
            stale.append(rel_repo(out_path))
    return stale


def _check_text_file_sha(path: Path, expected_text: str, cache) -> bool:
    """Compare a regular file on disk (O_NOFOLLOW) against expected UTF-8 text via SHA-256."""
    import hashlib

    try:
        _, actual_sha = cache.hash_file(path)
    except OSError:
        return False
    return actual_sha == hashlib.sha256(expected_text.encode("utf-8")).hexdigest()


def _verify_worker_preloads_cached(worker_path: Path, worker_preloads: list[str], cache) -> list[str]:
    """Run Phase-2 worker preload verification keyed on content SHA-256."""
    import hashlib

    key = "ship:worker_preloads"
    preload_sig = hashlib.sha256("\n".join(sorted(worker_preloads)).encode("utf-8")).hexdigest()[:16]
    if cache and cache.enabled:
        cached, size, digest = cache.lookup_file(key, worker_path, preload_sig)
        if cached is not None:
            return list(cached)
        size, digest = cache.hash_file(worker_path)
    else:
        size, digest = 0, ""
    errs = _ship_mod.verify_worker_preloads(worker_path, worker_preloads)
    if cache and cache.enabled:
        cache.put(key, size, digest, errs, preload_sig)
    return errs


def extract_python_modules(sources=None, cache=None):
    """Extract Python module metadata, test suites, and docstring stats."""
    return _py_mod.extract_python_modules(HEARTH_ROOT, python_graph, sources=sources, cache=cache)


def extract_rust_workspace(cache=None):
    """Extract Rust workspace crates/binaries and docstring stats."""
    return _rs_mod.extract_rust_workspace(HEARTH_ROOT, REPO_ROOT, cache=cache)


def packaged_user_units() -> set[str]:
    """Return systemd user unit source paths from ``guard.py``."""
    return _trust_mod.packaged_user_units(HEARTH_ROOT)


def extract_trust_boundaries(cache=None) -> dict:
    """Extract systemd units, Polkit actions, and AppArmor profiles."""
    return _trust_mod.extract_trust_boundaries(HEARTH_ROOT, REPO_ROOT, cache=cache)


def extract_abi_bpf_ipc(cache=None) -> dict:
    """Extract eBPF hooks/maps, C ``_Static_assert`` rows, and Rust IPC sites."""
    return _c_mod.extract_abi_bpf_ipc(HEARTH_ROOT, REPO_ROOT, cache=cache)


def extract_cli_and_prefs() -> dict:
    """Extract ``hearthav`` CLI, ``hearth-ctl`` match arms, and preferences schema."""
    return _trust_mod.extract_cli_and_prefs(HEARTH_ROOT)


def audit_classification(manifest: dict, py_mods: dict, rust_items: dict, trust: dict):
    """Verify full subsystem classification and privilege-tier alignment."""
    return _gates.audit_classification(manifest, py_mods, rust_items, trust, HEARTH_ROOT)


def audit_research_boundary(manifest: dict, cache=None):
    """Audit production references to ``research*/`` trees."""
    return _gates.audit_research_boundary(manifest, HEARTH_ROOT, REPO_ROOT, cache=cache)


def audit_size_budgets(manifest: dict, py_mods: dict, rust_items: dict):
    """Enforce Python/Rust file-size, function-length, and docstring ratchets."""
    return _gates.audit_size_budgets(manifest, py_mods, rust_items)


def render_trust_boundaries(trust: dict, mapping: dict) -> str:
    """Render ``TRUST_BOUNDARIES.md``."""
    return _render.render_trust_boundaries(trust, mapping, REPO_ROOT, OUT_DIR)


def render_abi_ipc_bpf(abi: dict, py_mods: dict, mapping: dict) -> str:
    """Render ``ABI_IPC_BPF_LEDGER.md``."""
    return _render.render_abi_ipc_bpf(abi, py_mods, mapping, REPO_ROOT, OUT_DIR)


def render_architecture_index(
    manifest, py_mods, py_tests, py_doc_stats, rust_items, rs_doc_stats,
    trust, abi, mapping, research_refs, size_summary, health=None,
) -> str:
    """Render ``ARCHITECTURE_INDEX.md``."""
    return _render.render_architecture_index(
        manifest, py_mods, py_tests, py_doc_stats, rust_items, rs_doc_stats,
        trust, abi, mapping, research_refs, size_summary, REPO_ROOT, OUT_DIR, health=health,
    )


def render_subsystem_map(manifest, py_mods, rust_items, shipments, trust) -> str:
    """Render ``SUBSYSTEM_MAP.md``."""
    return _render.render_subsystem_map(manifest, py_mods, rust_items, shipments, trust, REPO_ROOT, OUT_DIR)


def render_cli_and_policy(cli: dict, manifest: dict) -> str:
    """Render ``CLI_AND_POLICY_SURFACE.md``."""
    return _render.render_cli_and_policy(cli, manifest, REPO_ROOT, OUT_DIR)


def _contract_sources(cdir: Path, cache) -> set[Path]:
    """Read the IPC and FFI source references from the exact bytes used for hashing."""
    sources = set()

    def collect(obj):
        if isinstance(obj, list):
            for value in obj:
                collect(value)
        elif isinstance(obj, dict):
            for key, value in obj.items():
                if key in {"rust_source", "python_source", "source", "module"}:
                    rel = Path(value) if isinstance(value, str) else Path()
                    if rel.parts[:1] != ("HearthAV",) or ".." in rel.parts:
                        raise ValueError(f"Invalid contract source path: {value!r}")
                    path = REPO_ROOT / rel
                    if not path.is_file():
                        raise ValueError(f"Missing contract source: {rel}")
                    sources.add(path)
                else:
                    collect(value)

    for name in ("ipc_protocols.json", "native_ffi.json"):
        spec = cdir / name
        if spec.is_file():
            raw, _, _ = cache.read_and_hash(spec) if cache else cache_store.read_and_hash(spec)
            collect(json.loads(raw))
    return sources


def _check_contracts_cached(cache) -> list[str]:
    """Run hearth_contracts.check_all() keyed on content SHA-256 of every inspected file."""
    cdir = HEARTH_ROOT / "contracts"
    tool = HEARTH_ROOT / "tools" / "hearth_contracts.py"
    if not cdir.is_dir() or not tool.is_file():
        return ["Missing HearthAV/contracts or HearthAV/tools/hearth_contracts.py"]
    import hashlib

    try:
        paths = [tool, *_contract_sources(cdir, cache)]
    except (OSError, ValueError) as error:
        return [str(error)]
    c_roots = ("contracts", "core/bpf", "native", "confinement")
    c_prefixes = ("contracts/", "core/bpf/", "native/", "confinement/")
    for folder, files in cache_store.source_directories(HEARTH_ROOT, cache):
        rel_dir = folder.relative_to(HEARTH_ROOT).as_posix()
        if rel_dir not in c_roots and not rel_dir.startswith(c_prefixes):
            continue
        exts = (".json", ".c", ".h") if (rel_dir == "contracts" or rel_dir.startswith("contracts/")) else (".c", ".h")
        for fname in files:
            if fname.endswith(exts):
                paths.append(folder / fname)
    # Generated Rust output and the three literal paths in check_ipc_protocols.
    for rel in (
        "HearthAV/core/crates/hearth-abi/src/contracts.rs",
        "HearthAV/core/bins/hearthd/src/defenses.rs",
        "HearthAV/core/bins/hearthd/src/wall.rs",
        "HearthAV/core/bins/hearthd/src/gate.rs",
        "HearthAV/core/bins/hearth-ctl/src/defenses.rs",
    ):
        fp = REPO_ROOT / rel
        if fp.is_file():
            paths.append(fp)
    h = hashlib.sha256()
    seen: set[Path] = set()
    for fp in sorted(paths):
        if fp in seen or not fp.is_file():
            continue
        seen.add(fp)
        h.update(fp.relative_to(REPO_ROOT).as_posix().encode("utf-8"))
        h.update(b"\0")
        _sz, digest = cache.hash_file(fp) if cache else (0, hashlib.sha256(fp.read_bytes()).hexdigest())
        h.update(digest.encode("ascii"))
        h.update(b"\n")
    bundle_digest = h.hexdigest()
    key = "contracts:check_all"
    import shutil
    has_cc = bool(shutil.which("gcc") or shutil.which("clang"))
    cc_tag = "cc=1" if has_cc else "cc=0"
    if cache:
        cached = cache.get(key, len(seen), bundle_digest, cc_tag)
        if cached is not None and cached.get("ok") is True:
            return []
    # The tool itself is included in bundle_digest. Load its compiler only
    # for a cache miss or when explicitly running without the cache.
    import hearth_contracts as _hc
    try:
        summary = _hc.check_all(REPO_ROOT, verify_c=has_cc)
    except (_hc.ContractError, OSError) as exc:
        return [str(exc)]
    if cache and hasattr(cache, "put"):
        cache.put(key, len(seen), bundle_digest, {"ok": True, "c_verified": bool(summary.get("c_verified"))}, cc_tag)
    return []


def main() -> int:
    """CLI entrypoint for documentation generation and drift/fitness checking."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify generated docs, classification, budgets, and links")
    parser.add_argument("--no-cache", action="store_true", help="disable incremental analysis cache (cold run)")
    parser.add_argument("--cache-path", type=Path, default=None, help="override incremental cache file path")
    args = parser.parse_args()

    cache_file = args.cache_path if args.cache_path is not None else cache_store.default_cache_path(HEARTH_ROOT)
    cache = cache_store.CacheStore(cache_file, ANALYZER_VERSION, enabled=not args.no_cache)
    manifest = load_manifest()
    schema_errors = _manifest_mod.validate_manifest_schema(manifest)
    if schema_errors:
        for e in schema_errors:
            print(f"ERROR: manifest schema: {e}", file=sys.stderr)
        return 1

    split_active = _has_split_manifest()
    compiled_manifest_text = _manifest_mod.render_compiled_manifest(manifest) if split_active else None
    ship_path = HEARTH_ROOT / _ship_mod.MANIFEST_REL

    rust_items, rs_doc_stats = extract_rust_workspace(cache=cache)
    trust = extract_trust_boundaries(cache=cache)
    ship_text: str | None = None
    try:
        abi = extract_abi_bpf_ipc(cache=cache)
        if "shipping_editions" in manifest:
            initial_shipments = _ship_mod.load_shipping_manifest_file(ship_path)["editions"] if ship_path.is_file() else {}
            sources = cached_graph.cached_source_index(HEARTH_ROOT, manifest, initial_shipments, python_graph, cache=cache)
            ship_payload = _ship_mod.compute_shipping_manifest(manifest, sources)
            preload_errors = _verify_worker_preloads_cached(
                HEARTH_ROOT / _ship_mod.WORKER_REL, ship_payload["worker_preloads"], cache
            )
            if preload_errors:
                for e in preload_errors:
                    print(f"ERROR: {e}", file=sys.stderr)
                return 1
            shipments = ship_payload["editions"]
            if shipments != initial_shipments:
                sources = cached_graph.cached_source_index(HEARTH_ROOT, manifest, shipments, python_graph, cache=cache)
            ship_text = _ship_mod.render_shipping_manifest(ship_payload)
        else:
            shipments = cached_graph.cached_shipments(HEARTH_ROOT, python_shipments, cache)
            sources = cached_graph.cached_source_index(HEARTH_ROOT, manifest, shipments, python_graph, cache=cache)
        audit_shipments(sources, shipments)
        runtime_groups = python_graph.audit_dependencies(sources, manifest)
        flows = cached_graph.cached_audit_flows(HEARTH_ROOT, manifest, python_graph, cache=cache)
        py_mods, py_tests, py_doc_stats = extract_python_modules(sources=sources, cache=cache)
        dep_summary = python_graph.dependency_summary(py_mods, runtime_groups)
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    cli = cached_graph.cached_cli_and_prefs(HEARTH_ROOT, _trust_mod.extract_cli_and_prefs, cache)
    c_bash = _c_mod.extract_c_and_bash_metrics(HEARTH_ROOT, REPO_ROOT, cache=cache)
    dsm = dsm_metrics.compute_dsm_report(manifest, py_mods, rust_items)
    tcb = _trust_mod.compute_tcb_loc(manifest, py_mods, rust_items, c_bash)

    mapping, class_errors = audit_classification(manifest, py_mods, rust_items, trust)
    research_refs, boundary_errors = audit_research_boundary(manifest, cache=cache)
    size_summary, budget_errors = audit_size_budgets(manifest, py_mods, rust_items)
    health, fitness_errors, _advisories = _gates.audit_polyglot_fitness(manifest, py_mods, rust_items, c_bash, dsm, tcb)
    contract_errors = _check_contracts_cached(cache)
    all_errors = class_errors + boundary_errors + budget_errors + fitness_errors + contract_errors
    if all_errors:
        for e in all_errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    checked_links, broken_links = _gates.audit_markdown_links(HEARTH_ROOT, REPO_ROOT, cache=cache)

    if args.check:
        import hashlib

        bundle_digest = _render_bundle_digest(manifest, compiled_manifest_text, ship_text, cache) if cache.enabled else ""
        cached_digests = cache.get("render:outputs_sha256", 0, bundle_digest, "") if cache.enabled else None
        if isinstance(cached_digests, dict) and len(cached_digests) == 7 and all(
            isinstance(k, str) and isinstance(v, str) and len(v) == 64 for k, v in cached_digests.items()
        ):
            out_count = len(cached_digests)
            stale = _verify_cached_output_digests(cached_digests, cache)
        else:
            outputs = cached_graph.build_all_outputs(
                manifest, py_mods, py_tests, py_doc_stats, rust_items, rs_doc_stats, trust, abi,
                mapping, research_refs, size_summary, sources, flows, shipments, dep_summary, cli,
                health, _render, python_graph, REPO_ROOT, OUT_DIR,
            )
            out_count = len(outputs)
            output_digests = {
                f: hashlib.sha256(content.encode("utf-8")).hexdigest() for f, content in outputs.items()
            }
            if cache.enabled:
                cache.put("render:outputs_sha256", 0, bundle_digest, output_digests, "")
            stale = [
                rel_repo(OUT_DIR / f)
                for f, exp_sha in output_digests.items()
                if not _check_text_file_sha(OUT_DIR / f, outputs[f], cache)
            ]
        cache.save()
        if compiled_manifest_text is not None and not _check_text_file_sha(MANIFEST_PATH, compiled_manifest_text, cache):
            stale.append(rel_repo(MANIFEST_PATH))
        if ship_text is not None and not _check_text_file_sha(ship_path, ship_text, cache):
            stale.append(rel_repo(ship_path))
        if stale:
            for s in stale:
                print(f"DRIFT: {s} is out of date. Run `python3 HearthAV/tools/gen_docs.py`.", file=sys.stderr)
            return 1
        if broken_links:
            for src, tgt in broken_links:
                print(f"BROKEN LINK: {src} -> {tgt}", file=sys.stderr)
            return 1
        print(f"OK: {out_count} generated docs up to date; {len(py_mods)} py modules, {len(rust_items)} rust members, {len(trust['units'])} systemd units classified; {checked_links} local markdown links verified (0 broken).")
        return 0

    outputs = cached_graph.build_all_outputs(
        manifest, py_mods, py_tests, py_doc_stats, rust_items, rs_doc_stats, trust, abi,
        mapping, research_refs, size_summary, sources, flows, shipments, dep_summary, cli,
        health, _render, python_graph, REPO_ROOT, OUT_DIR,
    )
    if cache.enabled:
        import hashlib

        bundle_digest = _render_bundle_digest(manifest, compiled_manifest_text, ship_text, cache)
        output_digests = {f: hashlib.sha256(content.encode("utf-8")).hexdigest() for f, content in outputs.items()}
        cache.put("render:outputs_sha256", 0, bundle_digest, output_digests, "")
    cache.save()

    if compiled_manifest_text is not None:
        MANIFEST_PATH.write_text(compiled_manifest_text, encoding="utf-8")
    if ship_text is not None:
        ship_path.write_text(ship_text, encoding="utf-8")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for fname, content in outputs.items():
        (OUT_DIR / fname).write_text(content, encoding="utf-8")
    if broken_links:
        for src, tgt in broken_links:
            print(f"BROKEN LINK: {src} -> {tgt}", file=sys.stderr)
        return 1
    print(f"Generated {len(outputs)} files in {rel_repo(OUT_DIR)}/ ({checked_links} local markdown links verified, 0 broken).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

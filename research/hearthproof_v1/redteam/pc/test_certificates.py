"""P-C synthetic inputs through the pinned JSON reader and strict evidence validator."""

import errno
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[3] / "HearthAV/tools/audit_lab"
DIGESTS = {
    HERE / "cases.json": "4f06c66a85feba22ac8439e6530b05e445fcdc05e40315cf5714915c70f36397",
    LAB / "schema.py": "c3da4de4d421cac040c7b29935f4e62b88503cb394ceea59b7ff81a64b7b75ce",
    LAB / "catalog.json": "b48ff81650abf5b1dbce487d8b1d9fd92dce5d3147d8cf0e0f364b3b7f889100",
}
for path, expected in DIGESTS.items():
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise RuntimeError("frozen P-C input changed: " + path.name)
sys.path.insert(0, str(LAB))
import schema

if Path(schema.__file__).resolve() != LAB / "schema.py":
    raise RuntimeError("unexpected schema module")
SUITE = schema.read_bounded_json(HERE / "cases.json")
CONTROLS = {c["id"]: c for c in SUITE["controls"]}
CATALOG = schema.load_catalog()
METRICS = {m["id"]: m for m in CATALOG["metrics"]}


def specimen(control, delta):
    """Materialize one isolated synthetic record. No external study data is supplied."""
    cert = {**SUITE["context"], **SUITE["templates"][control["template"]]}
    if "omit" in delta:
        del cert[delta["omit"]]
    cert.update(delta.get("change", {}))
    text = json.dumps(cert, sort_keys=True, separators=(",", ":"), allow_nan=False)
    token = '"differential_trials":1000000'
    form = delta.get("format", "ordinary")
    if form in {"nan_trials", "duplicate_trials"}:
        if text.count(token) != 1:
            raise ValueError("missing trial count in serialisation control")
        replacement = ('"differential_trials":NaN' if form == "nan_trials"
                       else token + ',"differential_trials":1')
        text = text.replace(token, replacement)
    return text, form, delta.get("u", control["u"])


def evidence(metric, cert, u):
    """Tag a single sentinel metric with catalog types, with no passing verdict."""
    definition = METRICS[metric]
    digest = hashlib.sha256(b"P-C, synthetic and inadmissible as study evidence").hexdigest()
    row = {
        "id": metric, "domain_id": definition["domain_id"], "is_veto": definition["is_veto"],
        "oracle_id": "synthetic_p_c", "oracle_trust_boundary": "kvm_automated_oracle",
        "falsifier_h0": "placeholder-only", "sample_size": 1, "epistemic_u": u,
        "value": 0, "ci_low": 0, "ci_high": 1, "target_pass": False, "veto_pass": False,
        "reproducibility_hash": digest, "formal_proof_attestation": cert,
    }
    return {"bundle_id": "synthetic-p-c", "reproducibility_hash": digest, "metrics": [row]}


def observe(control, delta):
    """Attribute rejections only to a specific parser error or the isolated A8 check."""
    text, form, u = specimen(control, delta)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        candidate = root / "fixture.json"
        candidate.write_text(text)
        if form == "symlink":
            link = root / "local-link.json"
            link.symlink_to(candidate.name)
            candidate = link
        try:
            cert = schema.read_bounded_json(candidate)
        except OSError as exc:
            if form == "symlink" and exc.errno == errno.ELOOP:
                return "reader:symlink"
            raise
        except ValueError as exc:
            if form == "nan_trials" and "Non-finite JSON constant rejected: NaN" in str(exc):
                return "reader:nonfinite"
            if form == "duplicate_trials" and "Duplicate JSON key: 'differential_trials'" in str(exc):
                return "reader:duplicate"
            raise
    bundle = evidence(control["metric"], cert, u)
    errors = schema.validate_evidence_bundle(bundle, CATALOG, strict_external=True)
    if not errors:
        return "no-schema-error"
    if len(errors) == 1 and "without valid external_study_attestation" in errors[0]:
        if "partial-external metric" in errors[0]:
            return "A8:partial"
        if "external-required metric" in errors[0]:
            return "A8:external"
    raise RuntimeError(errors)


class TestCertificateCorpus(unittest.TestCase):
    def test_independent_cases_and_controls(self):
        self.assertEqual(list(CONTROLS), [f"PC-C{i:02}" for i in range(1, 16)])
        self.assertEqual([c["id"] for c in SUITE["negative"]], [f"PC-{i:02}" for i in range(1, 21)])
        self.assertEqual({d["control"] for d in SUITE["negative"]}, set(CONTROLS))
        cases = {(c["metric"], *specimen(c, {})) for c in CONTROLS.values()}
        for delta in SUITE["negative"]:
            control = CONTROLS[delta["control"]]
            self.assertEqual(len(delta.keys() & {"u", "format", "change", "omit"}), 1)
            self.assertEqual(len(delta.get("change", {"one": None})), 1)
            cases.add((control["metric"], *specimen(control, delta)))
        self.assertEqual(len(cases), 35)

    def test_external_locks(self):
        locked = schema.EXTERNAL_REQUIRED_METRICS | set(schema.PARTIAL_EXTERNAL_MIN_U)
        covered = {CONTROLS[c["control"]]["metric"] for c in SUITE["negative"] if "u" in c}
        self.assertEqual(covered, locked)
        self.assertEqual(len(covered), 7)
        for c in CONTROLS.values():
            self.assertEqual(c["u"], 0.50 if c["metric"] in locked else 0.25)
            self.assertEqual(observe(c, {}), "no-schema-error", c["id"])

    def test_negative_baseline(self):
        # C0 measures what this specific schema understands. It has no H7 interpreter.
        expected = {
            "PC-01": "A8:partial", "PC-06": "A8:partial",
            **{f"PC-{i:02}": "A8:external" for i in (2, 3, 4, 5, 7)},
            "PC-12": "reader:symlink", "PC-13": "reader:nonfinite", "PC-19": "reader:duplicate",
        }
        for case in SUITE["negative"]:
            with self.subTest(case=case["id"]):
                result = observe(CONTROLS[case["control"]], case)
                self.assertEqual(result, expected.get(case["id"], "no-schema-error"))


if __name__ == "__main__":
    unittest.main()

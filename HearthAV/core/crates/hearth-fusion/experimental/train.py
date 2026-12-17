#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Opt-in offline CPU training on pre-reviewed categorical events."""
import argparse
import json
import math
import os
from pathlib import Path
import stat
import sys
import tempfile

HEADER = b"role,parent,verb,target,net,hour,idle,zone,logdt,lag1,lag2"
SIZES = (8, 8, 20, 13, 9, 9, 3, 2, 64, 21, 21)
LIMIT = 250_000
BATCH = 32


def read_rows(path, *, cases=False):
    header = HEADER + (b",case,node,positive" if cases else b"")
    sizes = SIZES + ((LIMIT, 128, 2) if cases else ())
    # No general CSV parsing, unpickling, model loading, or runtime downloads.
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or
                before.st_mode & 0o077 or before.st_size > 16 * 1024**2):
            raise ValueError("Expected a private, owner-only feature file up to 16 MiB.")
        if stream.readline(128) != header + b"\n":
            raise ValueError("Expected HearthAV feature format.")
        rows = []
        while line := stream.readline(64):
            parts = line.rstrip(b"\n").split(b",")
            if (len(rows) >= LIMIT or len(parts) != len(sizes) or not line.endswith(b"\n")
                    or any(not x.isdigit() or len(x) > 6 for x in parts)):
                raise ValueError("Malformed feature row or row limit exceeded.")
            row = tuple(map(int, parts))
            if any(v >= bound for v, bound in zip(row, sizes, strict=True)):
                raise ValueError("Categorical feature outside the supported range.")
            rows.append(row)
        if before.st_ctime_ns != os.fstat(fd).st_ctime_ns:
            raise ValueError("Input changed during reading.")
        if cases:
            if not rows or not any(row[-1] for row in rows):
                raise ValueError("The comparison needs labeled cases.")
            return rows
        if len(rows) < 2 * BATCH:
            raise ValueError("At least 64 reviewed observations are required.")
        return rows


def export(model, holdout, folder):
    import onnx
    import onnxruntime as ort
    from onnxruntime.quantization import quantize_dynamic, QuantType
    import torch

    full = folder / "teacher.onnx"
    quantized = folder / "experimental.int8.onnx"
    with torch.no_grad():
        model.eval()
        torch.onnx.export(model, holdout[:BATCH], str(full), dynamo=False, opset_version=17,
                          input_names=["features"], output_names=["error"],
                          dynamic_axes={"features": {0: "events"}, "error": {0: "events"}})
        quantize_dynamic(str(full), str(quantized), weight_type=QuantType.QInt8,
                         per_channel=True, op_types_to_quantize=["MatMul", "Gemm"])
        graph = onnx.load(str(quantized))
        onnx.checker.check_model(graph)
        if not any(node.op_type == "MatMulInteger" for node in graph.graph.node):
            raise ValueError("No quantized linear operations.")
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        session = ort.InferenceSession(str(quantized), sess_options=options,
                                       providers=["CPUExecutionProvider"])
        delta = error = 0.
        for rows in holdout.split(BATCH):
            reference = model(rows)
            predicted = torch.from_numpy(session.run(["error"], {"features": rows.numpy()})[0])
            if (reference.shape != predicted.shape or not torch.isfinite(predicted).all()
                    or not torch.isfinite(reference).all() or torch.any(predicted < 0)):
                raise ValueError("Non-finite prediction or incorrect shape.")
            delta += (reference - predicted).abs().sum().item()
            error += reference.sum().item()
        # Numerical smoke test only. Separate, labeled attribution review is mandatory.
        if delta > .1 * max(error, 1e-6):
            raise ValueError("Quantization changed the prediction error excessively.")
    return quantized, error / len(holdout), delta / len(holdout), session


def pairing(session, rows, split, cases, destination):
    """Pair two scorers on identical categorical rows, with a held-out calibration set."""
    import numpy as np
    if len(rows) - split < 100:
        raise ValueError("Comparison requires at least 500 reviewed benign observations.")
    with destination.open("x", encoding="ascii") as out:
        for row in rows[:split]:
            print("T", *row, file=out)
        for tag, samples in (("C", rows[split:]), ("E", cases)):
            for start in range(0, len(samples), BATCH):
                batch = samples[start:start+BATCH]
                inputs = np.asarray([r[:11] for r in batch], dtype=np.int64)
                errors = session.run(["error"], {"features": inputs})[0]
                for row, error in zip(batch, errors, strict=True):
                    if not math.isfinite(error) or error < 0:
                        raise ValueError("Invalid model output.")
                    print(tag, *row, float(error), file=out)


def run(rows, epochs, target, cases=None):
    import torch
    from model import Experiment

    torch.set_num_threads(2)
    torch.manual_seed(71)
    data = torch.tensor(rows, dtype=torch.long, device="cpu")
    split = len(rows) - max(BATCH, len(rows) // 5)
    train, holdout = data[:split], data[split:]
    model = Experiment().cpu()
    parameters = sum(p.numel() for p in model.parameters() if p.requires_grad)
    if not 2_000_000 <= parameters <= 8_000_000:
        raise ValueError("Candidate size outside experimental bounds.")
    optimizer = torch.optim.AdamW((p for p in model.parameters() if p.requires_grad), lr=.0003)
    for _ in range(epochs):
        # Even batches avoid a singleton covariance estimate and ensure
        # both scorers see every observation in the training partition.
        shuffled = train[torch.randperm(len(train))]
        for batch in shuffled.tensor_split(math.ceil(len(train) / BATCH)):
            optimizer.zero_grad(set_to_none=True)
            loss = model.loss(batch)
            if not math.isfinite(loss.item()):
                raise ValueError("Training diverged.")
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1., error_if_nonfinite=True)
            optimizer.step()
            model.update_teacher()

    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        quantized, error, delta, session = export(model, holdout, Path(tmp))
        if cases is not None:
            paired = Path(tmp) / "comparison"
            pairing(session, rows, split, cases, paired)
            paired.chmod(0o600)
            os.link(paired, target.with_name(target.name + ".comparison"))
        # Same filesystem, atomic and exclusive. Never replace an existing model.
        quantized.chmod(0o600)
        os.link(quantized, target)
        return dict(rows=len(data), trainable_parameters=parameters, holdout=len(holdout),
                    holdout_error=error, quantization_mean_absolute_delta=delta,
                    promoted=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--consent", action="store_true", required=True,
                        help="I have approval to train locally on this reviewed, benign trace.")
    parser.add_argument("features", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--cases", type=Path, help="Independent labeled node rows for offline comparison.")
    parser.add_argument("--epochs", type=int, choices=range(1, 11), default=1)
    args = parser.parse_args()
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        parser.error("Use an ordinary, unprivileged account.")
    if os.path.lexists(args.output):
        parser.error("Choose a new output path.")
    os.umask(0o077)
    os.environ["CUDA_VISIBLE_DEVICES"] = ""
    try:
        cases = read_rows(args.cases, cases=True) if args.cases else None
        summary = run(read_rows(args.features), args.epochs, args.output, cases)
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        sys.exit(f"Experiment failed. {exc}")
    print(json.dumps(summary, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()

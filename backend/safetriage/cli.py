"""Command-line interface.

    python -m safetriage bootstrap            # generate synthetic data + train (if no model yet)
    python -m safetriage train --force        # retrain from scratch
    python -m safetriage scan ./repo --alpha 0.02 --format table|json|sarif [--out file]
    python -m safetriage info                 # print model card summary
    python -m safetriage eval-benchmark --src BenchmarkPython/testcode --gt expectedresults-0.1.csv
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .config import get_settings


def _bundle(artifacts: Path):
    from .pipeline import load_bundle
    if not (artifacts / "model.joblib").exists():
        sys.exit(f"no model in {artifacts}; run `python -m safetriage bootstrap` first")
    return load_bundle(artifacts)


def cmd_bootstrap(args) -> int:
    from .training import bootstrap, summarize
    s = get_settings()
    card = bootstrap(Path(args.artifacts or s.artifacts_dir), Path(args.data or s.data_dir), s.scanners,
                     per_template=args.per_template or s.synth_per_template, seed=s.seed, force=args.force,
                     timeout=s.scan_timeout_s,
                     teacher_labels_path=Path(args.teacher_labels) if getattr(args, "teacher_labels", None) else None)
    if card:
        print(summarize(card))
    else:
        print("model already exists (use --force to retrain)")
    return 0


def cmd_scan(args) -> int:
    from .pipeline import triage_path
    from .sarif import to_sarif
    s = get_settings()
    bundle = _bundle(Path(args.artifacts or s.artifacts_dir))
    result = triage_path(Path(args.path), bundle, alpha=args.alpha, timeout=s.scan_timeout_s)
    data = result.to_dict()
    if args.format == "json":
        text = json.dumps(data, indent=2)
    elif args.format == "sarif":
        text = json.dumps(to_sarif(data["findings"], data["thresholds"], data["model_version"]), indent=2)
    else:
        rows = [f"{'VERDICT':<9} {'SCORE':>6}  {'TOOL':<8} {'RULE':<28} LOCATION"]
        for f in data["findings"]:
            sc = "-" if f["score"] is None else f"{f['score']:.3f}"
            rows.append(f"{f['verdict']:<9} {sc:>6}  {f['tool']:<8} {f['rule_id'][:28]:<28} {f['file']}:{f['line']}")
        c = data["counts"]
        th = data["thresholds"]
        rows.append("")
        rows.append(f"alpha={th['alpha']}  suppress>={th['suppress']}  review>={th['review']}  "
                    f"(calibrated on {th['n_tp']} real vulnerabilities)")
        rows.append(f"total={c['total']}  keep={c['keep']}  review={c['review']}  suppress={c['suppress']}  "
                    f"unmodeled={c['unmodeled']}  scanners={','.join(data['scanners'])}")
        text = "\n".join(rows)
    if args.out:
        Path(args.out).write_text(text)
        print(f"wrote {args.out}")
    else:
        print(text)
    if args.fail_on_keep and data["counts"]["keep"] > 0:
        return 1
    return 0


def cmd_info(args) -> int:
    from .training import summarize
    s = get_settings()
    card = json.loads((Path(args.artifacts or s.artifacts_dir) / "model_card.json").read_text())
    print(summarize(card))
    return 0


def cmd_eval_benchmark(args) -> int:
    """Score an external labelled benchmark (e.g. OWASP Benchmark for Python) with the current model."""
    import numpy as np

    from .conformal import crc_threshold, evaluate
    from .datagen import load_ground_truth
    from .training import ALPHAS, build_alert_dataset
    s = get_settings()
    bundle = _bundle(Path(args.artifacts or s.artifacts_dir))
    gt = load_ground_truth(Path(args.gt))
    unknown = sorted({v["category_raw"] for v in gt.values() if v["category"] is None})
    if unknown:
        print(f"note: benchmark categories without a SafeTriage mapping are skipped: {unknown}")
    records = build_alert_dataset(Path(args.src), gt, bundle.scanners, timeout=s.scan_timeout_s)
    records = [r for r in records if r["category"] in bundle.categories]
    if not records:
        print("no labelled alerts matched - check --src / --gt paths")
        return 1
    scores = bundle.model.score([r["texts"] for r in records])
    y_fp = np.array([r["label_fp"] for r in records]) == 1
    print(f"{len(records)} labelled alerts ({int(y_fp.sum())} FP / {int((~y_fp).sum())} TP)")
    print("alpha  [global calibration]  FP-removed  TP-suppressed")
    for a in ALPHAS:
        th = bundle.thresholds(a)
        m = evaluate(scores, y_fp, th.suppress)
        print(f"{a:<6} {'':<21} {m['fp_removed']:.3f}       {m['tp_suppressed']:.3f}")
    # Honest in-benchmark calibration: half the cases calibrate, half test.
    cases = np.array([r["case_id"] for r in records])
    uniq = np.unique(cases)
    rng = np.random.default_rng(0)
    pick = set(rng.choice(uniq, size=len(uniq) // 2, replace=False))
    mask = np.array([c in pick for c in cases])
    print("alpha  [benchmark-recalibrated, 50/50 split]  FP-removed  TP-suppressed")
    for a in ALPHAS:
        lam = crc_threshold(scores[mask & ~y_fp], a)
        m = evaluate(scores[~mask], y_fp[~mask], lam)
        print(f"{a:<6} {'':<38} {m['fp_removed']:.3f}       {m['tp_suppressed']:.3f}")
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="safetriage", description="Risk-bounded SAST alert triage")
    p.add_argument("--artifacts", help="artifacts directory (default: $ARTIFACTS_DIR or ./artifacts)")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("bootstrap", help="generate synthetic data and train if no model exists")
    b.add_argument("--data", help="data directory")
    b.add_argument("--per-template", type=int, default=0)
    b.add_argument("--force", action="store_true")
    b.set_defaults(func=cmd_bootstrap)

    t = sub.add_parser("train", help="(re)train from the synthetic corpus")
    t.add_argument("--data", help="data directory")
    t.add_argument("--per-template", type=int, default=0)
    t.add_argument("--force", action="store_true", default=True)
    t.add_argument("--teacher-labels", help="JSONL of teacher (LLM) labels for the train split (distillation)")
    t.set_defaults(func=cmd_bootstrap)

    sc = sub.add_parser("scan", help="scan and triage a directory")
    sc.add_argument("path")
    sc.add_argument("--alpha", type=float, default=get_settings().default_alpha)
    sc.add_argument("--format", choices=["table", "json", "sarif"], default="table")
    sc.add_argument("--out")
    sc.add_argument("--fail-on-keep", action="store_true", help="exit 1 if any alert is kept (for CI)")
    sc.set_defaults(func=cmd_scan)

    i = sub.add_parser("info", help="print the model card summary")
    i.set_defaults(func=cmd_info)

    e = sub.add_parser("eval-benchmark", help="evaluate on an external labelled benchmark")
    e.add_argument("--src", required=True, help="directory containing the benchmark test files")
    e.add_argument("--gt", required=True, help="expectedresults CSV")
    e.set_defaults(func=cmd_eval_benchmark)

    args = p.parse_args(argv)
    return int(args.func(args) or 0)

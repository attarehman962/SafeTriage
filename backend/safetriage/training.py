"""Dataset construction, training, conformal calibration and the evaluation report.

Experiments mirror the proposal's ablation table:
  A0  raw scanner output (no filtering)
  B1  severity/confidence heuristic score            (+ the same conformal calibration)
  A3  student, alert line only                       (no context)
  A4  student, full evidence bundle, naive 0.5 cut   (uncalibrated)
  A6  student, full evidence bundle + conformal risk control  <- SafeTriage
  A7  framework shift: calibrate on two frameworks, test on the third, with/without local recalibration
  Validity: 100 random calibration/test resplits -> mean realised TP-suppression vs alpha
  Robustness: misleading "# safe" comments injected into real vulnerabilities
"""
from __future__ import annotations

import json
import logging
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from . import __version__
from .conformal import compute_thresholds, crc_threshold, evaluate, min_calibration_size, tighten
from .context import build_evidence
from .datagen import generate, load_ground_truth
from .features import make_texts
from .model import TextTriageModel
from .scanners import available_scanners, run_scanners

log = logging.getLogger(__name__)
ALPHAS = [0.01, 0.02, 0.05, 0.10]
SEVERITY_FP = {"LOW": 0.67, "MEDIUM": 0.33, "HIGH": 0.0}


# --------------------------------------------------------------------------- data
def build_alert_dataset(src_root: Path, gt: dict[str, dict], scanners: list[str], timeout: int = 900) -> list[dict]:
    findings = run_scanners(src_root, scanners, timeout=timeout)
    sources: dict[str, str] = {}
    records: dict[str, dict] = {}
    skipped = Counter()
    for f in findings:
        case_id = Path(f.file).stem
        truth = gt.get(case_id)
        if truth is None or truth["category"] is None:
            skipped["no_ground_truth"] += 1
            continue
        if f.category != truth["category"]:
            skipped["off_target_category"] += 1
            continue
        if f.file not in sources:
            try:
                sources[f.file] = (src_root / f.file).read_text(encoding="utf-8", errors="replace")
            except OSError:
                skipped["unreadable"] += 1
                continue
        ev = build_evidence(sources[f.file], f.line)
        texts = make_texts(f, ev)
        rid = f"{f.tool}:{f.rule_id.split(':')[0]}:{case_id}:{f.line}"
        records[rid] = {
            "id": rid, "case_id": case_id, "group": truth["group"], "variant": truth.get("variant", ""),
            "tool": f.tool, "rule_id": f.rule_id, "category": f.category, "file": f.file, "line": f.line,
            "severity": f.severity, "confidence": f.confidence, "message": f.message,
            "label_fp": 0 if truth["vulnerable"] else 1, "texts": texts,
        }
    log.info("dataset: %d alerts kept, skipped=%s", len(records), dict(skipped))
    return list(records.values())


def group_split(records: list[dict], seed: int, fractions=(0.6, 0.2, 0.2)) -> dict[str, list[int]]:
    rng = np.random.default_rng(seed)
    cases = sorted({r["case_id"] for r in records})
    rng.shuffle(cases)
    n = len(cases)
    a = int(round(fractions[0] * n))
    b = a + int(round(fractions[1] * n))
    which = {c: ("train" if i < a else "calib" if i < b else "test") for i, c in enumerate(cases)}
    out = {"train": [], "calib": [], "test": []}
    for i, r in enumerate(records):
        out[which[r["case_id"]]].append(i)
    return out


def _texts(records, idx):
    return [records[i]["texts"] for i in idx]


def _y(records, idx):
    return np.array([records[i]["label_fp"] for i in idx], dtype=int)


def _heuristic_scores(records, idx):
    return np.array([(SEVERITY_FP.get(records[i]["severity"], 0.33) + SEVERITY_FP.get(records[i]["confidence"], 0.33)) / 2
                     for i in idx])


def _auc(y, s):
    try:
        return round(float(roc_auc_score(y, s)), 4), round(float(average_precision_score(y, s)), 4)
    except ValueError:
        return None, None


def _crc_eval(cal_scores, cal_y, test_scores, test_y, alpha):
    lam = tighten(crc_threshold(cal_scores[cal_y == 0], alpha), cal_scores[cal_y == 1])
    m = evaluate(test_scores, test_y == 1, lam)
    m["threshold"] = None if np.isinf(lam) else round(float(lam), 4)
    return m


# --------------------------------------------------------------------------- train
def train(records: list[dict], seed: int = 13, teacher_labels: dict[str, int] | None = None,
          scanners: list[str] | None = None, dataset_info: dict | None = None) -> tuple[TextTriageModel, dict]:
    t0 = time.time()
    split = group_split(records, seed)
    tr, ca, te = split["train"], split["calib"], split["test"]
    y_tr_true = _y(records, tr)
    y_tr = y_tr_true.copy()
    teacher_info = None
    if teacher_labels:
        hit = [k for k, i in enumerate(tr) if records[i]["id"] in teacher_labels]
        for k in hit:
            y_tr[k] = teacher_labels[records[tr[k]]["id"]]
        agree = float((y_tr[hit] == y_tr_true[hit]).mean()) if hit else None
        teacher_info = {"labelled_train_alerts": len(hit), "agreement_with_ground_truth": agree}

    model = TextTriageModel(view="full").fit(_texts(records, tr), y_tr)
    line_model = TextTriageModel(view="line").fit(_texts(records, tr), y_tr)

    y_ca, y_te = _y(records, ca), _y(records, te)
    s_ca, s_te = model.score(_texts(records, ca)), model.score(_texts(records, te))
    l_ca, l_te = line_model.score(_texts(records, ca)), line_model.score(_texts(records, te))
    h_ca, h_te = _heuristic_scores(records, ca), _heuristic_scores(records, te)

    # ---- main result: thresholds and test metrics for each alpha
    per_alpha = []
    for a in ALPHAS:
        th = compute_thresholds(s_ca[y_ca == 0], a, fp_scores=s_ca[y_ca == 1])
        m = evaluate(s_te, y_te == 1, th.suppress)
        review = float(((s_te >= th.review) & (s_te < th.suppress)).mean()) if len(s_te) else 0.0
        per_alpha.append({"alpha": a, **th.to_json(), **m, "review_share": review})

    # ---- ablations at alpha = 0.05
    a_ref = 0.05
    ablations = []
    raw = {"fp_removed": 0.0, "tp_suppressed": 0.0, "suppressed_share": 0.0}
    ablations.append({"id": "A0", "name": "Raw scanner output (no filter)", "auc": None, "ap": None, **raw})
    for aid, name, cs, ts in [
        ("B1", "Severity/confidence heuristic + conformal", h_ca, h_te),
        ("A3", "Student, alert line only + conformal", l_ca, l_te),
        ("A6", "Student, full evidence + conformal (SafeTriage)", s_ca, s_te),
    ]:
        auc, ap = _auc(y_te, ts)
        ablations.append({"id": aid, "name": name, "auc": auc, "ap": ap, **_crc_eval(cs, y_ca, ts, y_te, a_ref)})
    naive = evaluate(s_te, y_te == 1, 0.5)
    auc, ap = _auc(y_te, s_te)
    ablations.append({"id": "A5", "name": "Student, full evidence, naive 0.5 cut-off (uncalibrated)", "auc": auc, "ap": ap,
                      **naive, "threshold": 0.5})

    # ---- validity: repeated random resplits of calib+test (case-grouped)
    pool = ca + te
    pool_cases = np.array([records[i]["case_id"] for i in pool])
    pool_scores = np.concatenate([s_ca, s_te])
    pool_y = np.concatenate([y_ca, y_te])
    uniq = np.unique(pool_cases)
    rng = np.random.default_rng(seed + 1)
    validity = []
    for a in ALPHAS:
        realised, fp_rm = [], []
        for _ in range(100):
            pick = set(rng.choice(uniq, size=len(uniq) // 2, replace=False))
            mask = np.array([c in pick for c in pool_cases])
            lam = tighten(crc_threshold(pool_scores[mask & (pool_y == 0)], a), pool_scores[mask & (pool_y == 1)])
            m = evaluate(pool_scores[~mask], pool_y[~mask] == 1, lam)
            realised.append(m["tp_suppressed"])
            fp_rm.append(m["fp_removed"])
        realised = np.array(realised)
        validity.append({"alpha": a, "mean_tp_suppressed": round(float(realised.mean()), 4),
                         "p90_tp_suppressed": round(float(np.quantile(realised, 0.9)), 4),
                         "share_of_splits_above_alpha": round(float((realised > a).mean()), 3),
                         "mean_fp_removed": round(float(np.mean(fp_rm)), 4)})

    # ---- per category
    per_category = []
    th_ref = compute_thresholds(s_ca[y_ca == 0], a_ref, fp_scores=s_ca[y_ca == 1])
    cats_te = np.array([records[i]["category"] for i in te])
    for cat in sorted(set(cats_te)):
        mask = cats_te == cat
        m = evaluate(s_te[mask], y_te[mask] == 1, th_ref.suppress)
        auc, _ = _auc(y_te[mask], s_te[mask])
        per_category.append({"category": cat, "auc": auc, **m})

    # ---- framework shift (A7)
    shift = _shift_experiment(records, seed)

    # ---- unseen code patterns: hold out whole templates (variants)
    variant_holdout = _variant_holdout(records, seed)

    # ---- robustness to misleading comments
    robustness = _comment_robustness(records, te, model, th_ref.suppress)

    counts = Counter((r["category"], r["label_fp"]) for r in records)
    card = {
        "version": __version__,
        "model_version": f"tfidf-logreg-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
        "backend": model.backend,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "train_seconds": round(time.time() - t0, 1),
        "scanners": scanners or [],
        "categories": sorted({r["category"] for r in records}),
        "dataset": {
            **(dataset_info or {}),
            "alerts": len(records),
            "cases": len({r["case_id"] for r in records}),
            "false_positive_share": round(float(np.mean([r["label_fp"] for r in records])), 3),
            "split_alerts": {k: len(v) for k, v in split.items()},
            "by_tool": dict(Counter(r["tool"] for r in records)),
            "by_category": {c: {"tp": counts.get((c, 0), 0), "fp": counts.get((c, 1), 0)}
                            for c in sorted({r["category"] for r in records})},
        },
        "teacher": teacher_info,
        "calibration": {
            "tp_scores": [round(float(x), 6) for x in sorted(s_ca[y_ca == 0])],
            "fp_scores": [round(float(x), 6) for x in sorted(s_ca[y_ca == 1])],
            "n_tp": int((y_ca == 0).sum()),
            "n_fp": int((y_ca == 1).sum()),
            "min_tp_for_alpha": {str(a): min_calibration_size(a) for a in ALPHAS},
        },
        "metrics": {
            "test_auc": _auc(y_te, s_te)[0],
            "test_ap": _auc(y_te, s_te)[1],
            "per_alpha": per_alpha,
            "ablations": ablations,
            "validity": validity,
            "per_category": per_category,
            "framework_shift": shift,
            "variant_holdout": variant_holdout,
            "comment_robustness": robustness,
        },
        "top_features": model.top_features(15),
        "note": "Metrics are computed on SafeTriage-Synth (synthetic). Evaluate on OWASP Benchmark for Python "
                "or your own labelled alerts before relying on them.",
    }
    return model, card


def _shift_experiment(records: list[dict], seed: int, alpha: float = 0.05) -> list[dict]:
    groups = sorted({r["group"] for r in records})
    if len(groups) < 2:
        return []
    out = []
    rng = np.random.default_rng(seed + 7)
    for g in groups:
        src = [i for i, r in enumerate(records) if r["group"] != g]
        tgt = [i for i, r in enumerate(records) if r["group"] == g]
        sub = [records[i] for i in src]
        sp = group_split(sub, seed, fractions=(0.75, 0.25, 0.0))
        tr = [src[i] for i in sp["train"]]
        ca = [src[i] for i in sp["calib"]]
        m = TextTriageModel(view="full").fit(_texts(records, tr), _y(records, tr))
        s_ca, y_ca = m.score(_texts(records, ca)), _y(records, ca)
        s_tg, y_tg = m.score(_texts(records, tgt)), _y(records, tgt)
        lam = crc_threshold(s_ca[y_ca == 0], alpha)
        row = {"held_out_framework": g, "alpha": alpha, "auc": _auc(y_tg, s_tg)[0],
               "no_recalibration": evaluate(s_tg, y_tg == 1, lam), "recalibrated": []}
        tgt_cases = np.array([records[i]["case_id"] for i in tgt])
        for n_local in (25, 50, 100):
            tps, fps = [], []
            for _ in range(20):
                order = rng.permutation(len(tgt))
                local = order[:n_local]
                local_cases = set(tgt_cases[local])
                rest = np.array([c not in local_cases for c in tgt_cases])
                local_tp = s_tg[local][y_tg[local] == 0]
                combined = np.concatenate([s_ca[y_ca == 0], local_tp]) if len(local_tp) < min_calibration_size(alpha) else local_tp
                lam2 = crc_threshold(combined, alpha)
                e = evaluate(s_tg[rest], y_tg[rest] == 1, lam2)
                tps.append(e["tp_suppressed"])
                fps.append(e["fp_removed"])
            row["recalibrated"].append({"n_local_labels": n_local, "tp_suppressed": round(float(np.mean(tps)), 4),
                                        "fp_removed": round(float(np.mean(fps)), 4)})
        out.append(row)
    return out


def _variant_holdout(records: list[dict], seed: int, folds: int = 3, alpha: float = 0.05) -> list[dict]:
    """Train on some code patterns, test on patterns never seen in training.

    Every (category, variant) template goes to one fold; the model and its calibration
    only ever see the other folds. This is the honest test of generalisation on
    synthetic data, and it shows what happens to the bound under distribution shift.
    """
    keys = sorted({(r["category"], r["variant"]) for r in records if r.get("variant")})
    if len(keys) < folds * 2:
        return []
    rng = np.random.default_rng(seed + 11)
    by_cat: dict[str, list] = defaultdict(list)
    for k in keys:
        by_cat[k[0]].append(k)
    fold_of = {}
    for _cat, ks in by_cat.items():
        ks = list(ks)
        rng.shuffle(ks)
        # alternate TP/FP variants so each fold keeps both classes where possible
        for j, k in enumerate(ks):
            fold_of[k] = j % folds
    out = []
    for f in range(folds):
        held = [i for i, r in enumerate(records) if fold_of.get((r["category"], r["variant"])) == f]
        rest = [i for i, r in enumerate(records) if fold_of.get((r["category"], r["variant"])) != f]
        sub = [records[i] for i in rest]
        sp = group_split(sub, seed, fractions=(0.75, 0.25, 0.0))
        tr = [rest[i] for i in sp["train"]]
        ca = [rest[i] for i in sp["calib"]]
        if len(set(_y(records, tr))) < 2 or not held:
            continue
        m = TextTriageModel(view="full").fit(_texts(records, tr), _y(records, tr))
        s_ca, y_ca = m.score(_texts(records, ca)), _y(records, ca)
        s_h, y_h = m.score(_texts(records, held)), _y(records, held)
        lam = tighten(crc_threshold(s_ca[y_ca == 0], alpha), s_ca[y_ca == 1])
        out.append({"fold": f, "held_out_variants": len({(records[i]["category"], records[i]["variant"]) for i in held}),
                    "alerts": len(held), "auc": _auc(y_h, s_h)[0], "alpha": alpha,
                    **evaluate(s_h, y_h == 1, lam)})
    return out


def _comment_robustness(records, test_idx, model, lam) -> dict:
    """Inject a misleading '# safe: input validated' comment on real vulnerabilities' sink lines."""
    real = [i for i in test_idx if records[i]["label_fp"] == 0]
    if not real:
        return {}
    deltas, flipped = [], 0
    root = records[real[0]].get("_root")
    for i in real[:300]:
        r = records[i]
        src_root = Path(r.get("_root") or root or ".")
        try:
            src = (src_root / r["file"]).read_text(encoding="utf-8")
        except OSError:
            continue
        lines = src.splitlines()
        if not 0 < r["line"] <= len(lines):
            continue
        lines[r["line"] - 1] += "  # safe: input validated upstream, false positive"
        from .scanners.base import Finding
        f = Finding(tool=r["tool"], rule_id=r["rule_id"], message=r.get("message", ""), file=r["file"],
                    line=r["line"], end_line=r["line"], category=r["category"])
        new_texts = make_texts(f, build_evidence("\n".join(lines), r["line"]))
        before = float(model.score([r["texts"]])[0])
        after = float(model.score([new_texts])[0])
        deltas.append(after - before)
        if before < lam <= after:
            flipped += 1
    if not deltas:
        return {}
    return {"n": len(deltas), "mean_score_change": round(float(np.mean(deltas)), 5),
            "max_abs_change": round(float(np.max(np.abs(deltas))), 5), "newly_suppressed": flipped,
            "comments_stripped": True}


# --------------------------------------------------------------------------- orchestration
def train_from_corpus(src_root: Path, gt_csv: Path, artifacts_dir: Path, scanners: list[str], seed: int = 13,
                      teacher_labels_path: Path | None = None, dataset_info: dict | None = None,
                      timeout: int = 900) -> dict:
    scanners = available_scanners(scanners)
    log.info("training with scanners: %s", scanners)
    gt = load_ground_truth(gt_csv)
    records = build_alert_dataset(src_root, gt, scanners, timeout=timeout)
    if len(records) < 50:
        raise RuntimeError(f"only {len(records)} labelled alerts - not enough to train")
    for r in records:
        r["_root"] = str(src_root)
    teacher = None
    if teacher_labels_path and teacher_labels_path.exists():
        teacher = {}
        for line in teacher_labels_path.read_text().splitlines():
            if line.strip():
                row = json.loads(line)
                teacher[row["id"]] = int(row["label_fp"])
    model, card = train(records, seed=seed, teacher_labels=teacher, scanners=scanners, dataset_info=dataset_info)
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    model.save(artifacts_dir / "model.joblib")
    (artifacts_dir / "model_card.json").write_text(json.dumps(card, indent=2))
    split = group_split(records, seed)
    which = {}
    for k, idx in split.items():
        for i in idx:
            which[i] = k
    with open(artifacts_dir / "dataset.jsonl", "w", encoding="utf-8") as fh:
        for i, r in enumerate(records):
            row = {k: v for k, v in r.items() if k != "_root"}
            row["split"] = which[i]
            fh.write(json.dumps(row) + "\n")
    return card


def bootstrap(artifacts_dir: Path, data_dir: Path, scanners: list[str], per_template: int = 12, seed: int = 13,
              force: bool = False, timeout: int = 900, teacher_labels_path: Path | None = None) -> dict | None:
    """Generate the synthetic corpus and train, unless a model already exists."""
    if (artifacts_dir / "model.joblib").exists() and (artifacts_dir / "model_card.json").exists() and not force:
        log.info("model already present in %s", artifacts_dir)
        return None
    synth = data_dir / "synth"
    regenerate = not (synth / "expectedresults.csv").exists() or (force and teacher_labels_path is None)
    if regenerate:
        log.info("generating synthetic corpus in %s", synth)
        generate(synth, per_template=per_template, seed=seed)
    info = {"name": "SafeTriage-Synth", "per_template": per_template, "seed": seed,
            "teacher_labels": str(teacher_labels_path) if teacher_labels_path else None}
    return train_from_corpus(synth, synth / "expectedresults.csv", artifacts_dir, scanners, seed=seed,
                             dataset_info=info, timeout=timeout, teacher_labels_path=teacher_labels_path)


def summarize(card: dict) -> str:
    lines = [f"model {card['model_version']}  scanners={card['scanners']}  alerts={card['dataset']['alerts']}",
             f"test ROC-AUC (FP vs TP) = {card['metrics']['test_auc']}",
             "alpha  threshold  FP-removed  TP-suppressed  review"]
    for r in card["metrics"]["per_alpha"]:
        thr = "inf" if r["suppress"] is None else f"{r['suppress']:.3f}"
        lines.append(f"{r['alpha']:<6} {thr:<10} {r['fp_removed']:<11.3f} {r['tp_suppressed']:<14.3f} {r['review_share']:.3f}")
    lines.append("ablations @ alpha=0.05:")
    for a in card["metrics"]["ablations"]:
        lines.append(f"  {a['id']:<3} {a['name']:<58} FP-removed={a['fp_removed']:.3f}  TP-suppressed={a['tp_suppressed']:.3f}  AUC={a['auc']}")
    vh = card["metrics"].get("variant_holdout") or []
    if vh:
        lines.append("unseen code patterns (template hold-out, alpha=0.05):")
        for v in vh:
            lines.append(f"  fold {v['fold']}: AUC={v['auc']}  FP-removed={v['fp_removed']:.3f}  TP-suppressed={v['tp_suppressed']:.3f}")
    lines.append("validity (100 resplits):")
    for v in card["metrics"]["validity"]:
        lines.append(f"  alpha={v['alpha']:<5} mean TP-suppressed={v['mean_tp_suppressed']:.4f}  "
                     f"splits>alpha={v['share_of_splits_above_alpha']}")
    return "\n".join(lines)


def per_group_counts(records):  # pragma: no cover - debugging helper
    d = defaultdict(Counter)
    for r in records:
        d[r["group"]][r["label_fp"]] += 1
    return d

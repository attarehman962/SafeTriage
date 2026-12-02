"""OPTIONAL: fine-tune a pretrained code encoder (BERT-style) as the triage student.

Requires the ML extras (torch + transformers):  pip install -r requirements-ml.txt
Uses the train/calib/test split already stored in artifacts/dataset.jsonl so results are
directly comparable with the TF-IDF model, and writes:

    artifacts/transformer/            (Hugging Face model + tokenizer)
    artifacts/transformer_card.json   (calibration scores + test metrics, same schema)

Serve it with MODEL_BACKEND=transformer. A GPU (e.g. free Colab/Kaggle T4) is strongly
recommended; on CPU, use --max-train 800 --epochs 1 for a smoke test.

    python ml/train_transformer.py --model microsoft/codebert-base --epochs 3
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    import numpy as np
    import torch
    from torch.utils.data import DataLoader
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, get_linear_schedule_with_warmup

    from safetriage.conformal import compute_thresholds, evaluate

    p = argparse.ArgumentParser()
    p.add_argument("--artifacts", default="./artifacts")
    p.add_argument("--model", default="microsoft/codebert-base")
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--batch-size", type=int, default=16)
    p.add_argument("--lr", type=float, default=2e-5)
    p.add_argument("--max-length", type=int, default=512)
    p.add_argument("--max-train", type=int, default=0)
    args = p.parse_args()

    art = Path(args.artifacts)
    rows = [json.loads(l) for l in (art / "dataset.jsonl").read_text().splitlines() if l.strip()]
    split = {k: [r for r in rows if r["split"] == k] for k in ("train", "calib", "test")}
    if args.max_train:
        split["train"] = split["train"][: args.max_train]
    device = "cuda" if torch.cuda.is_available() else "cpu"
    tok = AutoTokenizer.from_pretrained(args.model)
    net = AutoModelForSequenceClassification.from_pretrained(args.model, num_labels=2).to(device)

    def collate(batch):
        enc = tok([r["texts"]["full"] for r in batch], truncation=True, max_length=args.max_length,
                  padding=True, return_tensors="pt")
        enc["labels"] = torch.tensor([r["label_fp"] for r in batch])
        return enc

    loader = DataLoader(split["train"], batch_size=args.batch_size, shuffle=True, collate_fn=collate)
    opt = torch.optim.AdamW(net.parameters(), lr=args.lr, weight_decay=0.01)
    steps = len(loader) * args.epochs
    sched = get_linear_schedule_with_warmup(opt, int(0.06 * steps), steps)
    net.train()
    for epoch in range(args.epochs):
        total = 0.0
        for batch in loader:
            batch = {k: v.to(device) for k, v in batch.items()}
            loss = net(**batch).loss
            loss.backward()
            torch.nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            opt.step()
            sched.step()
            opt.zero_grad()
            total += float(loss)
        print(f"epoch {epoch + 1}: loss {total / max(1, len(loader)):.4f}")

    net.eval()

    def score(items):
        out = []
        with torch.no_grad():
            for i in range(0, len(items), 32):
                enc = tok([r["texts"]["full"] for r in items[i:i + 32]], truncation=True,
                          max_length=args.max_length, padding=True, return_tensors="pt").to(device)
                out.extend(torch.softmax(net(**enc).logits, -1)[:, 1].cpu().tolist())
        return np.array(out)

    s_ca, s_te = score(split["calib"]), score(split["test"])
    y_ca = np.array([r["label_fp"] for r in split["calib"]])
    y_te = np.array([r["label_fp"] for r in split["test"]])
    per_alpha = []
    for a in (0.01, 0.02, 0.05, 0.10):
        th = compute_thresholds(s_ca[y_ca == 0], a, fp_scores=s_ca[y_ca == 1])
        per_alpha.append({"alpha": a, **th.to_json(), **evaluate(s_te, y_te == 1, th.suppress), "review_share": 0.0})
    out_dir = art / "transformer"
    net.save_pretrained(out_dir)
    tok.save_pretrained(out_dir)
    base = json.loads((art / "model_card.json").read_text())
    from sklearn.metrics import roc_auc_score
    card = {
        **{k: base[k] for k in ("version", "scanners", "categories", "dataset")},
        "model_version": f"transformer-{Path(args.model).name}",
        "backend": "transformer",
        "base_model": args.model,
        "calibration": {"tp_scores": sorted(map(float, s_ca[y_ca == 0])), "fp_scores": sorted(map(float, s_ca[y_ca == 1])),
                        "n_tp": int((y_ca == 0).sum()), "n_fp": int((y_ca == 1).sum())},
        "metrics": {"test_auc": float(roc_auc_score(y_te, s_te)), "per_alpha": per_alpha},
    }
    (art / "transformer_card.json").write_text(json.dumps(card, indent=2))
    print(json.dumps(card["metrics"], indent=2))
    print(f"saved to {out_dir}; serve with MODEL_BACKEND=transformer")
    return 0


if __name__ == "__main__":
    sys.exit(main())

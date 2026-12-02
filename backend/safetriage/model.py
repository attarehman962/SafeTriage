"""The student triage model: TF-IDF over code tokens + char n-grams -> logistic regression.

Score = P(alert is a false positive). Higher score -> safer to suppress.

An optional fine-tuned transformer student (see ml/train_transformer.py) can be
plugged in with MODEL_BACKEND=transformer; it exposes the same `score()` interface.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from .context import Evidence, strip_line_comment
from .features import code_tokens, explanation_lines

log = logging.getLogger(__name__)


def _word_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(tokenizer=code_tokens, lowercase=False, token_pattern=None,
                           ngram_range=(1, 2), min_df=2, max_features=150_000, sublinear_tf=True)


def _char_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2,
                           max_features=100_000, sublinear_tf=True)


@dataclass
class TextTriageModel:
    view: str = "full"  # which text view feeds the word vectorizer: "full" or "line"
    use_char: bool = True
    C: float = 4.0
    word: TfidfVectorizer = field(default_factory=_word_vectorizer)
    char: TfidfVectorizer | None = None
    clf: LogisticRegression | None = None
    backend: str = "tfidf-logreg"

    def _matrix(self, texts: list[dict], fit: bool = False):
        words = [t[self.view] for t in texts]
        focus = [t["focus"] if self.view == "full" else t["line"] for t in texts]
        if fit:
            xw = self.word.fit_transform(words)
            if self.use_char:
                self.char = _char_vectorizer()
                xc = self.char.fit_transform(focus)
                return hstack([xw, xc]).tocsr()
            return xw
        xw = self.word.transform(words)
        if self.use_char and self.char is not None:
            return hstack([xw, self.char.transform(focus)]).tocsr()
        return xw

    def fit(self, texts: list[dict], y_fp: np.ndarray, sample_weight=None) -> "TextTriageModel":
        x = self._matrix(texts, fit=True)
        self.clf = LogisticRegression(C=self.C, class_weight="balanced", max_iter=3000, solver="liblinear")
        self.clf.fit(x, np.asarray(y_fp, dtype=int), sample_weight=sample_weight)
        return self

    def score(self, texts: list[dict]) -> np.ndarray:
        if not texts:
            return np.zeros(0)
        assert self.clf is not None, "model not fitted"
        return self.clf.predict_proba(self._matrix(texts))[:, 1]

    # ------------------------------------------------------------------ explain
    def explain(self, ev: Evidence, top_k: int = 4) -> list[dict]:
        """Per-line contribution: score each evidence line in isolation with the word model.

        Positive weight -> the line pushes towards "false positive" (e.g. a sanitiser),
        negative -> towards "real vulnerability".
        """
        if self.clf is None:
            return []
        units = explanation_lines(ev)
        if not units:
            return []
        n_word = len(self.word.vocabulary_)
        coef = self.clf.coef_[0][:n_word]
        xs = self.word.transform([strip_line_comment(u[2]) for u in units])
        contrib = xs @ coef
        contrib = np.asarray(contrib).ravel()
        order = np.argsort(-np.abs(contrib))
        out = []
        for i in order[:top_k]:
            if abs(contrib[i]) < 1e-6:
                continue
            no, kind, text = units[i]
            out.append({"line": int(no), "kind": kind, "text": text[:200], "weight": round(float(contrib[i]), 4),
                        "direction": "false_positive" if contrib[i] > 0 else "real_vulnerability"})
        return out

    def top_features(self, k: int = 25) -> dict:
        if self.clf is None:
            return {}
        names = list(self.word.get_feature_names_out())
        coef = self.clf.coef_[0][:len(names)]
        order = np.argsort(coef)
        return {
            "real_vulnerability": [[names[i], round(float(coef[i]), 3)] for i in order[:k]],
            "false_positive": [[names[i], round(float(coef[i]), 3)] for i in order[::-1][:k]],
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)

    @staticmethod
    def load(path: Path) -> "TextTriageModel":
        return joblib.load(path)


class TransformerTriageModel:  # pragma: no cover - optional, needs torch + transformers
    """Fine-tuned sequence classifier produced by ml/train_transformer.py."""

    backend = "transformer"

    def __init__(self, path: Path, max_length: int = 512):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(path)
        self.net = AutoModelForSequenceClassification.from_pretrained(path).eval()
        self.max_length = max_length

    def score(self, texts: list[dict]) -> np.ndarray:
        out = []
        with self.torch.no_grad():
            for i in range(0, len(texts), 16):
                batch = [t["full"] for t in texts[i:i + 16]]
                enc = self.tok(batch, truncation=True, max_length=self.max_length, padding=True, return_tensors="pt")
                probs = self.torch.softmax(self.net(**enc).logits, dim=-1)[:, 1]
                out.extend(probs.tolist())
        return np.asarray(out)

    def explain(self, ev: Evidence, top_k: int = 4) -> list[dict]:
        return []


def load_model(artifacts_dir: Path):
    backend = os.environ.get("MODEL_BACKEND", "tfidf")
    if backend == "transformer":
        tdir = artifacts_dir / "transformer"
        if tdir.exists():
            try:
                return TransformerTriageModel(tdir)
            except Exception as exc:  # noqa: BLE001
                log.warning("could not load transformer model (%s); falling back to tf-idf", exc)
    return TextTriageModel.load(artifacts_dir / "model.joblib")

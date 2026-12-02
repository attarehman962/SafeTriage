"""SARIF 2.1.0 export. Suppressed alerts are kept and marked with a `suppressions` entry."""
from __future__ import annotations

from . import __version__
from .scanners.rules_map import category_label

LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def to_sarif(findings: list[dict], thresholds: dict | None = None, model_version: str = "") -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f"{f['tool']}/{f['rule_id'].split(':')[0]}"
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f["rule_id"],
                "shortDescription": {"text": (f.get("message") or rid)[:120]},
                "properties": {"category": f.get("category"), "cwe": f.get("cwe"),
                               "tags": ["security", category_label(f.get("category"))]},
            }
        res = {
            "ruleId": rid,
            "level": LEVEL.get(f.get("severity", "MEDIUM"), "warning"),
            "message": {"text": f.get("message") or rid},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": int(f["line"]), "endLine": int(f.get("end_line") or f["line"])},
            }}],
            "properties": {"safetriage": {"verdict": f.get("verdict"), "score": f.get("score"),
                                          "modeled": f.get("modeled"), "category": f.get("category")}},
        }
        if f.get("verdict") == "suppress":
            alpha = (thresholds or {}).get("alpha")
            res["suppressions"] = [{
                "kind": "external",
                "status": "accepted",
                "justification": f"SafeTriage: predicted false positive (score={f.get('score')}, "
                                 f"risk bound alpha={alpha})",
            }]
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SafeTriage", "version": __version__,
                                "informationUri": "https://github.com/", "rules": list(rules.values())}},
            "results": results,
            "properties": {"thresholds": thresholds or {}, "model_version": model_version},
        }],
    }

"use client";

import { useEffect, useState } from "react";
import RiskChart from "@/components/RiskChart";
import { api, num, pct, when } from "@/lib/api";
import type { ModelCard } from "@/lib/types";

export default function ModelPage() {
  const [card, setCard] = useState<ModelCard | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    api.model().then(setCard).catch((e: Error) => setErr(e.message));
  }, []);

  const retrain = async () => {
    if (!window.confirm("Regenerate the synthetic benchmark and retrain the model? Existing scans keep their verdicts.")) return;
    try {
      await api.retrain();
      setMsg("Retraining started. The status banner shows progress; reload this page when it disappears.");
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  if (err) return <div className="banner warn">{err}</div>;
  if (!card) return <p className="muted"><span className="spinner" /> Loading model card…</p>;

  const m = card.metrics;
  const labels = card.category_labels || {};

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Model card</h1>
          <p className="muted small mono">{card.model_version} · {card.backend} · trained {when(card.created_at)} · scanners: {card.scanners.join(", ")}</p>
        </div>
        <button className="btn" onClick={retrain}>Retrain</button>
      </div>
      {msg && <div className="banner info">{msg}</div>}
      {card.note && <div className="banner warn">{card.note}</div>}

      <div className="grid">
        <div className="stat"><div className="label">Labelled alerts</div><div className="value">{card.dataset.alerts}</div><div className="hint">{card.dataset.cases} test cases · {card.dataset.name ?? "corpus"}</div></div>
        <div className="stat"><div className="label">False-positive share</div><div className="value">{pct(card.dataset.false_positive_share, 0)}</div><div className="hint">of scanner alerts</div></div>
        <div className="stat"><div className="label">Test ROC-AUC</div><div className="value">{m.test_auc ?? "—"}</div><div className="hint">same code patterns as training</div></div>
        <div className="stat"><div className="label">Calibration set</div><div className="value">{card.calibration.n_tp}</div><div className="hint">real vulnerabilities · {card.calibration.n_fp} FPs</div></div>
      </div>

      <h2>Risk dial: what each α buys you (held-out test split)</h2>
      <div className="two">
        <div className="panel"><RiskChart rows={m.per_alpha} /></div>
        <div className="panel table-wrap">
          <table>
            <thead><tr><th className="num">α</th><th className="num">threshold</th><th className="num">FP removed</th><th className="num">real hidden</th><th className="num">review</th></tr></thead>
            <tbody>
              {m.per_alpha.map((r) => (
                <tr key={r.alpha}>
                  <td className="num">{r.alpha}</td>
                  <td className="num mono">{num(r.suppress)}</td>
                  <td className="num">{pct(r.fp_removed)}</td>
                  <td className="num">{pct(r.tp_suppressed, 2)}</td>
                  <td className="num">{pct(r.review_share)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="note">“Real hidden” should stay at or below α on average. One test split can land above α by chance; the validity table below averages 100 resplits.</p>
        </div>
      </div>

      {m.ablations && (
        <>
          <h2>Ablations @ α = 0.05</h2>
          <div className="panel table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Configuration</th><th className="num">ROC-AUC</th><th className="num">FP removed</th><th className="num">real hidden</th></tr></thead>
              <tbody>
                {m.ablations.map((a) => (
                  <tr key={a.id} className={a.id === "A6" ? "highlight" : ""}>
                    <td className="mono">{a.id}</td><td>{a.name}</td>
                    <td className="num">{a.auc ?? "—"}</td><td className="num">{pct(a.fp_removed)}</td><td className="num">{pct(a.tp_suppressed, 2)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="note">Every scorer gets the same conformal calibration, so the comparison is "false positives removed at the same guaranteed risk". The naive 0.5 cut-off (A5) carries no guarantee.</p>
          </div>
        </>
      )}

      <div className="two">
        {m.validity && (
          <div>
            <h2>Guarantee check (100 random resplits)</h2>
            <div className="panel table-wrap">
              <table>
                <thead><tr><th className="num">α</th><th className="num">mean real hidden</th><th className="num">90th pct</th><th className="num">mean FP removed</th></tr></thead>
                <tbody>
                  {m.validity.map((v) => (
                    <tr key={v.alpha}>
                      <td className="num">{v.alpha}</td>
                      <td className="num" style={{ color: v.mean_tp_suppressed <= v.alpha ? "var(--suppress)" : "var(--keep)" }}>{pct(v.mean_tp_suppressed, 2)}</td>
                      <td className="num">{pct(v.p90_tp_suppressed, 2)}</td>
                      <td className="num">{pct(v.mean_fp_removed)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="note">Conformal risk control bounds the <em>expected</em> rate. Green means the mean stays within α.</p>
            </div>
          </div>
        )}
        {m.framework_shift && m.framework_shift.length > 0 && (
          <div>
            <h2>New codebase (framework hold-out)</h2>
            <div className="panel table-wrap">
              <table>
                <thead><tr><th>held out</th><th className="num">AUC</th><th className="num">no recal.</th><th className="num">+25</th><th className="num">+50</th><th className="num">+100 labels</th></tr></thead>
                <tbody>
                  {m.framework_shift.map((s) => (
                    <tr key={s.held_out_framework}>
                      <td>{s.held_out_framework}</td>
                      <td className="num">{s.auc ?? "—"}</td>
                      <td className="num">{pct(s.no_recalibration.tp_suppressed, 1)}</td>
                      {s.recalibrated.map((r) => <td key={r.n_local_labels} className="num">{pct(r.tp_suppressed, 1)}</td>)}
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="note">Share of real vulnerabilities hidden at α = 0.05 on a framework never seen in training. Ranking stays good (AUC), but the global threshold can break the budget; a few dozen local labels restore it. This is why per-repository recalibration exists.</p>
            </div>
          </div>
        )}
      </div>

      {m.variant_holdout && m.variant_holdout.length > 0 && (
        <>
          <h2>Unseen code patterns (template hold-out)</h2>
          <div className="panel table-wrap">
            <table>
              <thead><tr><th>fold</th><th className="num">held-out patterns</th><th className="num">alerts</th><th className="num">AUC</th><th className="num">FP removed</th><th className="num">real hidden</th></tr></thead>
              <tbody>
                {m.variant_holdout.map((v) => (
                  <tr key={v.fold}>
                    <td>{v.fold}</td><td className="num">{v.held_out_variants}</td><td className="num">{v.alerts}</td>
                    <td className="num">{v.auc ?? "—"}</td><td className="num">{pct(v.fp_removed)}</td><td className="num">{pct(v.tp_suppressed, 1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="note">The hardest, most honest test: sanitisation patterns never seen in training. A bag-of-n-grams student does not generalise well here. That is the gap the optional LLM teacher (distillation) and transformer student are meant to close.</p>
          </div>
        </>
      )}

      {m.per_category && (
        <>
          <h2>Per category @ α = 0.05</h2>
          <div className="panel table-wrap">
            <table>
              <thead><tr><th>Category</th><th className="num">train TP / FP</th><th className="num">AUC</th><th className="num">FP removed</th><th className="num">real hidden</th></tr></thead>
              <tbody>
                {m.per_category.map((r) => {
                  const d = card.dataset.by_category[r.category];
                  return (
                    <tr key={r.category}>
                      <td>{labels[r.category] ?? r.category}</td>
                      <td className="num">{d ? `${d.tp} / ${d.fp}` : "—"}</td>
                      <td className="num">{r.auc ?? "—"}</td>
                      <td className="num">{pct(r.fp_removed)}</td>
                      <td className="num">{pct(r.tp_suppressed, 1)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}

      <div className="two">
        {m.comment_robustness && (
          <div>
            <h2>Prompt-injection robustness</h2>
            <div className="panel">
              <p>
                A misleading <code># safe: input validated upstream, false positive</code> comment was added to{" "}
                {m.comment_robustness.n} real vulnerabilities. Largest score change: <b>{m.comment_robustness.max_abs_change}</b>;
                newly suppressed: <b>{m.comment_robustness.newly_suppressed}</b>.
              </p>
              <p className="note">Comments are stripped before scoring, so they cannot steer the verdict.</p>
            </div>
          </div>
        )}
        {card.top_features && (
          <div>
            <h2>Most influential n-grams</h2>
            <div className="panel two small">
              <div>
                <b style={{ color: "var(--keep)" }}>→ real vulnerability</b>
                <ul className="mono" style={{ paddingLeft: 16 }}>{card.top_features.real_vulnerability.slice(0, 10).map(([n]) => <li key={n}>{n}</li>)}</ul>
              </div>
              <div>
                <b style={{ color: "var(--suppress)" }}>→ false positive</b>
                <ul className="mono" style={{ paddingLeft: 16 }}>{card.top_features.false_positive.slice(0, 10).map(([n]) => <li key={n}>{n}</li>)}</ul>
              </div>
            </div>
          </div>
        )}
      </div>

      {card.teacher && (
        <>
          <h2>Distillation</h2>
          <div className="panel">
            Trained on {card.teacher.labelled_train_alerts} teacher (LLM) labels; agreement with ground truth{" "}
            {pct(card.teacher.agreement_with_ground_truth)}. Calibration always uses ground truth.
          </div>
        </>
      )}
    </>
  );
}

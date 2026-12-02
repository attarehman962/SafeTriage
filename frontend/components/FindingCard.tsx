"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";
import { ScoreMeter, VerdictBadge } from "./Badges";

function CodeView({ f }: { f: Finding }) {
  const ev = f.evidence;
  const lines = ev.function_lines ?? [];
  const start = ev.function_start ?? 1;
  const trace = new Set((ev.trace ?? []).map((t) => t[0]));
  const guards = new Set((ev.guards ?? []).map((t) => t[0]));
  const marks = new Map(f.explanation.map((e) => [e.line, e.direction]));
  if (!lines.length) return <p className="muted small">No source context available.</p>;
  return (
    <>
      <div className="code" role="figure" aria-label={`Code around ${f.file}:${f.line}`}>
        {lines.map((text, i) => {
          const no = start + i;
          const cls = no === f.line ? "sink" : guards.has(no) ? "guard" : trace.has(no) ? "trace" : "";
          const m = marks.get(no);
          return (
            <div key={no} className={`ln ${cls}`}>
              <span className="no">{no}</span>
              <span className={`mark ${m === "false_positive" ? "fp" : m === "real_vulnerability" ? "tp" : ""}`}>
                {m === "false_positive" ? "+" : m === "real_vulnerability" ? "−" : ""}
              </span>
              <span>{text}</span>
            </div>
          );
        })}
      </div>
      <div className="legend">
        <span><i style={{ background: "rgba(244,92,77,.6)" }} />alert line</span>
        <span><i style={{ background: "rgba(120,140,255,.5)" }} />data-flow slice</span>
        <span><i style={{ background: "rgba(110,200,140,.6)" }} />guard / validation</span>
        <span><b style={{ color: "#39704c" }}>+</b> pushes towards false positive</span>
        <span><b style={{ color: "#b42318" }}>−</b> pushes towards real vulnerability</span>
      </div>
      {(ev.constants?.length ?? 0) > 0 && (
        <>
          <h3>Module constants used</h3>
          <div className="code">
            {ev.constants!.map(([no, text]) => (
              <div key={no} className="ln">
                <span className="no">{no}</span>
                <span className="mark" />
                <span>{text}</span>
              </div>
            ))}
          </div>
        </>
      )}
      {(ev.helpers?.length ?? 0) > 0 && (
        <details style={{ marginTop: 10 }}>
          <summary className="small">Helper functions called ({ev.helpers!.length})</summary>
          <pre className="code" style={{ padding: 12, whiteSpace: "pre" }}>{ev.helpers!.join("\n\n")}</pre>
        </details>
      )}
    </>
  );
}

export default function FindingCard({ finding, cut, onChange }: { finding: Finding; cut: number | null; onChange?: (f: Finding) => void }) {
  const [open, setOpen] = useState(false);
  const [f, setF] = useState(finding);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const label = async (l: "tp" | "fp") => {
    setBusy(true);
    setErr(null);
    try {
      const updated = f.feedback?.label === l ? (await api.clearFeedback(f.id), { ...f, feedback: null }) : await api.feedback(f.id, l);
      setF(updated);
      onChange?.(updated);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={`finding ${f.modeled ? f.verdict : ""}`}>
      <div className="finding-head" onClick={() => setOpen(!open)} role="button" aria-expanded={open}>
        <VerdictBadge verdict={f.verdict} modeled={f.modeled} />
        <div>
          <div className="finding-title">
            {f.category_label} <span className="muted small mono">· {f.tool}/{f.rule_id.split(":")[0]}</span>
          </div>
          <div className="finding-meta mono">
            {f.file}:{f.line} — {f.evidence.sink?.slice(0, 110)}
          </div>
        </div>
        <div className="row">
          {f.feedback && <span className="badge neutral">you: {f.feedback.label === "tp" ? "real" : "false positive"}</span>}
          <ScoreMeter score={f.score} cut={cut} />
        </div>
      </div>
      {open && (
        <div className="finding-body">
          <div>
            <CodeView f={f} />
          </div>
          <aside>
            <dl className="kv">
              <dt>Message</dt><dd>{f.message || "—"}</dd>
              <dt>Severity</dt><dd>{f.severity} / confidence {f.confidence}</dd>
              <dt>CWE</dt><dd>{f.cwe ? `CWE-${f.cwe}` : "—"}</dd>
              <dt>P(false pos.)</dt><dd className="mono">{f.score === null ? "not scored" : f.score.toFixed(4)}</dd>
              <dt>Function</dt><dd className="mono">{f.evidence.function_name ?? "module level"}</dd>
            </dl>
            {f.explanation.length > 0 && (
              <>
                <h3>Why this verdict</h3>
                <ul className="explain" style={{ paddingLeft: 18 }}>
                  {f.explanation.map((e) => (
                    <li key={`${e.line}-${e.kind}`}>
                      <span className={`w ${e.direction === "false_positive" ? "fp" : "tp"}`}>
                        {e.weight > 0 ? "+" : ""}{e.weight.toFixed(2)}
                      </span>{" "}
                      line {e.line} ({e.kind}): <code>{e.text.slice(0, 70)}</code>
                    </li>
                  ))}
                </ul>
              </>
            )}
            {!f.modeled && <p className="note">This rule's category is not covered by the model, so it is always kept.</p>}
            <h3>Your verdict</h3>
            <div className="row">
              <button className={`btn sm ${f.feedback?.label === "tp" ? "primary" : ""}`} disabled={busy} onClick={() => label("tp")}>
                Real vulnerability
              </button>
              <button className={`btn sm ${f.feedback?.label === "fp" ? "primary" : ""}`} disabled={busy} onClick={() => label("fp")}>
                False positive
              </button>
            </div>
            {err && <p className="small" style={{ color: "var(--keep)" }}>{err}</p>}
            <p className="note">Labels feed per-repository recalibration of the suppression threshold.</p>
          </aside>
        </div>
      )}
    </div>
  );
}

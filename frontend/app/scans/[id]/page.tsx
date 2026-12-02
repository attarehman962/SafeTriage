"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { StatusBadge } from "@/components/Badges";
import FindingCard from "@/components/FindingCard";
import { api, num, pct, when } from "@/lib/api";
import type { RecalibrationResult, ScanDetail } from "@/lib/types";

type Filter = "all" | "keep" | "review" | "suppress" | "unmodeled";

export default function ScanPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const router = useRouter();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>("all");
  const [q, setQ] = useState("");
  const [recal, setRecal] = useState<RecalibrationResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [rev, setRev] = useState(0);

  const load = useCallback(async () => {
    try {
      const s = await api.scan(id);
      setScan(s);
      return s;
    } catch (e) {
      setErr((e as Error).message);
      return null;
    }
  }, [id]);

  useEffect(() => {
    let alive = true;
    let t: ReturnType<typeof setTimeout>;
    const poll = async () => {
      const s = await load();
      if (alive && s && (s.status === "queued" || s.status === "running")) t = setTimeout(poll, 1500);
    };
    poll();
    return () => {
      alive = false;
      clearTimeout(t);
    };
  }, [load]);

  const shown = useMemo(() => {
    if (!scan) return [];
    return scan.findings.filter((f) => {
      if (filter === "unmodeled" && f.modeled) return false;
      if (filter !== "all" && filter !== "unmodeled" && f.verdict !== filter) return false;
      if (q && !`${f.file}:${f.line} ${f.category_label} ${f.rule_id}`.toLowerCase().includes(q.toLowerCase())) return false;
      return true;
    });
  }, [scan, filter, q]);

  const labelled = scan?.findings.filter((f) => f.feedback).length ?? 0;

  const recalibrate = async () => {
    if (!scan) return;
    setBusy(true);
    setErr(null);
    try {
      setRecal(await api.recalibrate(scan.repo_id, scan.alpha));
      await load();
      setRev((r) => r + 1);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!scan || !window.confirm(`Delete scan #${scan.id}?`)) return;
    await api.deleteScan(scan.id);
    router.push("/");
  };

  if (err && !scan) return <div className="banner error">{err}</div>;
  if (!scan) return <p className="muted"><span className="spinner" /> Loading scan…</p>;

  const c = scan.counts;
  const running = scan.status === "queued" || scan.status === "running";
  const chip = (f: Filter, label: string, n: number) => (
    <button className={`chip ${filter === f ? "active" : ""}`} onClick={() => setFilter(f)}>
      {label} · {n}
    </button>
  );

  return (
    <>
      <div className="page-head">
        <div>
          <p className="small muted"><Link href="/">Dashboard</Link> / scan #{scan.id}</p>
          <h1>{scan.repo} <StatusBadge status={scan.status} /></h1>
          <p className="muted small">
            {scan.source}{scan.source_ref ? ` · ${scan.source_ref}` : ""} · {when(scan.created_at)}
            {scan.status === "done" && ` · ${scan.n_files} files · ${(scan.duration_ms / 1000).toFixed(1)} s · scanners: ${scan.scanners.join(", ")}`}
          </p>
        </div>
        <div className="row">
          {scan.status === "done" && (
            <>
              <a className="btn" href={`/api/scans/${scan.id}/sarif`} download={`safetriage-scan-${scan.id}.sarif`}>Download SARIF</a>
              <button className="btn" onClick={recalibrate} disabled={busy || labelled === 0}
                title={labelled === 0 ? "Label some findings first" : "Recompute this repo's thresholds from your labels"}>
                {busy ? "Recalibrating…" : `Recalibrate from ${labelled} label${labelled === 1 ? "" : "s"}`}
              </button>
            </>
          )}
          <button className="btn danger" onClick={remove}>Delete</button>
        </div>
      </div>

      {err && <div className="banner error">{err}</div>}
      {running && <div className="banner info"><span className="spinner" /> &nbsp;Scanning and triaging…</div>}
      {scan.status === "failed" && <div className="banner error">Scan failed: {scan.error}</div>}
      {recal && (
        <div className="banner info">
          Recalibrated ({recal.mode === "local" ? "local labels only" : "local labels pooled with global calibration"}):
          {" "}{recal.local_real_vulnerabilities} real / {recal.local_false_positives} false-positive labels.
          New suppress threshold {num(recal.thresholds.suppress)}; {recal.findings_changed} verdicts changed.
          {recal.mode === "combined" && ` Local-only calibration at α=${recal.alpha} needs ≥ ${recal.needed_for_local_only} labelled real vulnerabilities.`}
        </div>
      )}

      {scan.status === "done" && (
        <>
          <div className="grid">
            <div className="stat"><div className="label">Alerts</div><div className="value">{c.total}</div><div className="hint">{c.unmodeled} unmodeled</div></div>
            <div className="stat keep"><div className="label">Keep</div><div className="value">{c.keep}</div><div className="hint">likely real</div></div>
            <div className="stat review"><div className="label">Review</div><div className="value">{c.review}</div><div className="hint">uncertain</div></div>
            <div className="stat suppress"><div className="label">Suppressed</div><div className="value">{c.suppress}</div><div className="hint">{c.total ? pct(c.suppress / c.total) : "—"} of alerts hidden</div></div>
            <div className="stat">
              <div className="label">Risk budget</div>
              <div className="value">α = {scan.alpha}</div>
              <div className="hint">
                suppress at P(FP) ≥ {num(scan.thresholds.suppress)} · {scan.threshold_source} · n<sub>TP</sub>={scan.thresholds.n_tp ?? "—"}
              </div>
            </div>
          </div>
          <p className="note">
            Guarantee: if this code resembles the calibration data, the <em>expected</em> share of real vulnerabilities
            that end up suppressed is at most α. On a new codebase, label a random sample of alerts and recalibrate.
          </p>

          <div className="row" style={{ justifyContent: "space-between", margin: "20px 0 12px" }}>
            <div className="chips">
              {chip("all", "All", c.total)}
              {chip("keep", "Keep", c.keep)}
              {chip("review", "Review", c.review)}
              {chip("suppress", "Suppressed", c.suppress)}
              {chip("unmodeled", "Unmodeled", c.unmodeled)}
            </div>
            <input type="text" placeholder="Filter by file, rule, category…" value={q} onChange={(e) => setQ(e.target.value)} style={{ minWidth: 260 }} />
          </div>

          {shown.length === 0 ? (
            <div className="panel empty">No findings in this view.</div>
          ) : (
            shown.map((f) => (
              <FindingCard
                key={`${f.id}-${f.verdict}-${rev}`}
                finding={f}
                cut={scan.thresholds.suppress}
                onChange={(u) => setScan((prev) => (prev ? { ...prev, findings: prev.findings.map((x) => (x.id === u.id ? u : x)) } : prev))}
              />
            ))
          )}
        </>
      )}
    </>
  );
}

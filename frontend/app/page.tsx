"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { CountsBar, StatusBadge } from "@/components/Badges";
import { api, pct, when } from "@/lib/api";
import type { ModelCard, ScanSummary } from "@/lib/types";

export default function Dashboard() {
  const router = useRouter();
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [card, setCard] = useState<ModelCard | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const s = await api.scans();
        if (alive) setScans(s);
      } catch (e) {
        if (alive) setErr((e as Error).message);
      }
      try {
        const c = await api.model();
        if (alive) setCard(c);
      } catch {
        /* model still training - banner explains */
      }
    };
    load();
    const t = setInterval(load, 8000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const runDemo = async () => {
    setBusy(true);
    setErr(null);
    try {
      const fd = new FormData();
      fd.set("source", "demo");
      fd.set("alpha", "0.05");
      const { id } = await api.createScan(fd);
      router.push(`/scans/${id}`);
    } catch (e) {
      setErr((e as Error).message);
      setBusy(false);
    }
  };

  const a05 = card?.metrics.per_alpha.find((r) => r.alpha === 0.05);
  const totals = (scans ?? []).reduce(
    (acc, s) => ({ total: acc.total + s.counts.total, suppress: acc.suppress + s.counts.suppress, keep: acc.keep + s.counts.keep }),
    { total: 0, suppress: 0, keep: 0 },
  );

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Dashboard</h1>
          <p className="muted">Scan Python code, then let the model hide false positives within your chosen risk budget α.</p>
        </div>
        <div className="row">
          <button className="btn" onClick={runDemo} disabled={busy}>{busy ? "Starting…" : "Run demo scan"}</button>
          <Link className="btn primary" href="/scans/new">New scan</Link>
        </div>
      </div>
      {err && <div className="banner error">{err}</div>}

      <div className="grid">
        <div className="stat">
          <div className="label">Alerts triaged</div>
          <div className="value">{totals.total}</div>
          <div className="hint">across {scans?.length ?? 0} scans</div>
        </div>
        <div className="stat suppress">
          <div className="label">Suppressed</div>
          <div className="value">{totals.suppress}</div>
          <div className="hint">{totals.total ? pct(totals.suppress / totals.total) : "—"} of alerts hidden</div>
        </div>
        <div className="stat keep">
          <div className="label">Kept for review</div>
          <div className="value">{totals.keep}</div>
          <div className="hint">shown to developers</div>
        </div>
        <div className="stat">
          <div className="label">Model @ α = 0.05</div>
          <div className="value">{a05 ? pct(a05.fp_removed, 0) : "—"}</div>
          <div className="hint">
            FPs removed · {a05 ? pct(a05.tp_suppressed, 1) : "—"} real hidden (test set) · <Link href="/model">details</Link>
          </div>
        </div>
      </div>

      <h2>Recent scans</h2>
      <div className="panel table-wrap">
        {scans === null ? (
          <p className="muted"><span className="spinner" /> Loading…</p>
        ) : scans.length === 0 ? (
          <div className="empty">
            No scans yet. <Link href="/scans/new">Start a scan</Link> or run the demo.
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Repository</th>
                <th>Source</th>
                <th>Status</th>
                <th className="num">α</th>
                <th className="num">Alerts</th>
                <th>Keep / review / suppressed</th>
                <th>Started</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id}>
                  <td><Link href={`/scans/${s.id}`}>#{s.id}</Link></td>
                  <td>{s.repo}</td>
                  <td className="small">{s.source}<div className="muted mono small">{s.source_ref?.slice(0, 40)}</div></td>
                  <td><StatusBadge status={s.status} /></td>
                  <td className="num">{s.alpha}</td>
                  <td className="num">{s.counts.total}</td>
                  <td>
                    <CountsBar counts={s.counts} />
                    <div className="small muted">{s.counts.keep} / {s.counts.review} / {s.counts.suppress}</div>
                  </td>
                  <td className="small muted">{when(s.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}

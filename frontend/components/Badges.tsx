import type { Counts, Verdict } from "@/lib/types";

const LABEL: Record<Verdict, string> = { keep: "Keep", review: "Review", suppress: "Suppressed" };

export function VerdictBadge({ verdict, modeled = true }: { verdict: Verdict; modeled?: boolean }) {
  if (!modeled) return <span className="badge neutral" title="Rule category not covered by the model">Unmodeled</span>;
  return <span className={`badge ${verdict}`}>{LABEL[verdict]}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  return <span className={`badge ${status}`}>{status}</span>;
}

export function CountsBar({ counts }: { counts: Counts }) {
  const t = Math.max(1, counts.total);
  return (
    <div className="bar" title={`keep ${counts.keep} · review ${counts.review} · suppressed ${counts.suppress}`}>
      <span className="k" style={{ width: `${(100 * counts.keep) / t}%` }} />
      <span className="r" style={{ width: `${(100 * counts.review) / t}%` }} />
      <span className="s" style={{ width: `${(100 * counts.suppress) / t}%` }} />
    </div>
  );
}

export function ScoreMeter({ score, cut }: { score: number | null; cut: number | null }) {
  if (score === null) return <span className="muted small">no score</span>;
  return (
    <div className="meter" title={`P(false positive) = ${score.toFixed(3)}${cut !== null ? `, suppress at ≥ ${cut.toFixed(3)}` : ""}`}>
      {cut !== null && <span className="cut" style={{ left: `${Math.min(100, cut * 100)}%` }} />}
      <span className="dot" style={{ left: `${Math.min(100, Math.max(0, score * 100))}%` }} />
    </div>
  );
}

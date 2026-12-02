import type { AlphaRow } from "@/lib/types";

/** Grouped bars per alpha: share of false positives removed vs real vulnerabilities hidden, with the alpha budget. */
export default function RiskChart({ rows }: { rows: AlphaRow[] }) {
  const W = 520;
  const H = 230;
  const pad = { l: 40, r: 12, t: 14, b: 36 };
  const iw = W - pad.l - pad.r;
  const ih = H - pad.t - pad.b;
  const group = iw / Math.max(1, rows.length);
  const bw = Math.min(34, group / 3);
  const y = (v: number) => pad.t + ih * (1 - Math.max(0, Math.min(1, v)));
  const ticks = [0, 0.25, 0.5, 0.75, 1];
  return (
    <svg className="chart" viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="False positives removed and real vulnerabilities hidden per alpha">
      {ticks.map((t) => (
        <g key={t}>
          <line x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} stroke="#e2e1dc" />
          <text x={pad.l - 6} y={y(t) + 4} textAnchor="end">{`${t * 100}%`}</text>
        </g>
      ))}
      {rows.map((r, i) => {
        const x0 = pad.l + group * i + group / 2;
        return (
          <g key={r.alpha}>
            <rect x={x0 - bw - 2} y={y(r.fp_removed)} width={bw} height={y(0) - y(r.fp_removed)} fill="#7fb293" rx={3}>
              <title>{`α=${r.alpha}: ${(r.fp_removed * 100).toFixed(1)}% of false positives removed`}</title>
            </rect>
            <rect x={x0 + 2} y={y(r.tp_suppressed)} width={bw} height={Math.max(1, y(0) - y(r.tp_suppressed))} fill="#b42318" rx={3}>
              <title>{`α=${r.alpha}: ${(r.tp_suppressed * 100).toFixed(2)}% of real vulnerabilities hidden`}</title>
            </rect>
            <line x1={x0 + 2} x2={x0 + 2 + bw} y1={y(r.alpha)} y2={y(r.alpha)} stroke="#16181d" strokeWidth={2} strokeDasharray="3 2" />
            <text x={x0} y={H - pad.b + 16} textAnchor="middle">{`α = ${r.alpha}`}</text>
          </g>
        );
      })}
      <g transform={`translate(${pad.l}, ${H - 8})`}>
        <rect width={10} height={10} y={-9} fill="#7fb293" rx={2} />
        <text x={14}>false positives removed</text>
        <rect x={170} width={10} height={10} y={-9} fill="#b42318" rx={2} />
        <text x={184}>real vulnerabilities hidden</text>
        <line x1={350} x2={366} y1={-4} y2={-4} stroke="#16181d" strokeWidth={2} strokeDasharray="3 2" />
        <text x={370}>budget α</text>
      </g>
    </svg>
  );
}

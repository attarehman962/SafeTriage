export type Verdict = "keep" | "review" | "suppress";
export type ScanStatus = "queued" | "running" | "done" | "failed";

export interface Counts {
  total: number;
  keep: number;
  review: number;
  suppress: number;
  unmodeled: number;
}

export interface ScanSummary {
  id: number;
  repo: string | null;
  repo_id: number;
  source: string;
  source_ref: string | null;
  status: ScanStatus;
  error: string | null;
  alpha: number;
  model_version: string | null;
  threshold_source: string | null;
  thresholds: { suppress: number | null; review: number | null; n_tp: number | null };
  scanners: string[];
  n_files: number;
  duration_ms: number;
  created_at: string | null;
  finished_at: string | null;
  counts: Counts;
}

export interface Explanation {
  line: number;
  kind: string;
  text: string;
  weight: number;
  direction: "false_positive" | "real_vulnerability";
}

export interface Evidence {
  sink: string;
  sink_line: number;
  function_name: string | null;
  function_start: number;
  function_lines: string[];
  trace: [number, string][];
  guards: [number, string][];
  constants: [number, string][];
  helpers: string[];
  decorators: string[];
  imports: string[];
  parse_ok: boolean;
}

export interface Finding {
  id: number;
  tool: string;
  rule_id: string;
  category: string | null;
  category_label: string;
  cwe: number | null;
  severity: string;
  confidence: string;
  message: string;
  file: string;
  line: number;
  end_line: number;
  modeled: boolean;
  score: number | null;
  verdict: Verdict;
  explanation: Explanation[];
  evidence: Partial<Evidence>;
  feedback: { label: "tp" | "fp"; note: string | null } | null;
}

export interface ScanDetail extends ScanSummary {
  findings: Finding[];
}

export interface Health {
  status: string;
  version: string;
  model_status: "starting" | "training" | "ready" | "error";
  model_error: string | null;
  model_version: string | null;
  scanners_available: string[];
}

export interface AlphaRow {
  alpha: number;
  suppress: number | null;
  review: number | null;
  n_tp: number;
  fp_removed: number;
  tp_suppressed: number;
  suppressed_share: number;
  review_share: number;
  n_fp: number;
}

export interface AblationRow {
  id: string;
  name: string;
  auc: number | null;
  ap: number | null;
  fp_removed: number;
  tp_suppressed: number;
  suppressed_share: number;
  threshold?: number | null;
}

export interface EvalBlock {
  fp_removed: number;
  tp_suppressed: number;
  suppressed_share: number;
  n_fp: number;
  n_tp: number;
}

export interface ModelCard {
  version: string;
  model_version: string;
  backend: string;
  created_at: string;
  train_seconds?: number;
  scanners: string[];
  categories: string[];
  category_labels: Record<string, string>;
  dataset: {
    name?: string;
    alerts: number;
    cases: number;
    false_positive_share: number;
    split_alerts: Record<string, number>;
    by_tool: Record<string, number>;
    by_category: Record<string, { tp: number; fp: number }>;
  };
  teacher: { labelled_train_alerts: number; agreement_with_ground_truth: number | null } | null;
  calibration: { n_tp: number; n_fp: number; min_tp_for_alpha?: Record<string, number> };
  metrics: {
    test_auc: number | null;
    test_ap: number | null;
    per_alpha: AlphaRow[];
    ablations?: AblationRow[];
    validity?: {
      alpha: number;
      mean_tp_suppressed: number;
      p90_tp_suppressed: number;
      share_of_splits_above_alpha: number;
      mean_fp_removed: number;
    }[];
    per_category?: ({ category: string; auc: number | null } & EvalBlock)[];
    framework_shift?: {
      held_out_framework: string;
      alpha: number;
      auc: number | null;
      no_recalibration: EvalBlock;
      recalibrated: { n_local_labels: number; tp_suppressed: number; fp_removed: number }[];
    }[];
    variant_holdout?: ({ fold: number; held_out_variants: number; alerts: number; auc: number | null; alpha: number } & EvalBlock)[];
    comment_robustness?: { n: number; mean_score_change: number; max_abs_change: number; newly_suppressed: number };
  };
  top_features?: { real_vulnerability: [string, number][]; false_positive: [string, number][] };
  note?: string;
}

export interface Repo {
  id: number;
  name: string;
  scans: number;
  feedback: number;
  calibrations: { alpha: number; mode: string; lam_suppress: number | null; n_local_tp: number; model_version: string; created_at: string }[];
}

export interface RecalibrationResult {
  repo: string;
  alpha: number;
  mode: "local" | "combined";
  local_real_vulnerabilities: number;
  local_false_positives: number;
  needed_for_local_only: number;
  thresholds: { suppress: number | null; review: number | null; n_tp: number };
  findings_changed: number;
}

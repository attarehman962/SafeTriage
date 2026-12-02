import type { Finding, Health, ModelCard, RecalibrationResult, Repo, ScanDetail, ScanSummary } from "./types";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, { cache: "no-store", ...init });
  if (!res.ok) {
    let msg = res.statusText || `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.detail) msg = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const json = (body: unknown): RequestInit => ({
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
});

export const api = {
  health: () => req<Health>("/health"),
  model: () => req<ModelCard>("/model"),
  retrain: () => req<{ status: string }>("/model/retrain", { method: "POST" }),
  scans: () => req<ScanSummary[]>("/scans"),
  scan: (id: number | string) => req<ScanDetail>(`/scans/${id}`),
  createScan: (form: FormData) => req<{ id: number; status: string }>("/scans", { method: "POST", body: form }),
  deleteScan: (id: number) => req<void>(`/scans/${id}`, { method: "DELETE" }),
  feedback: (id: number, label: "tp" | "fp") => req<Finding>(`/findings/${id}/feedback`, json({ label })),
  clearFeedback: (id: number) => req<void>(`/findings/${id}/feedback`, { method: "DELETE" }),
  repos: () => req<Repo[]>("/repos"),
  recalibrate: (repoId: number, alpha: number) => req<RecalibrationResult>(`/repos/${repoId}/recalibrate`, json({ alpha })),
};

export const pct = (x: number | null | undefined, digits = 1) =>
  x === null || x === undefined || Number.isNaN(x) ? "—" : `${(x * 100).toFixed(digits)}%`;

export const num = (x: number | null | undefined, digits = 3) =>
  x === null || x === undefined || Number.isNaN(x) ? "∞" : x.toFixed(digits);

export const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : "—");

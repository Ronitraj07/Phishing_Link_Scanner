export type CheckStatus = "pass" | "warn" | "fail" | "info";
export type Verdict = "safe" | "suspicious" | "malicious";
export type Grade = "A" | "B" | "C" | "D" | "F";

/** One explainable check. The score, UI and exports all read this same shape. */
export interface Evidence {
  id: string;
  label: string;
  status: CheckStatus;
  /** Points this check adds to the 0-100 risk score (0 when it passed). */
  weight: number;
  detail: string;
}

export interface ScanResult {
  tool: string;
  target: string;
  /** 0 = no risk signals, 100 = maximum risk. */
  score: number;
  verdict: Verdict;
  /** Tool-specific wording for the verdict, e.g. "Needs hardening" for a headers audit. */
  label?: string;
  /** Letter grade for configuration audits (headers, dns). Null for phishing. */
  grade?: Grade | null;
  /** False when nothing could be assessed (target blocked or unreachable). */
  completed?: boolean;
  /** True when the engine served this from its short-lived cache. */
  cached?: boolean;
  evidence: Evidence[];
  scannedAt: string;
}

export function verdictFor(score: number): Verdict {
  if (score >= 70) return "malicious";
  if (score >= 30) return "suspicious";
  return "safe";
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  safe: "Safe",
  suspicious: "Suspicious",
  malicious: "Malicious",
};

/** Prefer the engine's tool-specific label, fall back to the generic wording. */
export function displayLabel(r: Pick<ScanResult, "verdict" | "label">): string {
  return r.label ?? VERDICT_LABEL[r.verdict];
}

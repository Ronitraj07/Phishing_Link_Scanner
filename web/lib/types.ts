export type CheckStatus = "pass" | "warn" | "fail" | "info";
export type Verdict = "safe" | "suspicious" | "malicious";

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

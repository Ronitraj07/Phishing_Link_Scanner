import { RiskGauge } from "./RiskGauge";
import { VerdictBadge } from "./SeverityBadge";
import { EvidenceAccordion } from "./EvidenceAccordion";
import { verdictFor, type Evidence, type Grade } from "@/lib/types";

interface ResultPanelProps {
  target: string;
  score: number;
  evidence: Evidence[];
  /** Tool-specific verdict wording from the engine. */
  label?: string;
  /** Letter grade for audit tools. */
  grade?: Grade | null;
  /** False when nothing could be assessed; the gauge is hidden so a 0 score is not read as safe. */
  completed?: boolean;
}

export function ResultPanel({ target, score, evidence, label, grade, completed = true }: ResultPanelProps) {
  const verdict = verdictFor(score);
  return (
    <section aria-label="Scan result" className="card gradient-border p-5 md:p-7">
      <div className="flex flex-col items-center gap-6 md:flex-row md:items-center">
        {completed ? <RiskGauge score={score} label={label} /> : null}
        <div className="min-w-0 flex-1 text-center md:text-left">
          <div className="flex flex-wrap items-center justify-center gap-2 md:justify-start">
            <VerdictBadge verdict={verdict} label={label} inconclusive={!completed} />
            {grade ? <span className="rounded-full border border-line px-3 py-1 font-mono text-sm font-semibold">Grade {grade}</span> : null}
          </div>
          <p className="mt-3 break-all font-mono text-sm text-muted">{target}</p>
        </div>
      </div>
      <h2 className="label-mono mb-3 mt-8">Evidence breakdown</h2>
      <EvidenceAccordion items={evidence} />
    </section>
  );
}

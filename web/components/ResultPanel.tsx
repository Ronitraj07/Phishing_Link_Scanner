import { RiskGauge } from "./RiskGauge";
import { VerdictBadge } from "./SeverityBadge";
import { EvidenceAccordion } from "./EvidenceAccordion";
import { verdictFor, type Evidence } from "@/lib/types";

export function ResultPanel({ target, score, evidence }: { target: string; score: number; evidence: Evidence[] }) {
  const verdict = verdictFor(score);
  return (
    <section aria-label="Scan result" className="card gradient-border p-5 md:p-7">
      <div className="flex flex-col items-center gap-6 md:flex-row md:items-center">
        <RiskGauge score={score} />
        <div className="min-w-0 flex-1 text-center md:text-left">
          <VerdictBadge verdict={verdict} />
          <p className="mt-3 break-all font-mono text-sm text-muted">{target}</p>
        </div>
      </div>
      <h2 className="label-mono mb-3 mt-8">Evidence breakdown</h2>
      <EvidenceAccordion items={evidence} />
    </section>
  );
}

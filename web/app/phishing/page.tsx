import type { Metadata } from "next";
import { ResultPanel } from "@/components/ResultPanel";
import { DEMO_EVIDENCE, DEMO_TARGET } from "@/lib/demo";

export const metadata: Metadata = { title: "Phishing URL scanner" };

export default function PhishingPage() {
  const score = DEMO_EVIDENCE.reduce((s, e) => s + e.weight, 0);
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <p className="label-mono mb-2 text-cyan">Tool 01</p>
        <h1 className="text-3xl font-bold tracking-tight">Phishing URL scanner</h1>
        <p className="mt-2 text-muted">Design preview. The scan form and engine are wired in phase 2.</p>
      </header>
      <p role="note" className="rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-sm">
        The result below is sample data to show the design system. It is not a real scan.
      </p>
      <ResultPanel target={DEMO_TARGET} score={score} evidence={DEMO_EVIDENCE} />
    </div>
  );
}

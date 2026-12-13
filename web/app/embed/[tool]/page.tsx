import { notFound } from "next/navigation";
import { ResultPanel } from "@/components/ResultPanel";
import { DEMO_EVIDENCE, DEMO_TARGET } from "@/lib/demo";
import { TOOLS } from "@/lib/tools";

export function generateStaticParams() {
  return TOOLS.map((t) => ({ tool: t.slug }));
}

/** Minimal-chrome version for iframes. Framing is limited by EMBED_ALLOWED_ORIGINS in next.config.mjs. */
export default function EmbedPage({ params }: { params: { tool: string } }) {
  const tool = TOOLS.find((t) => t.slug === params.tool);
  if (!tool) notFound();
  const score = DEMO_EVIDENCE.reduce((s, e) => s + e.weight, 0);
  return (
    <div className="p-3">
      <h1 className="mb-3 text-lg font-bold">{tool.name}</h1>
      <ResultPanel target={DEMO_TARGET} score={score} evidence={DEMO_EVIDENCE} />
    </div>
  );
}

import { notFound } from "next/navigation";
import { ScanForm } from "@/components/ScanForm";
import { TOOLS } from "@/lib/tools";

export function generateStaticParams() {
  return TOOLS.map((t) => ({ tool: t.slug }));
}

/** Minimal-chrome version for iframes. Framing is limited by EMBED_ALLOWED_ORIGINS in next.config.mjs. */
export default function EmbedPage({ params }: { params: { tool: string } }) {
  const tool = TOOLS.find((t) => t.slug === params.tool);
  if (!tool) notFound();
  return (
    <div className="p-3">
      <h1 className="mb-3 text-lg font-bold">{tool.name}</h1>
      {tool.slug === "phishing" ? <ScanForm /> : <p className="text-sm text-muted">This tool is planned and not available yet.</p>}
    </div>
  );
}

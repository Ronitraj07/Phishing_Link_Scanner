import type { Metadata } from "next";
import { ScanForm } from "@/components/ScanForm";

export const metadata: Metadata = {
  title: "DNS and email authentication",
  description: "Check a domain's DNS records and email authentication: SPF, DMARC, DKIM, CAA and DNSSEC.",
};

export default function DnsPage() {
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <p className="label-mono mb-2 text-cyan">Passive audit</p>
        <h1 className="text-3xl font-bold tracking-tight">DNS and email authentication</h1>
        <p className="mt-2 text-muted">Enter a domain to check its address and nameserver records, SPF, DMARC, DKIM, CAA and DNSSEC.</p>
      </header>
      <ScanForm tool="dns" />
    </div>
  );
}

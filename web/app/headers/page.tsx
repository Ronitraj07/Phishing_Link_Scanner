import type { Metadata } from "next";
import { ScanForm } from "@/components/ScanForm";

export const metadata: Metadata = {
  title: "Security headers audit",
  description: "Grade a site's HTTP security headers: HSTS, CSP, clickjacking protection, nosniff, Referrer-Policy and more.",
};

export default function HeadersPage() {
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <p className="label-mono mb-2 text-cyan">Passive audit</p>
        <h1 className="text-3xl font-bold tracking-tight">Security headers audit</h1>
        <p className="mt-2 text-muted">Enter a site to get a letter grade and a check-by-check breakdown of its HTTP security headers.</p>
      </header>
      <ScanForm tool="headers" />
    </div>
  );
}

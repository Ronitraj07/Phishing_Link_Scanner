import type { Metadata } from "next";
import { ScanForm } from "@/components/ScanForm";

export const metadata: Metadata = {
  title: "Phishing URL scanner",
  description: "Check a link for phishing signals: structure, redirects, domain age, TLS and reputation, with an explainable 0-100 risk score.",
};

export default function PhishingPage() {
  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <p className="label-mono mb-2 text-cyan">Tool 01</p>
        <h1 className="text-3xl font-bold tracking-tight">Phishing URL scanner</h1>
        <p className="mt-2 text-muted">Paste a link to get a 0-100 risk score and a breakdown of every check behind it.</p>
      </header>
      <ScanForm />
    </div>
  );
}

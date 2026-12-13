"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Link2, Search, AlertCircle, Radar } from "lucide-react";
import { ApiError, scanUrl, type ScanToolId } from "@/lib/api";
import type { ScanResult } from "@/lib/types";
import { ResultPanel } from "./ResultPanel";
import { ScanTimeline, type Step } from "./ScanTimeline";
import { TurnstileWidget } from "./TurnstileWidget";

const SITE_KEY = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY || "";

interface ToolConfig {
  steps: string[];
  examples: { label: string; url: string }[];
  placeholder: string;
  cta: string;
  note: string;
  empty: string;
}

const IP_EXAMPLE = { label: "IP-address link (blocked by SSRF guard)", url: "http://192.0.2.10/login" };

const CONFIG: Record<ScanToolId, ToolConfig> = {
  phishing: {
    steps: ["Validating URL", "Checking URL structure", "Following redirects", "Domain age and TLS", "Reputation lookups"],
    examples: [{ label: "wikipedia.org", url: "https://www.wikipedia.org" }, { label: "example.com", url: "https://example.com" }, IP_EXAMPLE],
    placeholder: "Paste a link, e.g. example.com/login",
    cta: "Scan link",
    note: "Passive checks only. The page behind the link is never opened in your browser. Educational use only. Links you scan are not stored.",
    empty: "Paste a link above to see a risk score and the evidence behind it.",
  },
  headers: {
    steps: ["Validating URL", "Fetching response headers", "Checking security headers"],
    examples: [{ label: "example.com", url: "https://example.com" }, { label: "github.com", url: "https://github.com" }, IP_EXAMPLE],
    placeholder: "Enter a site, e.g. example.com",
    cta: "Audit headers",
    note: "The scan engine makes one request to read the response headers. Nothing is opened in your browser. Results are cached briefly and nothing is stored.",
    empty: "Enter a site above to get a grade and the header checks behind it.",
  },
  dns: {
    steps: ["Validating URL", "Resolving records", "Checking email authentication", "Checking DNSSEC and CAA"],
    examples: [{ label: "example.com", url: "https://example.com" }, { label: "github.com", url: "https://github.com" }, { label: "wikipedia.org", url: "https://www.wikipedia.org" }],
    placeholder: "Enter a domain, e.g. example.com",
    cta: "Check DNS",
    note: "Public DNS lookups only. No connection is made to the site. Results are cached briefly and nothing is stored.",
    empty: "Enter a domain above to get a grade and the DNS and email-authentication checks behind it.",
  },
};

export function ScanForm({ tool = "phishing" }: { tool?: ScanToolId }) {
  const cfg = CONFIG[tool];
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [slow, setSlow] = useState(false);
  const [step, setStep] = useState(0);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [widgetKey, setWidgetKey] = useState(0);
  const abortRef = useRef<AbortController | null>(null);

  // The engine answers in one response, so this timeline is an estimate of progress, not live events.
  useEffect(() => {
    if (!loading) return;
    const last = cfg.steps.length - 1;
    const tick = setInterval(() => setStep((s) => Math.min(s + 1, last)), 2200);
    const wake = setTimeout(() => setSlow(true), 7000);
    return () => { clearInterval(tick); clearTimeout(wake); };
  }, [loading, cfg.steps.length]);

  useEffect(() => () => abortRef.current?.abort(), []);

  const onToken = useCallback((t: string | null) => setToken(t), []);
  const needsToken = Boolean(SITE_KEY);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (loading) return;
    const value = url.trim();
    if (!value) { setError("Enter a URL to scan."); return; }
    if (needsToken && !token) { setError("Complete the verification first."); return; }

    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setError(null); setResult(null); setStep(0); setSlow(false); setLoading(true);
    try {
      setResult(await scanUrl(tool, value, token, ctrl.signal));
    } catch (err) {
      if ((err as Error).name === "AbortError") return;
      const e2 = err as ApiError;
      setError(e2.retryAfter ? `${e2.message} Try again in about ${e2.retryAfter}s.` : e2.message);
    } finally {
      setLoading(false);
      if (needsToken) { setToken(null); setWidgetKey((k) => k + 1); }
    }
  }

  const steps: Step[] = cfg.steps.map((label, i) => ({ label, state: i < step ? "done" : i === step ? "active" : "pending" }));

  return (
    <div className="space-y-6">
      <form onSubmit={submit} className="card gradient-border space-y-4 p-5 md:p-6" noValidate>
        <label htmlFor="scan-url" className="label-mono block">URL to check</label>
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Link2 className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
            <input
              id="scan-url" type="text" inputMode="url" autoComplete="off" autoCapitalize="off" spellCheck={false}
              value={url} onChange={(e) => setUrl(e.target.value)} placeholder={cfg.placeholder}
              aria-describedby={error ? "scan-error" : undefined} aria-invalid={Boolean(error)}
              className="w-full rounded-xl border border-line bg-bg/60 py-3 pl-10 pr-3 font-mono text-sm outline-none transition-colors placeholder:font-sans placeholder:text-muted focus:border-cyan"
            />
          </div>
          <button type="submit" disabled={loading} className="btn-primary">
            <Search className="h-4 w-4" aria-hidden /> {loading ? "Scanning..." : cfg.cta}
          </button>
        </div>

        {SITE_KEY && <TurnstileWidget key={widgetKey} siteKey={SITE_KEY} onToken={onToken} />}

        <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
          <span>Try:</span>
          {cfg.examples.map((ex) => (
            <button key={ex.url} type="button" onClick={() => { setUrl(ex.url); setError(null); }}
              className="rounded-full border border-dashed border-line px-3 py-1 font-mono transition-colors hover:border-cyan hover:text-cyan">
              {ex.label}
            </button>
          ))}
        </div>
        <p className="text-xs text-muted">{cfg.note}</p>
      </form>

      <div aria-live="polite" aria-busy={loading}>
        {error && (
          <p id="scan-error" role="alert" className="flex items-start gap-2 rounded-xl border border-danger/40 bg-danger/10 px-4 py-3 text-sm">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-danger" aria-hidden /> {error}
          </p>
        )}

        {loading && (
          <div className="card p-5">
            <h2 className="label-mono mb-4">Scanning (estimated progress)</h2>
            <ScanTimeline steps={steps} />
            {slow && <p className="mt-4 text-sm text-muted">The scan engine runs on a free tier and can take up to a minute to wake up. Hang on.</p>}
          </div>
        )}

        {result && !loading && (
          <ResultPanel target={result.target} score={result.score} evidence={result.evidence} label={result.label} grade={result.grade} completed={result.completed !== false} />
        )}

        {!result && !loading && !error && (
          <div className="rounded-2xl border border-dashed border-line p-10 text-center">
            <Radar className="mx-auto mb-3 h-8 w-8 text-muted" aria-hidden />
            <p className="font-medium">No scan yet</p>
            <p className="mt-1 text-sm text-muted">{cfg.empty}</p>
          </div>
        )}
      </div>
    </div>
  );
}

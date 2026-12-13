import type { ScanResult } from "./types";

export class ApiError extends Error {
  constructor(message: string, public status: number, public retryAfter?: number) {
    super(message);
  }
}

export type ScanToolId = "phishing" | "headers" | "dns";

export async function scanUrl(tool: ScanToolId, url: string, turnstileToken: string | null, signal?: AbortSignal): Promise<ScanResult> {
  let res: Response;
  try {
    res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tool, url, turnstileToken }),
      signal,
    });
  } catch (err) {
    if ((err as Error).name === "AbortError") throw err;
    throw new ApiError("Could not reach the scanner. Check your connection and try again.", 0);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const retry = Number(res.headers.get("Retry-After")) || undefined;
    throw new ApiError(typeof data.error === "string" ? data.error : "The scan failed. Please try again.", res.status, retry);
  }
  return data as ScanResult;
}

export function scanPhishing(url: string, turnstileToken: string | null, signal?: AbortSignal): Promise<ScanResult> {
  return scanUrl("phishing", url, turnstileToken, signal);
}

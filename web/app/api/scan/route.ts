import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
// The engine runs on a free tier that can take ~30s to wake up.
export const maxDuration = 60;

const ENGINE_TIMEOUT_MS = 55_000;

// Allow-list: the browser picks a tool name, never a path.
const TOOL_PATHS: Record<string, string> = {
  phishing: "/v1/scan/phishing",
  headers: "/v1/scan/headers",
  dns: "/v1/scan/dns",
};

function clientIp(req: NextRequest): string {
  return req.headers.get("x-real-ip") || req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
}

function fail(message: string, status: number, extra?: Record<string, string>) {
  return NextResponse.json({ error: message }, { status, headers: extra });
}

export async function POST(req: NextRequest) {
  const engine = process.env.ENGINE_URL;
  if (!engine) return fail("The scan engine is not configured.", 503);

  let body: { url?: unknown; turnstileToken?: unknown; tool?: unknown };
  try {
    body = await req.json();
  } catch {
    return fail("Invalid request.", 400);
  }
  const tool = body.tool === undefined ? "phishing" : body.tool;
  const path = typeof tool === "string" && Object.prototype.hasOwnProperty.call(TOOL_PATHS, tool) ? TOOL_PATHS[tool] : null;
  if (!path) return fail("Unknown scan tool.", 400);
  if (typeof body.url !== "string" || !body.url.trim() || body.url.length > 2048) {
    return fail("Enter a URL up to 2048 characters.", 400);
  }
  const token = typeof body.turnstileToken === "string" && body.turnstileToken.length <= 4096 ? body.turnstileToken : null;

  const headers: Record<string, string> = { "Content-Type": "application/json", "X-Client-IP": clientIp(req) };
  // Server-to-server secret so the engine can trust X-Client-IP. Never sent to the browser.
  if (process.env.ENGINE_SHARED_SECRET) headers["X-Engine-Secret"] = process.env.ENGINE_SHARED_SECRET;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ENGINE_TIMEOUT_MS);
  try {
    const res = await fetch(`${engine.replace(/\/$/, "")}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify({ url: body.url, turnstile_token: token }),
      signal: ctrl.signal,
      cache: "no-store",
    });
    const data = await res.json().catch(() => null);

    if (res.ok && data && typeof data.score === "number" && Array.isArray(data.evidence)) {
      return NextResponse.json(data, { headers: { "Cache-Control": "no-store" } });
    }
    if (res.status === 400 && typeof data?.detail === "string") return fail(data.detail, 400);
    if (res.status === 403) return fail("Verification failed. Reload the page and try again.", 403);
    if (res.status === 429) return fail("Too many scans. Please wait a moment.", 429, { "Retry-After": res.headers.get("Retry-After") ?? "60" });
    return fail("The scan engine returned an error.", 502);
  } catch (err) {
    if ((err as Error).name === "AbortError") return fail("The scan engine took too long to respond. It may be waking up, so try again.", 504);
    return fail("Could not reach the scan engine.", 502);
  } finally {
    clearTimeout(timer);
  }
}

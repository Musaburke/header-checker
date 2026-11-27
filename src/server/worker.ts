// Header Audit worker. Static pages come from public/ (with public/_headers);
// this script only answers /api/*.

import { GuardError, dohResolver, fetchChain, findMetaCsp, parseTarget, readCapped, redactCookie, TIMEOUT_MS, type Deps } from "./ssrf";
import type { HttpsRedirectFact, ScanError, ScanFacts } from "../shared/types";

export interface Env {
  ASSETS: Fetcher;
  SCAN_LIMIT?: RateLimit;
}

const API_HEADERS: Record<string, string> = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "cross-origin-resource-policy": "same-origin",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
};

const MAX_BODY = 4096;

function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...API_HEADERS, ...extra } });
}

function fail(code: ScanError["code"], error: string, status: number, extra: Record<string, string> = {}): Response {
  return json({ code, error } satisfies ScanError, status, extra);
}

const STATUS_FOR: Partial<Record<ScanError["code"], number>> = {
  "bad-input": 400,
  "bad-scheme": 400,
  "bad-port": 400,
  credentials: 400,
  "blocked-host": 422,
  "blocked-address": 422,
  "dns-failed": 502,
  "too-many-redirects": 502,
  timeout: 504,
  "fetch-failed": 502,
};

// Fallback limiter for when the binding is missing (unit tests). Per isolate, best effort.
const memory = new Map<string, number[]>();
function memoryLimit(key: string, limit = 10, windowMs = 60_000): boolean {
  const now = Date.now();
  const hits = (memory.get(key) ?? []).filter((t) => now - t < windowMs);
  if (hits.length >= limit) return false;
  hits.push(now);
  memory.set(key, hits);
  if (memory.size > 5000) memory.clear();
  return true;
}

/** Only this site's own pages may call the API, so it can't be borrowed as a free proxy. */
export function sameOrigin(req: Request): boolean {
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin") return false;
  const origin = req.headers.get("origin");
  return origin !== null && origin === new URL(req.url).origin;
}

export async function scan(target: URL, deps: Deps): Promise<ScanFacts> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const main = fetchChain(target, deps, controller.signal);
    const httpCheck = checkHttpsRedirect(target, deps, controller.signal);
    const { hops, final, finalUrl } = await main;
    const headers: Array<[string, string]> = [];
    final.headers.forEach((v, k) => {
      if (k !== "set-cookie") headers.push([k, v.slice(0, 8000)]);
    });
    const cookies = (final.headers.getSetCookie?.() ?? []).slice(0, 40).map(redactCookie);
    const type = final.headers.get("content-type") ?? "";
    let metaCsp: string | null = null;
    let bytes = 0;
    let truncated = false;
    if (/html/i.test(type)) {
      const body = await readCapped(final);
      bytes = body.bytes;
      truncated = body.truncated;
      metaCsp = findMetaCsp(body.text);
    } else {
      await final.body?.cancel();
    }
    return {
      input: target.toString(),
      finalUrl: finalUrl.toString(),
      scannedAt: new Date().toISOString(),
      status: final.status,
      hops,
      headers,
      cookies,
      metaCsp,
      httpsRedirect: await httpCheck,
      bytesRead: bytes,
      truncated,
    };
  } finally {
    clearTimeout(timer);
  }
}

/** Does plain http:// for the same host end up on https:// ? */
async function checkHttpsRedirect(target: URL, deps: Deps, signal: AbortSignal): Promise<HttpsRedirectFact> {
  const http = new URL(target.toString());
  http.protocol = "http:";
  http.port = "";
  http.pathname = "/";
  http.search = "";
  http.hash = "";
  try {
    const { hops, finalUrl } = await fetchChain(http, deps, signal, (u) => u.protocol === "https:");
    const first = hops[0];
    if (finalUrl.protocol === "https:") return { redirectsToHttps: true, status: first?.status, location: first?.location };
    return { redirectsToHttps: false, status: first?.status, note: "Plain http answered without sending visitors to https." };
  } catch (e) {
    if (e instanceof GuardError && e.code === "timeout") {
      // Slow is not the same as closed: we can't tell, so it's flagged rather than counted as a pass.
      return { redirectsToHttps: null, timedOut: true, note: "Plain http didn't answer in time, so we couldn't check it." };
    }
    if (e instanceof GuardError && e.code === "fetch-failed") {
      // Port 80 closed is a fine answer: nothing is served without encryption.
      return { redirectsToHttps: null, note: "Port 80 did not answer, so nothing is served over plain http." };
    }
    return { redirectsToHttps: null, note: e instanceof Error ? e.message : "The http check could not run." };
  }
}

async function handleScan(req: Request, env: Env): Promise<Response> {
  if (req.method !== "POST") return fail("method", "Use POST.", 405, { allow: "POST" });
  if (!sameOrigin(req)) return fail("forbidden-origin", "This API only answers Header Audit's own pages.", 403);
  if (!(req.headers.get("content-type") ?? "").startsWith("application/json")) return fail("bad-input", "Send JSON.", 415);

  const ip = req.headers.get("cf-connecting-ip") ?? "local";
  const allowed = env.SCAN_LIMIT ? (await env.SCAN_LIMIT.limit({ key: ip })).success : memoryLimit(ip);
  if (!allowed) return fail("rate-limited", "Too many scans from your address. Wait a minute and try again.", 429, { "retry-after": "60" });

  const text = await req.text();
  if (text.length > MAX_BODY) return fail("bad-input", "Request too large.", 413);
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return fail("bad-input", "Send JSON.", 400);
  }
  const raw = typeof body === "object" && body !== null ? (body as Record<string, unknown>).url : undefined;

  try {
    const target = parseTarget(raw);
    const deps: Deps = { fetch: (...a) => fetch(...a), resolve: dohResolver((...a) => fetch(...a)) };
    return json(await scan(target, deps));
  } catch (e) {
    if (e instanceof GuardError) return fail(e.code, e.message, STATUS_FOR[e.code] ?? 400);
    console.error("scan failed", e instanceof Error ? e.message : String(e));
    return fail("fetch-failed", "The scan failed.", 500);
  }
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/api/scan") return handleScan(req, env);
    if (url.pathname.startsWith("/api/")) return fail("bad-input", "Not found.", 404);
    return env.ASSETS.fetch(req);
  },
} satisfies ExportedHandler<Env>;

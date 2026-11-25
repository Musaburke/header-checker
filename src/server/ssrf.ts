// The SSRF guard. Every request the scanner makes goes through fetchChain().
//
// Order of checks for each hop (the first URL and every redirect):
//   1. Parse with the WHATWG URL parser, which normalises odd IPv4 forms
//      (2130706433, 0x7f.1, 0177.0.0.1, 127.1 all become 127.0.0.1) before we look at them.
//   2. Only http: and https:, only ports 80 and 443, no user:pass@.
//   3. Refuse internal-looking names (localhost, *.local, *.internal, single labels, metadata hosts).
//   4. Resolve the name over DNS-over-HTTPS and refuse if ANY address is non-public.
//   5. Connect with redirect: "manual", so we see every Location before following it.
//   6. At most 5 redirects, one 8 second deadline for the whole chain, at most 256 KB of body read.
//
// What this cannot do inside a Worker: pin the connection to the address we checked. The runtime
// resolves again when it connects, so a DNS rebinding attacker could swap the answer in between.
// In production the "global_fetch_strictly_public" compatibility flag closes that gap: Cloudflare's
// own fetch refuses private and internal destinations. See docs/threat-model.md.

import { blockReason, isIpLiteral } from "./ip";
import type { CookieFact, Hop, ScanError } from "../shared/types";

export const MAX_REDIRECTS = 5;
export const TIMEOUT_MS = 8000;
export const MAX_BODY_BYTES = 256 * 1024;
export const MAX_INPUT_LENGTH = 2048;

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".intranet", ".lan", ".home", ".home.arpa", ".corp", ".localdomain", ".test", ".invalid", ".example", ".onion"];
const BLOCKED_NAMES = new Set(["localhost", "metadata", "metadata.google.internal", "instance-data", "kubernetes.default", "broadcasthost"]);

export class GuardError extends Error {
  constructor(public code: ScanError["code"], message: string) {
    super(message);
  }
}

/** Turn what the visitor typed into a URL we are willing to fetch, or throw GuardError. */
export function parseTarget(raw: unknown): URL {
  if (typeof raw !== "string") throw new GuardError("bad-input", "Enter a web address.");
  let s = raw.trim();
  if (!s) throw new GuardError("bad-input", "Enter a web address.");
  if (s.length > MAX_INPUT_LENGTH) throw new GuardError("bad-input", "That address is too long.");
  // Control characters and backslashes are how parser-confusion tricks start. Refuse them.
  if (/[\u0000-\u001f\u007f\\\s]/.test(s)) throw new GuardError("bad-input", "That address has characters a URL can't contain.");
  // "example.org:8080" has no scheme; "mailto:x" and "javascript:x" do, and are refused below.
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s) && !/^[a-z][a-z0-9+.-]*:(?!\d)/i.test(s)) s = "https://" + s;
  let url: URL;
  try {
    url = new URL(s);
  } catch {
    throw new GuardError("bad-input", "That doesn't look like a web address.");
  }
  checkUrl(url);
  return url;
}

/** The per-hop checks that need no network. */
export function checkUrl(url: URL): void {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new GuardError("bad-scheme", "Only http and https addresses can be scanned.");
  }
  if (url.username || url.password) {
    throw new GuardError("credentials", "Addresses with a username or password in them are refused.");
  }
  if (url.port !== "" && url.port !== "80" && url.port !== "443") {
    throw new GuardError("bad-port", "Only the standard web ports (80 and 443) can be scanned.");
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (isIpLiteral(host)) {
    const why = blockReason(host);
    if (why) throw new GuardError("blocked-address", `That address is a ${why}, so it is refused.`);
    return;
  }
  if (!host.includes(".")) throw new GuardError("blocked-host", "Use a full public domain name, such as example.org.");
  if (BLOCKED_NAMES.has(host) || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new GuardError("blocked-host", "That name points at an internal or reserved network, so it is refused.");
  }
}

export type Resolver = (host: string, signal: AbortSignal) => Promise<string[]>;

interface DohAnswer {
  type: number;
  data: string;
}

/**
 * DNS-over-HTTPS JSON endpoints, tried in order. The IP-literal one comes first because some ISPs
 * hijack the cloudflare-dns.com name (seen while building this on a UK home connection).
 */
export const DOH_ENDPOINTS = ["https://1.1.1.1/dns-query", "https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"];

/** Resolve A and AAAA over DNS-over-HTTPS. */
export function dohResolver(fetcher: typeof fetch, endpoints = DOH_ENDPOINTS): Resolver {
  const lookup = async (host: string, type: "A" | "AAAA", signal: AbortSignal) => {
    for (const ep of endpoints) {
      try {
        const res = await fetcher(`${ep}?name=${encodeURIComponent(host)}&type=${type}`, { headers: { accept: "application/dns-json" }, signal });
        if (!res.ok) continue;
        const body = (await res.json()) as { Status: number; Answer?: DohAnswer[] };
        if (body.Status !== 0 && body.Status !== 3) continue;
        return body.Answer ?? [];
      } catch (e) {
        if (signal.aborted) throw new GuardError("timeout", "The DNS lookup took too long.");
      }
    }
    throw new GuardError("dns-failed", "The DNS lookup failed.");
  };
  return async (host, signal) => {
    const ask = async (type: "A" | "AAAA") => {
      const answers = await lookup(host, type, signal);
      // A CNAME pointing at an internal name is refused even if it also returns a public address.
      for (const a of answers) {
        if (a.type === 5) {
          const target = a.data.toLowerCase().replace(/\.$/, "");
          if (BLOCKED_NAMES.has(target) || BLOCKED_SUFFIXES.some((s) => target.endsWith(s))) {
            throw new GuardError("blocked-host", "That name is an alias for an internal name, so it is refused.");
          }
        }
      }
      return answers.filter((a) => a.type === (type === "A" ? 1 : 28)).map((a) => a.data);
    };
    const [a, aaaa] = await Promise.all([ask("A"), ask("AAAA")]);
    return [...a, ...aaaa];
  };
}

/** Resolve a host and refuse it if any address is non-public. Returns the first address. */
export async function checkHost(url: URL, resolve: Resolver, signal: AbortSignal): Promise<string> {
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (isIpLiteral(host)) return host.replace(/^\[|\]$/g, "");
  const addresses = await resolve(host, signal);
  if (addresses.length === 0) throw new GuardError("dns-failed", "That domain has no web address in DNS.");
  for (const a of addresses) {
    const why = blockReason(a);
    if (why) throw new GuardError("blocked-address", `That domain resolves to a ${why} (${a}), so it is refused.`);
  }
  return addresses[0];
}

export interface ChainResult {
  hops: Hop[];
  final: Response;
  finalUrl: URL;
}

export interface Deps {
  fetch: typeof fetch;
  resolve: Resolver;
}

const REDIRECT = new Set([301, 302, 303, 307, 308]);

/**
 * Fetch a URL, following up to MAX_REDIRECTS redirects, checking every hop.
 * stopWhen lets the HTTPS-redirect check end as soon as it lands on https.
 */
export async function fetchChain(start: URL, deps: Deps, signal: AbortSignal, stopWhen?: (u: URL) => boolean): Promise<ChainResult> {
  const hops: Hop[] = [];
  let url = start;
  for (let i = 0; ; i++) {
    checkUrl(url);
    const address = await checkHost(url, deps.resolve, signal);
    let res: Response;
    try {
      res = await deps.fetch(url.toString(), {
        method: "GET",
        redirect: "manual",
        signal,
        headers: {
          "user-agent": "HeaderAudit/0.1 (security header checker)",
          accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
      });
    } catch (e) {
      if (signal.aborted) throw new GuardError("timeout", "The site took longer than 8 seconds to answer.");
      throw new GuardError("fetch-failed", "The site could not be reached.");
    }
    const location = res.headers.get("location") ?? undefined;
    hops.push({ url: url.toString(), status: res.status, address, ...(location ? { location } : {}) });
    if (!REDIRECT.has(res.status) || !location) return { hops, final: res, finalUrl: url };
    await res.body?.cancel();
    if (i >= MAX_REDIRECTS) throw new GuardError("too-many-redirects", `The site redirected more than ${MAX_REDIRECTS} times.`);
    let next: URL;
    try {
      next = new URL(location, url);
    } catch {
      throw new GuardError("fetch-failed", "The site sent a redirect to an address that doesn't parse.");
    }
    url = next;
    if (stopWhen?.(url)) {
      return { hops, final: res, finalUrl: url };
    }
  }
}

/** Read at most `limit` bytes of a body, then cancel the rest. */
export async function readCapped(res: Response, limit = MAX_BODY_BYTES): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!res.body) return { text: "", bytes: 0, truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    const room = limit - bytes;
    if (value.byteLength > room) {
      chunks.push(value.subarray(0, room));
      bytes += room;
      truncated = true;
      break;
    }
    chunks.push(value);
    bytes += value.byteLength;
  }
  if (truncated) await reader.cancel().catch(() => {});
  const all = new Uint8Array(bytes);
  let off = 0;
  for (const c of chunks) {
    all.set(c, off);
    off += c.byteLength;
  }
  return { text: new TextDecoder().decode(all), bytes, truncated };
}

/** Split Set-Cookie values into a name and attributes, dropping the value itself. */
export function redactCookie(raw: string): CookieFact {
  const parts = raw.split(";").map((p) => p.trim()).filter(Boolean);
  const first = parts.shift() ?? "";
  const eq = first.indexOf("=");
  const name = (eq === -1 ? first : first.slice(0, eq)).slice(0, 80);
  return { name, attributes: parts.slice(0, 12).map((p) => p.slice(0, 120)) };
}

/** Find a CSP set in a meta tag. Only the policy text is kept. */
export function findMetaCsp(html: string): string | null {
  const re = /<meta\b[^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html))) {
    const tag = m[0];
    if (!/http-equiv\s*=\s*["']?content-security-policy["'\s>/]/i.test(tag)) continue;
    const content = /content\s*=\s*"([^"]*)"|content\s*=\s*'([^']*)'/i.exec(tag);
    if (content) return (content[1] ?? content[2] ?? "").replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").slice(0, 8000);
  }
  return null;
}

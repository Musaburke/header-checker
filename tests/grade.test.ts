import { describe, expect, it } from "vitest";
import { cookieFix, headerFix, httpsRedirectFix, removeFix } from "../src/shared/fixes";
import { gradeScan, judgeCookie, letterFor } from "../src/shared/grade";
import { joinTxt } from "../src/shared/dns";
import type { ScanFacts } from "../src/shared/types";

const STRONG_HEADERS: Array<[string, string]> = [
  ["content-security-policy", "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'"],
  ["strict-transport-security", "max-age=31536000; includeSubDomains; preload"],
  ["x-content-type-options", "nosniff"],
  ["referrer-policy", "strict-origin-when-cross-origin"],
  ["permissions-policy", "camera=(), microphone=(), geolocation=()"],
  ["cross-origin-opener-policy", "same-origin"],
  ["cross-origin-resource-policy", "same-site"],
  ["cross-origin-embedder-policy", "require-corp"],
  ["server", "cloudflare"],
];

const facts = (over: Partial<ScanFacts> = {}): ScanFacts => ({
  input: "example.org",
  finalUrl: "https://example.org/",
  scannedAt: "2026-01-01T00:00:00Z",
  status: 200,
  hops: [],
  headers: [],
  cookies: [],
  metaCsp: null,
  httpsRedirect: { redirectsToHttps: true, status: 301, location: "https://example.org/" },
  bytesRead: 0,
  truncated: false,
  ...over,
});
const withHeaders = (h: Array<[string, string]>, over: Partial<ScanFacts> = {}) => facts({ headers: h, ...over });
const check = (g: ReturnType<typeof gradeScan>, id: string) => g.checks.find((c) => c.id === id)!;
const without = (name: string) => STRONG_HEADERS.filter(([k]) => k !== name);

describe("letterFor", () => {
  it.each([[100, "A+"], [95, "A+"], [94, "A"], [85, "A"], [84, "B"], [70, "B"], [69, "C"], [55, "C"], [54, "D"], [40, "D"], [39, "F"], [0, "F"]])("%i -> %s", (s, l) => {
    expect(letterFor(s)).toBe(l);
  });
});

describe("gradeScan: overall", () => {
  it("strong site scores A+", () => {
    const g = gradeScan(withHeaders(STRONG_HEADERS));
    expect(g.score).toBe(100);
    expect(g.letter).toBe("A+");
    expect(g.losses).toEqual([]);
  });
  it("empty headers over https scores F", () => {
    const g = gradeScan(facts());
    expect(g.letter).toBe("F");
    expect(g.score).toBeLessThan(40);
  });
  it("score is 100 minus the sum of check costs", () => {
    const g = gradeScan(facts());
    expect(g.score).toBe(100 - g.checks.reduce((n, c) => n + c.cost, 0));
  });
  it("losses are sorted worst first and only include costing checks", () => {
    const g = gradeScan(facts());
    const costs = g.losses.map((l) => l.cost);
    expect([...costs].sort((a, b) => b - a)).toEqual(costs);
    expect(g.losses[0].id).toBe("csp");
    expect(g.losses.every((l) => l.cost > 0)).toBe(true);
    expect(g.losses.map((l) => l.cost).reduce((a, b) => a + b, 0)).toBe(100 - g.score);
  });
  it("never goes below 0", () => {
    const g = gradeScan(facts({ finalUrl: "http://example.org/", httpsRedirect: { redirectsToHttps: false }, headers: [["server", "Apache/2.4"], ["x-powered-by", "PHP/8"]] }));
    expect(g.score).toBeGreaterThanOrEqual(0);
  });
  it("merges repeated header lines", () => {
    const g = gradeScan(withHeaders([...without("x-content-type-options"), ["x-content-type-options", "nosniff"]]));
    expect(check(g, "nosniff").cost).toBe(0);
  });
});

describe("gradeScan: HSTS", () => {
  const hstsOf = (v: string | null) => check(gradeScan(withHeaders(v ? [...without("strict-transport-security"), ["strict-transport-security", v]] : without("strict-transport-security"))), "hsts");
  it("missing fails at 15", () => {
    const c = hstsOf(null);
    expect(c.level).toBe("fail");
    expect(c.cost).toBe(15);
    expect(c.status).toBe("Missing");
  });
  it("short max-age costs 7", () => {
    const c = hstsOf("max-age=300; includeSubDomains");
    expect(c.cost).toBe(7);
    expect(c.level).toBe("warn");
  });
  it("missing includeSubDomains costs 3", () => {
    const c = hstsOf("max-age=31536000");
    expect(c.cost).toBe(3);
    expect(c.found).toMatch(/includeSubDomains/);
  });
  it("short and no subdomains costs 10", () => {
    expect(hstsOf("max-age=300").cost).toBe(10);
  });
  it("max-age=0 fails; garbage fails", () => {
    expect(hstsOf("max-age=0").status).toBe("Turned off");
    expect(hstsOf("includeSubDomains").status).toBe("Invalid");
  });
  it("one year with subdomains passes", () => {
    const c = hstsOf("max-age=31536000; includeSubDomains");
    expect(c.cost).toBe(0);
    expect(c.status).toBe("1 year");
  });
  it("preload without includeSubDomains is called out", () => {
    expect(hstsOf("max-age=31536000; preload").found).toMatch(/preload list needs/);
  });
  it("on http it needs https first", () => {
    const c = check(gradeScan(facts({ finalUrl: "http://example.org/" })), "hsts");
    expect(c.status).toBe("Needs https first");
    expect(c.cost).toBe(15);
  });
});

describe("gradeScan: https redirect", () => {
  it("http final URL fails", () => {
    const c = check(gradeScan(withHeaders(STRONG_HEADERS, { finalUrl: "http://example.org/" })), "https");
    expect(c.level).toBe("fail");
    expect(c.cost).toBe(10);
    expect(c.status).toBe("Served over http");
  });
  it("no redirect fails; closed port 80 is free", () => {
    expect(check(gradeScan(facts({ httpsRedirect: { redirectsToHttps: false } })), "https").cost).toBe(10);
    expect(check(gradeScan(facts({ httpsRedirect: { redirectsToHttps: null, note: "x" } })), "https").cost).toBe(0);
    // A timeout is unknown, not a pass: flagged, no points either way.
    const slow = check(gradeScan(facts({ httpsRedirect: { redirectsToHttps: null, timedOut: true } })), "https");
    expect(slow.level).toBe("warn");
    expect(slow.status).toBe("Couldn't check");
    expect(slow.cost).toBe(0);
  });
});

describe("gradeScan: framing", () => {
  const framing = (h: Array<[string, string]>) => check(gradeScan(withHeaders(h)), "framing");
  it("ALLOW-FROM fails", () => {
    const c = framing([["x-frame-options", "ALLOW-FROM https://a.example"]]);
    expect(c.level).toBe("fail");
    expect(c.status).toBe("ALLOW-FROM");
    expect(c.cost).toBe(10);
  });
  it("DENY and SAMEORIGIN pass", () => {
    expect(framing([["x-frame-options", "DENY"]]).cost).toBe(0);
    expect(framing([["x-frame-options", "sameorigin"]]).status).toBe("SAMEORIGIN");
  });
  it("missing fails", () => {
    expect(framing([]).status).toBe("Missing");
  });
  it("frame-ancestors * warns for 5", () => {
    const c = framing([["content-security-policy", "script-src 'self'; frame-ancestors *"]]);
    expect(c.cost).toBe(5);
    expect(c.level).toBe("warn");
  });
  it("frame-ancestors 'self' in CSP passes", () => {
    expect(framing([["content-security-policy", "frame-ancestors 'self'"]]).cost).toBe(0);
  });
});

describe("gradeScan: cookies", () => {
  const cookie = (name: string, ...attributes: string[]) => ({ name, attributes });
  const cookies = (list: ReturnType<typeof cookie>[], over: Partial<ScanFacts> = {}) => check(gradeScan(facts({ cookies: list, ...over })), "cookies");
  it("none set passes", () => {
    expect(cookies([]).status).toBe("None set");
  });
  it("missing Secure, HttpOnly (session-like) and SameSite add 5+3+2", () => {
    const c = cookies([cookie("session", "Path=/")]);
    expect(c.cost).toBe(10);
    expect(c.level).toBe("fail");
    expect(c.fix?.header).toContain("__Host-session");
  });
  it("fully flagged cookie passes", () => {
    const c = cookies([cookie("session", "Path=/", "Secure", "HttpOnly", "SameSite=Lax")]);
    expect(c.cost).toBe(0);
    expect(c.level).toBe("pass");
  });
  it("HttpOnly only matters for session-looking names", () => {
    expect(cookies([cookie("theme", "Secure", "SameSite=Lax")]).cost).toBe(0);
  });
  it("Secure is not required on http", () => {
    expect(judgeCookie(cookie("theme", "SameSite=Lax"), false).problems).toEqual([]);
  });
  it("SameSite=None without Secure is flagged", () => {
    expect(judgeCookie(cookie("x", "SameSite=None"), true).problems.join()).toMatch(/SameSite=None without Secure/);
  });
  it("__Host- prefix rules are checked", () => {
    expect(judgeCookie(cookie("__Host-id", "Secure", "Domain=a.com", "SameSite=Lax"), true).problems.join()).toMatch(/__Host-/);
  });
});

describe("gradeScan: other headers", () => {
  it("server version leak costs 3, x-powered-by 2 more", () => {
    const g = gradeScan(withHeaders([...without("server"), ["server", "nginx/1.25.3"], ["x-powered-by", "Express"]]));
    const c = check(g, "leaks");
    expect(c.cost).toBe(5);
    expect(c.status).toBe("2 leaks");
    expect(c.fix?.nginx).toContain("server_tokens off;");
    expect(c.fix?.nginx).toContain("proxy_hide_header X-Powered-By;");
  });
  it("versionless server header is fine", () => {
    expect(check(gradeScan(withHeaders(STRONG_HEADERS)), "leaks").cost).toBe(0);
  });
  it("X-XSS-Protection other than 0 is obsolete info with no cost", () => {
    const g = gradeScan(withHeaders([...STRONG_HEADERS, ["x-xss-protection", "1; mode=block"]]));
    const c = check(g, "xxss");
    expect(c.level).toBe("info");
    expect(c.cost).toBe(0);
    expect(g.score).toBe(100);
  });
  it("X-XSS-Protection: 0 adds no check", () => {
    expect(gradeScan(withHeaders([...STRONG_HEADERS, ["x-xss-protection", "0"]])).checks.some((c) => c.id === "xxss")).toBe(false);
  });
  it("nosniff wrong value costs 5", () => {
    const c = check(gradeScan(withHeaders([["x-content-type-options", "sniff"]])), "nosniff");
    expect(c.status).toBe("Wrong value");
    expect(c.cost).toBe(5);
  });
  it("referrer unsafe-url fails, missing costs 2", () => {
    expect(check(gradeScan(withHeaders([["referrer-policy", "unsafe-url"]])), "referrer").cost).toBe(5);
    expect(check(gradeScan(facts()), "referrer").cost).toBe(2);
  });
  it("legacy Feature-Policy only is a warning", () => {
    expect(check(gradeScan(withHeaders([["feature-policy", "camera 'none'"]])), "permissions").status).toBe("Old name only");
  });
  it("CSP check carries a fix only when it costs points", () => {
    expect(check(gradeScan(withHeaders(STRONG_HEADERS)), "csp").fix).toBeNull();
    expect(check(gradeScan(facts()), "csp").fix).not.toBeNull();
  });
});

describe("fixes", () => {
  it("headerFix exact output", () => {
    const f = headerFix("X-Content-Type-Options", "nosniff");
    expect(f.header).toBe("X-Content-Type-Options: nosniff");
    expect(f.cloudflare).toBe("/*\n  X-Content-Type-Options: nosniff");
    expect(f.netlify).toBe('[[headers]]\n  for = "/*"\n  [headers.values]\n    X-Content-Type-Options = "nosniff"');
    expect(f.nginx).toBe('add_header X-Content-Type-Options "nosniff" always;');
    expect(f.apache).toBe('Header always set X-Content-Type-Options "nosniff"');
    expect("note" in f).toBe(false);
  });
  it("headerFix keeps a note and escapes quotes", () => {
    const f = headerFix("Content-Security-Policy", `a "b"`, "hi");
    expect(f.note).toBe("hi");
    expect(f.nginx).toBe('add_header Content-Security-Policy "a \\"b\\"" always;');
    expect(f.netlify).toContain('Content-Security-Policy = "a \\"b\\""');
  });
  it("removeFix for Server only", () => {
    const f = removeFix(["Server"]);
    expect(f.header).toBe("Server: (remove, or send it without a version)");
    expect(f.nginx).toBe("server_tokens off;");
    expect(f.apache).toBe("ServerTokens Prod\nServerSignature Off");
    expect(f.cloudflare).toBe("# Cloudflare sets its own Server header; nothing to do here.");
    expect(f.note).toBe("Version numbers tell an attacker which known bugs to try first.");
  });
  it("removeFix for other headers", () => {
    const f = removeFix(["Server", "X-Powered-By"]);
    expect(f.cloudflare).toBe("/*\n  ! X-Powered-By");
    expect(f.nginx).toBe("server_tokens off;\nproxy_hide_header X-Powered-By;");
    expect(f.apache).toBe("ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By");
    expect(f.note).toMatch(/Express/);
  });
  it("cookieFix uses the __Host- prefix", () => {
    const f = cookieFix("sid");
    expect(f.header).toBe("Set-Cookie: __Host-sid=…; Path=/; Secure; HttpOnly; SameSite=Lax");
    expect(f.cloudflare).toContain('"__Host-sid="');
    expect(f.netlify).toContain('"__Host-sid="');
  });
  it("cookieFix does not double-prefix", () => {
    expect(cookieFix("__Host-sid").header).toContain("Set-Cookie: __Host-sid=");
    expect(cookieFix("__Host-sid").header).not.toContain("__Host-__Host-");
    expect(cookieFix("__Secure-x").header).toContain("Set-Cookie: __Secure-x=");
  });
  it("httpsRedirectFix is stable", () => {
    expect(httpsRedirectFix().nginx).toContain("return 301 https://$host$request_uri;");
  });
});

describe("dns joinTxt", () => {
  it("joins quoted chunks", () => {
    expect(joinTxt('"v=spf1 " "include:a.com -all"')).toBe("v=spf1 include:a.com -all");
  });
  it("unescapes", () => {
    expect(joinTxt('"a\\"b\\\\c"')).toBe('a"b\\c');
  });
  it("returns unquoted data as is", () => {
    expect(joinTxt("plain")).toBe("plain");
  });
});

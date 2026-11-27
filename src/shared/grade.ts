// Grades a website scan. Each check has a weight; the overall score is 100 minus what each check
// lost, so the page can say exactly which items cost what. Sources for each rule: docs/sources.md.

import { analyseCsp, CSP_WEIGHT, type CspAnalysis, type CspFinding, type Level } from "./csp";
import { cookieFix, headerFix, httpsRedirectFix, removeFix, type Fix } from "./fixes";
import type { CookieFact, ScanFacts } from "./types";

export interface Check {
  id: string;
  name: string;
  level: Level;
  /** Short status word for the row, e.g. "Missing", "1 year". */
  status: string;
  /** What was seen, or null when the header is absent. */
  value: string | null;
  /** What this header stops, in one plain sentence. */
  stops: string;
  /** What we found, one or two sentences. */
  found: string;
  details: CspFinding[];
  weight: number;
  cost: number;
  fix: Fix | null;
}

export interface Grade {
  score: number;
  letter: string;
  checks: Check[];
  csp: CspAnalysis;
  /** Checks that cost points, worst first. */
  losses: Array<{ id: string; name: string; cost: number }>;
}

export const WEIGHTS = {
  csp: CSP_WEIGHT,
  hsts: 15,
  https: 10,
  framing: 10,
  cookies: 10,
  nosniff: 5,
  referrer: 5,
  permissions: 5,
  coop: 5,
  leaks: 5,
  corp: 3,
  coep: 2,
} as const;

export function letterFor(score: number): string {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

function headerMap(facts: ScanFacts): Map<string, string> {
  const m = new Map<string, string>();
  for (const [k, v] of facts.headers) m.set(k.toLowerCase(), m.has(k.toLowerCase()) ? `${m.get(k.toLowerCase())}, ${v}` : v);
  return m;
}

const mk = (c: Omit<Check, "details"> & { details?: CspFinding[] }): Check => ({ details: [], ...c });

export function gradeScan(facts: ScanFacts): Grade {
  const h = headerMap(facts);
  const https = facts.finalUrl.startsWith("https:");
  const checks: Check[] = [];

  // Content-Security-Policy
  const csp = analyseCsp({ header: h.get("content-security-policy") ?? null, reportOnly: h.get("content-security-policy-report-only") ?? null, meta: facts.metaCsp });
  const cspValue = h.get("content-security-policy") ?? facts.metaCsp ?? h.get("content-security-policy-report-only") ?? null;
  checks.push(
    mk({
      id: "csp",
      name: "Content-Security-Policy",
      level: csp.level,
      status: csp.summary,
      value: cspValue,
      stops: "Stops injected scripts from running, which is what turns a cross-site scripting bug into a stolen account.",
      found: cspFound(csp),
      details: csp.findings,
      weight: WEIGHTS.csp,
      cost: csp.cost,
      fix: csp.cost ? headerFix("Content-Security-Policy", csp.suggestion, csp.findings.some((f) => f.text.includes("'unsafe-inline' lets"))
        ? cspFixNote(csp.suggestion)
        : "Test it first as Content-Security-Policy-Report-Only, then switch the name over.") : null,
    }),
  );

  // Strict-Transport-Security
  checks.push(hsts(h.get("strict-transport-security") ?? null, https));

  // Plain http goes to https
  const r = facts.httpsRedirect;
  checks.push(
    mk({
      id: "https",
      name: "HTTPS redirect",
      level: !https ? "fail" : r.redirectsToHttps === false ? "fail" : r.timedOut ? "warn" : "pass",
      status: !https ? "Served over http" : r.redirectsToHttps === true ? "Redirects" : r.timedOut ? "Couldn't check" : r.redirectsToHttps === null ? "Port 80 closed" : "No redirect",
      value: r.redirectsToHttps === true ? `http:// answered ${r.status ?? ""} ${r.location ?? ""}`.trim() : r.note ?? null,
      stops: "Stops visitors who type the bare address from staying on an unencrypted connection anyone on the network can read.",
      found: !https
        ? "The page itself ends up on plain http, so nothing on it is encrypted."
        : r.redirectsToHttps === true
          ? "Plain http sends visitors straight to https."
          : r.redirectsToHttps === null
            ? r.note ?? "The http check could not run."
            : "Plain http serves the page without moving visitors to https.",
      weight: WEIGHTS.https,
      cost: !https || r.redirectsToHttps === false ? WEIGHTS.https : 0,
      fix: !https || r.redirectsToHttps === false ? httpsRedirectFix() : null,
    }),
  );

  checks.push(framing(h.get("x-frame-options") ?? null, csp));
  checks.push(cookies(facts.cookies, https));

  // X-Content-Type-Options
  const xcto = h.get("x-content-type-options") ?? null;
  const nosniff = xcto?.trim().toLowerCase() === "nosniff";
  checks.push(
    mk({
      id: "nosniff",
      name: "X-Content-Type-Options",
      level: nosniff ? "pass" : "fail",
      status: nosniff ? "nosniff" : xcto ? "Wrong value" : "Missing",
      value: xcto,
      stops: "Stops the browser guessing a file's type, so an uploaded text file can't be run as a script.",
      found: nosniff ? "Set to nosniff." : xcto ? `Set to "${xcto}", which browsers ignore. The only value is nosniff.` : "Not sent.",
      weight: WEIGHTS.nosniff,
      cost: nosniff ? 0 : WEIGHTS.nosniff,
      fix: nosniff ? null : headerFix("X-Content-Type-Options", "nosniff"),
    }),
  );

  checks.push(referrer(h.get("referrer-policy") ?? null));
  checks.push(permissions(h.get("permissions-policy") ?? null, h.get("feature-policy") ?? null));

  checks.push(
    coHeader({
      id: "coop",
      name: "Cross-Origin-Opener-Policy",
      value: h.get("cross-origin-opener-policy") ?? null,
      good: ["same-origin", "same-origin-allow-popups", "noopener-allow-popups"],
      recommend: "same-origin",
      weight: WEIGHTS.coop,
      missing: "Not sent, so any page this one opens, or that opens it, can keep a handle on its window.",
      stops: "Stops a page you open in a popup from keeping a handle on this window, which cuts off cross-window attacks and Spectre-style leaks.",
    }),
  );

  checks.push(leaks(h));

  checks.push(
    coHeader({
      id: "corp",
      name: "Cross-Origin-Resource-Policy",
      value: h.get("cross-origin-resource-policy") ?? null,
      good: ["same-origin", "same-site", "cross-origin"],
      recommend: "same-site",
      weight: WEIGHTS.corp,
      missing: "Not sent, so any site can pull this response into its own page.",
      stops: "Stops other sites from loading this response into their own pages, where side-channel attacks could read it.",
    }),
  );
  checks.push(
    coHeader({
      id: "coep",
      name: "Cross-Origin-Embedder-Policy",
      value: h.get("cross-origin-embedder-policy") ?? null,
      good: ["require-corp", "credentialless"],
      recommend: "require-corp",
      weight: WEIGHTS.coep,
      missing: "Not sent. Only matters if the page needs cross-origin isolation, so it costs little.",
      stops: "Stops the page loading cross-site files that haven't opted in, which with COOP unlocks full cross-origin isolation.",
      note: "Only add this once every image, script and frame you load from other sites sends CORP or CORS headers, or they will stop loading.",
    }),
  );

  // Obsolete X-XSS-Protection: no points, but worth saying.
  const xxss = h.get("x-xss-protection");
  if (xxss && xxss.trim() !== "0") {
    checks.push(
      mk({
        id: "xxss",
        name: "X-XSS-Protection",
        level: "info",
        status: "Obsolete",
        value: xxss,
        stops: "Nothing any more: modern browsers removed the filter this switched on, and the old filter could itself be abused.",
        found: `Set to "${xxss}". OWASP advises turning it off with 0, or leaving it out, and relying on CSP.`,
        weight: 0,
        cost: 0,
        fix: headerFix("X-XSS-Protection", "0"),
      }),
    );
  }

  const lost = checks.reduce((n, c) => n + c.cost, 0);
  const score = Math.max(0, 100 - lost);
  const losses = checks
    .filter((c) => c.cost > 0)
    .sort((a, b) => b.cost - a.cost)
    .map((c) => ({ id: c.id, name: c.name, cost: c.cost }));
  return { score, letter: letterFor(score), checks, csp, losses };
}

function cspFound(csp: CspAnalysis): string {
  if (csp.source === "none") return "Not sent, as a header or a meta tag.";
  const bad = csp.findings.filter((f) => f.level === "fail" || f.level === "warn");
  if (!bad.length) return "Enforced, with scripts locked down and the key directives in place.";
  return bad.map((f) => f.text).slice(0, 1).join(" ");
}

function hsts(value: string | null, https: boolean): Check {
  const base = {
    id: "hsts",
    name: "Strict-Transport-Security",
    value,
    stops: "Stops a network attacker from downgrading a visit to plain http, by making the browser use https for this site every time.",
    weight: WEIGHTS.hsts,
  };
  const recommended = "max-age=31536000; includeSubDomains";
  if (!https) return mk({ ...base, level: "fail", status: "Needs https first", found: "The site isn't served over https, so HSTS can't apply.", cost: WEIGHTS.hsts, fix: httpsRedirectFix() });
  if (!value) return mk({ ...base, level: "fail", status: "Missing", found: "Not sent. The first visit, and every visit after a typed http:// address, can be intercepted.", cost: WEIGHTS.hsts, fix: headerFix("Strict-Transport-Security", recommended, "Start with a short max-age such as 300 to test, then raise it to a year.") });
  const parts = value.toLowerCase().split(";").map((s) => s.trim());
  const ma = parts.find((p) => p.startsWith("max-age="));
  const age = ma ? Number(ma.slice(8).replace(/"/g, "")) : NaN;
  const sub = parts.includes("includesubdomains");
  const preload = parts.includes("preload");
  if (!Number.isFinite(age)) return mk({ ...base, level: "fail", status: "Invalid", found: "There is no valid max-age, so browsers ignore the header.", cost: WEIGHTS.hsts, fix: headerFix("Strict-Transport-Security", recommended) });
  if (age === 0) return mk({ ...base, level: "fail", status: "Turned off", found: "max-age=0 tells browsers to forget the rule.", cost: WEIGHTS.hsts, fix: headerFix("Strict-Transport-Security", recommended) });
  let cost = 0;
  const notes: string[] = [];
  const days = Math.round(age / 86400);
  const human = age >= 31536000 ? `${Math.floor(age / 31536000)} year${age >= 63072000 ? "s" : ""}` : days >= 1 ? `${days} days` : `${age} seconds`;
  if (age < 15552000) {
    cost += 7;
    notes.push(`max-age is ${human}; six months is the floor, a year is normal.`);
  }
  if (!sub) {
    cost += 3;
    notes.push("includeSubDomains is missing, so subdomains can still be reached over http.");
  }
  if (preload && (!sub || age < 31536000)) notes.push("preload is set, but the preload list needs includeSubDomains and at least a year.");
  else if (preload) notes.push("preload is set, so browsers can ship the rule built in.");
  return mk({
    ...base,
    level: cost ? "warn" : "pass",
    status: human,
    found: cost ? notes.join(" ") : [`Enforced for ${human}, subdomains included.`, ...notes].join(" "),
    cost,
    fix: cost ? headerFix("Strict-Transport-Security", preload ? `${recommended}; preload` : recommended) : null,
  });
}

function framing(xfo: string | null, csp: CspAnalysis): Check {
  const base = {
    id: "framing",
    name: "Framing protection",
    stops: "Stops another site loading this page in a hidden frame and tricking visitors into clicking on it (clickjacking).",
    weight: WEIGHTS.framing,
  };
  const fa = csp.enforced && csp.source === "header" ? csp.policies.map((p) => p.directives.find((d) => d.name === "frame-ancestors")).find(Boolean) : undefined;
  if (fa) {
    const v = fa.values.join(" ");
    const open = /(^|\s)(\*|https:)(\s|$)/.test(v);
    return mk({ ...base, level: open ? "warn" : "pass", status: open ? "Any site" : v, value: `frame-ancestors ${v}`, found: open ? "frame-ancestors allows any site to frame the page." : `CSP frame-ancestors ${v} is set.${xfo ? ` X-Frame-Options ${xfo} is also sent for older browsers.` : ""}`, cost: open ? 5 : 0, fix: open ? headerFix("Content-Security-Policy", "frame-ancestors 'self'") : null });
  }
  const x = xfo?.trim().toUpperCase();
  if (x === "DENY" || x === "SAMEORIGIN") return mk({ ...base, level: "pass", status: x, value: xfo, found: `X-Frame-Options ${x} is set. CSP frame-ancestors is the modern way and can be added alongside.`, cost: 0, fix: null });
  if (x?.startsWith("ALLOW-FROM")) return mk({ ...base, level: "fail", status: "ALLOW-FROM", value: xfo, found: "ALLOW-FROM was never supported by Chrome or Safari and is now ignored everywhere, so the page can be framed.", cost: WEIGHTS.framing, fix: headerFix("Content-Security-Policy", "frame-ancestors 'self'", "Add this directive to your existing policy rather than sending a second one.") });
  return mk({ ...base, level: "fail", status: "Missing", value: xfo, found: xfo ? `X-Frame-Options "${xfo}" isn't a valid value, and there is no frame-ancestors.` : "Neither CSP frame-ancestors nor X-Frame-Options is sent, so any site can frame this page.", cost: WEIGHTS.framing, fix: headerFix("Content-Security-Policy", "frame-ancestors 'self'", "Add this directive to your existing policy if you have one. For very old browsers, also send X-Frame-Options: SAMEORIGIN.") });
}

const SESSIONISH = /(sess|sid|auth|token|login|jwt|remember|csrf|xsrf|user|account)/i;

export interface CookieVerdict {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  problems: string[];
}

export function judgeCookie(c: CookieFact, https: boolean): CookieVerdict {
  const attrs = c.attributes.map((a) => a.toLowerCase());
  const secure = attrs.includes("secure");
  const httpOnly = attrs.includes("httponly");
  const ss = attrs.find((a) => a.startsWith("samesite="));
  const sameSite = ss ? ss.slice(9).trim() : null;
  const problems: string[] = [];
  if (https && !secure) problems.push("no Secure, so it can be sent over plain http");
  if (!httpOnly && SESSIONISH.test(c.name)) problems.push("no HttpOnly on what looks like a login cookie, so an XSS bug can read it");
  if (!sameSite) problems.push("no SameSite, so older browsers send it on cross-site requests");
  if (sameSite === "none" && !secure) problems.push("SameSite=None without Secure is rejected by browsers");
  if (c.name.startsWith("__Host-") && (!secure || attrs.some((a) => a.startsWith("domain=")))) problems.push("__Host- prefix rules aren't met, so browsers drop it");
  return { name: c.name, secure, httpOnly, sameSite, problems };
}

function cookies(list: CookieFact[], https: boolean): Check {
  const base = {
    id: "cookies",
    name: "Cookie flags",
    stops: "Stops cookies leaking over http, being read by injected scripts, or riding along on forged cross-site requests.",
    weight: WEIGHTS.cookies,
  };
  if (!list.length) return mk({ ...base, level: "pass", status: "None set", value: null, found: "The page sets no cookies, so there is nothing to protect.", cost: 0, fix: null });
  const v = list.map((c) => judgeCookie(c, https));
  let cost = 0;
  if (v.some((c) => !c.secure && https)) cost += 5;
  if (v.some((c) => !c.httpOnly && SESSIONISH.test(c.name))) cost += 3;
  if (v.some((c) => !c.sameSite)) cost += 2;
  const bad = v.filter((c) => c.problems.length);
  const details: CspFinding[] = v.map((c) => ({
    level: c.problems.length ? (c.problems.some((p) => p.startsWith("no Secure") || p.startsWith("no HttpOnly")) ? "fail" : "warn") : "pass",
    directive: c.name,
    text: c.problems.length ? `${c.name}: ${c.problems.join("; ")}.` : `${c.name}: Secure, ${c.httpOnly ? "HttpOnly, " : ""}SameSite=${c.sameSite}.`,
    cost: 0,
  }));
  return mk({
    ...base,
    level: cost === 0 ? "pass" : cost >= 5 ? "fail" : "warn",
    status: bad.length ? `${bad.length} of ${v.length} weak` : `${v.length} cookie${v.length === 1 ? "" : "s"}, all flagged`,
    value: list.map((c) => [c.name, ...c.attributes].join("; ")).join("\n"),
    found: bad.length ? `${bad.length} of ${v.length} cookie${v.length === 1 ? "" : "s"} ${bad.length === 1 ? "is" : "are"} missing flags.` : `All ${v.length} cookie${v.length === 1 ? " has" : "s have"} the right flags.`,
    details,
    cost: Math.min(cost, WEIGHTS.cookies),
    fix: bad.length ? cookieFix(bad[0].name) : null,
  });
}

const GOOD_REFERRER = new Set(["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"]);
const OK_REFERRER = new Set(["origin", "origin-when-cross-origin", "no-referrer-when-downgrade"]);

function referrer(value: string | null): Check {
  const base = {
    id: "referrer",
    name: "Referrer-Policy",
    value,
    stops: "Stops full page addresses, which can hold search terms, IDs or reset tokens, being sent to every site you link to.",
    weight: WEIGHTS.referrer,
  };
  const fix = headerFix("Referrer-Policy", "strict-origin-when-cross-origin");
  if (!value) return mk({ ...base, level: "warn", status: "Missing", found: "Not sent. Modern browsers default to strict-origin-when-cross-origin, but older ones send the full address.", cost: 2, fix });
  // With a list, the browser uses the last value it understands.
  const known = value.split(",").map((s) => s.trim().toLowerCase()).filter((s) => GOOD_REFERRER.has(s) || OK_REFERRER.has(s) || s === "unsafe-url");
  const v = known[known.length - 1];
  if (!v) return mk({ ...base, level: "warn", status: "Unknown value", found: `"${value}" isn't a value browsers know.`, cost: 3, fix });
  if (GOOD_REFERRER.has(v)) return mk({ ...base, level: "pass", status: v, found: `Set to ${v}.`, cost: 0, fix: null });
  if (v === "unsafe-url") return mk({ ...base, level: "fail", status: "unsafe-url", found: "unsafe-url sends the full address everywhere, even from https to http.", cost: WEIGHTS.referrer, fix });
  return mk({ ...base, level: "warn", status: v, found: `${v} still sends more than it needs to across sites.`, cost: 2, fix });
}

const POWERFUL = ["camera", "microphone", "geolocation", "payment", "usb", "serial", "bluetooth", "hid", "display-capture"];

function permissions(value: string | null, legacy: string | null): Check {
  const base = {
    id: "permissions",
    name: "Permissions-Policy",
    value: value ?? legacy,
    stops: "Stops the page, and anything embedded in it, from asking for the camera, microphone, location and other powerful features it never uses.",
    weight: WEIGHTS.permissions,
  };
  const fix = headerFix("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()", "List only features you never use; leave out any your site needs.");
  if (!value && legacy) return mk({ ...base, level: "warn", status: "Old name only", found: "Only the old Feature-Policy name is sent, which current browsers ignore.", cost: 3, fix });
  if (!value) return mk({ ...base, level: "warn", status: "Missing", found: "Not sent, so embedded content can ask for any feature the browser allows by default.", cost: 3, fix });
  const open = POWERFUL.filter((f) => new RegExp(`(^|[,\\s])${f}=\\*`, "i").test(value));
  if (open.length) return mk({ ...base, level: "warn", status: "Too open", found: `${open.join(", ")} ${open.length === 1 ? "is" : "are"} allowed for every site, including embeds.`, cost: 2, fix });
  return mk({ ...base, level: "pass", status: "Set", found: "Set, with no powerful feature opened to every site.", cost: 0, fix: null });
}

function coHeader(o: { id: string; name: string; value: string | null; good: string[]; recommend: string; weight: number; stops: string; missing: string; note?: string }): Check {
  const v = o.value?.split(";")[0].trim().toLowerCase();
  const good = v && o.good.includes(v);
  return mk({
    id: o.id,
    name: o.name,
    level: good ? "pass" : "warn",
    status: good ? v! : o.value ? v ?? "Unknown" : "Missing",
    value: o.value,
    stops: o.stops,
    found: good ? `Set to ${v}.` : o.value ? `Set to "${o.value}", which gives no protection.` : o.missing,
    weight: o.weight,
    cost: good ? 0 : o.weight,
    fix: good ? null : headerFix(o.name, o.recommend, o.note),
  });
}

function leaks(h: Map<string, string>): Check {
  const names = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-runtime"];
  const found: string[] = [];
  let cost = 0;
  const server = h.get("server");
  if (server && /\d/.test(server)) {
    found.push(`Server: ${server}`);
    cost += 3;
  }
  for (const n of names.slice(1)) {
    const v = h.get(n);
    if (v) {
      found.push(`${n}: ${v}`);
      cost += 2;
    }
  }
  const pretty = (s: string) => s.split("-").map((p) => (p === "x" ? "X" : p[0].toUpperCase() + p.slice(1))).join("-");
  return mk({
    id: "leaks",
    name: "Server and version leaks",
    level: cost ? "warn" : "pass",
    status: cost ? `${found.length} leak${found.length === 1 ? "" : "s"}` : "Nothing leaked",
    value: found.length ? found.join("\n") : server ? `Server: ${server}` : null,
    stops: "Stops the site announcing its software and version, which tells an attacker which known bugs to try.",
    found: cost ? `The response names its software: ${found.join("; ")}.` : server ? `Server says "${server}" with no version, which is fine.` : "No software or version is named.",
    weight: WEIGHTS.leaks,
    cost: Math.min(cost, WEIGHTS.leaks),
    fix: cost ? removeFix(found.map((f) => pretty(f.split(":")[0].toLowerCase()))) : null,
  });
}

/** Say exactly what the suggested CSP changes, so the note never claims more than the line does. */
function cspFixNote(suggestion: string): string {
  const script = suggestion.split(";").map((d) => d.trim()).find((d) => /^script-src\b/i.test(d)) ?? "";
  const evalStays = script.includes("'unsafe-eval'");
  return [
    "Drops 'unsafe-inline' and catch-all sources (*, https:, data:) from script-src; everything else is kept as you have it.",
    evalStays ? "'unsafe-eval' stays until you remove eval() and new Function() calls." : "",
    /\s\*\./.test(script) ? "Swap wildcard hosts such as *.example.com for the exact hosts you load scripts from." : "",
    "Move inline scripts into files, or allow each by its sha256 hash, then test as Content-Security-Policy-Report-Only before you switch it on.",
  ].filter(Boolean).join(" ");
}

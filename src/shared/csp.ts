// Content-Security-Policy parsing and analysis. Pure functions, no DOM, shared by client and tests.
// Rules follow CSP Level 3 (W3C) and Google's CSP Evaluator guidance; see docs/sources.md.

export type Level = "pass" | "warn" | "fail" | "info";

export interface Directive {
  name: string;
  values: string[];
}

export interface Policy {
  raw: string;
  directives: Directive[];
}

export interface CspFinding {
  level: Level;
  /** Directive the finding is about, or "" for the policy as a whole. */
  directive: string;
  text: string;
  /** Points taken off the CSP check for this finding. */
  cost: number;
}

/** A header can carry several policies separated by commas; each is enforced on its own. */
export function parsePolicies(header: string): Policy[] {
  return header
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean)
    .map(parsePolicy);
}

export function parsePolicy(raw: string): Policy {
  const seen = new Set<string>();
  const directives: Directive[] = [];
  for (const part of raw.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0].toLowerCase();
    // The spec says a repeated directive is ignored after the first.
    if (seen.has(name)) continue;
    seen.add(name);
    directives.push({ name, values: tokens.slice(1) });
  }
  return { raw, directives };
}

export function get(policy: Policy, name: string): string[] | undefined {
  return policy.directives.find((d) => d.name === name)?.values;
}

const isNonce = (v: string) => /^'nonce-[A-Za-z0-9+/_=-]+'$/.test(v);
const isHash = (v: string) => /^'sha(256|384|512)-[A-Za-z0-9+/_=-]+'$/i.test(v);
const lower = (v: string) => v.toLowerCase();

/** The list the browser uses for scripts: script-src, else default-src. */
export function scriptSources(policy: Policy): { from: string; values: string[] } | null {
  const s = get(policy, "script-src");
  if (s) return { from: "script-src", values: s };
  const d = get(policy, "default-src");
  if (d) return { from: "default-src", values: d };
  return null;
}

export interface ScriptVerdict {
  restricted: boolean;
  unsafeInline: boolean;
  unsafeEval: boolean;
  /** Sources that let script load from almost anywhere: *, https:, http:, data:, *.cdn.example */
  broad: string[];
  nonces: number;
  hashes: number;
  strictDynamic: boolean;
  from: string;
}

export function judgeScripts(policy: Policy): ScriptVerdict {
  const src = scriptSources(policy);
  if (!src) {
    return { restricted: false, unsafeInline: false, unsafeEval: false, broad: [], nonces: 0, hashes: 0, strictDynamic: false, from: "" };
  }
  const v = src.values.map(lower);
  const nonces = src.values.filter(isNonce).length;
  const hashes = src.values.filter(isHash).length;
  const strictDynamic = v.includes("'strict-dynamic'");
  // With a nonce or hash present, CSP2+ browsers ignore 'unsafe-inline'.
  const unsafeInline = v.includes("'unsafe-inline'") && nonces + hashes === 0;
  const unsafeEval = v.includes("'unsafe-eval'");
  // With 'strict-dynamic', host and scheme sources are ignored, so they cannot widen anything.
  const broad = strictDynamic && nonces + hashes > 0 ? [] : src.values.filter((x) => /^(\*|https?:|data:|blob:|filesystem:)$/i.test(x) || /^(https?:\/\/)?\*\./i.test(x) || x === "'unsafe-hashes'");
  const isNone = v.length === 1 && v[0] === "'none'";
  return { restricted: true, unsafeInline, unsafeEval, broad: isNone ? [] : broad, nonces, hashes, strictDynamic, from: src.from };
}

/** Effective list for a fetch directive that falls back to default-src. */
function effective(policy: Policy, name: string): string[] | undefined {
  return get(policy, name) ?? get(policy, "default-src");
}

export interface CspAnalysis {
  enforced: boolean;
  source: "header" | "meta" | "report-only" | "none";
  policies: Policy[];
  findings: CspFinding[];
  /** Points lost out of the CSP check's weight. */
  cost: number;
  level: Level;
  summary: string;
  /** A suggested policy that keeps what the site has and adds what it is missing. */
  suggestion: string;
  hasFrameAncestors: boolean;
}

export const CSP_WEIGHT = 25;

export function analyseCsp(input: { header: string | null; reportOnly: string | null; meta: string | null }): CspAnalysis {
  const findings: CspFinding[] = [];
  const add = (level: Level, directive: string, text: string, cost = 0) => findings.push({ level, directive, text, cost });

  let source: CspAnalysis["source"] = "none";
  let text = "";
  if (input.header) {
    source = "header";
    text = input.header;
  } else if (input.meta) {
    source = "meta";
    text = input.meta;
  } else if (input.reportOnly) {
    source = "report-only";
    text = input.reportOnly;
  }

  if (source === "none") {
    return {
      enforced: false,
      source,
      policies: [],
      findings: [{ level: "fail", directive: "", text: "No Content-Security-Policy is sent, so any script that gets into the page will run.", cost: CSP_WEIGHT }],
      cost: CSP_WEIGHT,
      level: "fail",
      summary: "Not set",
      suggestion: DEFAULT_POLICY,
      hasFrameAncestors: false,
    };
  }

  const policies = parsePolicies(text);
  if (policies.length > 1) add("info", "", `${policies.length} policies are sent. The browser enforces every one, so a resource must pass all of them.`);

  if (source === "report-only") {
    add("fail", "", "The policy is report-only: the browser reports violations but blocks nothing.", 20);
  }
  if (source === "header" && input.reportOnly) add("info", "", "A report-only policy is also sent, which is a good way to test a stricter policy first.");
  if (source === "meta") add("info", "", "Set in a <meta> tag. That works, but frame-ancestors, report-uri and sandbox are ignored there; a header is better.");

  // A concern is met if any one of the policies meets it, because every policy is enforced.
  const scripts = policies.map(judgeScripts);
  const best = scripts.find((s) => s.restricted && !s.unsafeInline && s.broad.length === 0 && !s.unsafeEval) ??
    scripts.find((s) => s.restricted && !s.unsafeInline && s.broad.length === 0) ??
    scripts.find((s) => s.restricted && !s.unsafeInline) ??
    scripts.find((s) => s.restricted) ?? scripts[0];

  if (!best.restricted) {
    add("fail", "script-src", "Neither script-src nor default-src is set, so scripts can load from anywhere.", 12);
  } else {
    if (best.nonces) add("pass", best.from, `Uses ${best.nonces === 1 ? "a nonce" : `${best.nonces} nonces`}: only scripts carrying the per-page secret run.`);
    if (best.hashes) add("pass", best.from, `Allows ${best.hashes} inline script${best.hashes === 1 ? "" : "s"} by hash, so only that exact code runs.`);
    if (best.strictDynamic) add("pass", best.from, "'strict-dynamic' lets trusted scripts load their own helpers, and makes host allowlists irrelevant.");
    if (best.unsafeInline) add("fail", best.from, "'unsafe-inline' lets any inline script run, which is exactly what an XSS attack injects.", 10);
    else if (policies.some((p) => (scriptSources(p)?.values ?? []).map(lower).includes("'unsafe-inline'")))
      add("info", best.from, "'unsafe-inline' is present but ignored by modern browsers, because a nonce or hash is also given.");
    if (best.unsafeEval) add("warn", best.from, "'unsafe-eval' lets strings be run as code with eval() and similar calls.", 4);
    if (best.broad.length) add("fail", best.from, `${best.broad.join(" ")} lets scripts load from almost any site, which an attacker can host on.`, 8);
    if (!best.nonces && !best.hashes && !best.unsafeInline && !best.broad.length) add("pass", best.from, "Scripts are limited to the listed sources, and inline scripts are blocked.");
  }

  const objectOk = policies.some((p) => (effective(p, "object-src") ?? []).map(lower).join(" ") === "'none'");
  if (!objectOk) add("warn", "object-src", "object-src is not 'none', so old plugin content (<object>, <embed>) could be used to run code.", 3);

  const baseOk = policies.some((p) => get(p, "base-uri"));
  if (!baseOk) add("warn", "base-uri", "base-uri is missing, so an injected <base> tag could make relative script paths load from another site.", 3);

  const fa = source !== "meta" && policies.some((p) => get(p, "frame-ancestors"));
  if (fa) {
    const v = policies.map((p) => get(p, "frame-ancestors")).find(Boolean)!.map(lower);
    if (v.includes("*") || v.includes("https:")) add("warn", "frame-ancestors", `frame-ancestors ${v.join(" ")} lets any site frame this page.`);
    else add("pass", "frame-ancestors", `frame-ancestors ${v.join(" ")} controls which sites may put this page in a frame.`);
  } else {
    add("info", "frame-ancestors", "frame-ancestors is missing; the framing check below covers what that costs.");
  }

  if (!policies.some((p) => get(p, "form-action"))) add("info", "form-action", "form-action is missing, so an injected form could post to another site. Worth adding.");
  if (policies.some((p) => get(p, "upgrade-insecure-requests"))) add("pass", "upgrade-insecure-requests", "upgrade-insecure-requests turns any leftover http:// links on the page into https.");
  if (policies.some((p) => get(p, "report-uri") || get(p, "report-to"))) add("pass", "report-to", "Violations are reported, so the owner hears when something is blocked.");
  if (policies.some((p) => get(p, "require-trusted-types-for"))) add("pass", "require-trusted-types-for", "Trusted Types are required, which shuts off the most common DOM XSS paths.");

  const cost = Math.min(CSP_WEIGHT, findings.reduce((n, f) => n + f.cost, 0));
  const level: Level = cost === 0 ? "pass" : findings.some((f) => f.level === "fail") ? "fail" : "warn";
  const summary =
    source === "report-only" ? "Report-only" : !best.restricted ? "Scripts unrestricted" : best.unsafeInline ? "Allows inline script" : best.broad.length ? "Too broad" : cost === 0 ? (best.nonces || best.hashes ? "Strict, with nonces or hashes" : "Strict") : "Missing pieces";

  return { enforced: source === "header" || source === "meta", source, policies, findings, cost, level, summary, suggestion: suggest(policies[0]), hasFrameAncestors: fa };
}

export const DEFAULT_POLICY = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'; upgrade-insecure-requests";

/** Keep the site's own policy and add the safety directives it lacks. */
export function suggest(policy: Policy | undefined): string {
  if (!policy) return DEFAULT_POLICY;
  const parts = policy.directives
    .filter((d) => !(d.name === "object-src"))
    .map((d) => {
      if (d.name === "script-src" || d.name === "default-src") {
        const hasNonceOrHash = d.values.some((v) => isNonce(v) || isHash(v));
        const kept = d.values.filter((v) => {
          const l = lower(v);
          if (l === "'unsafe-inline'" && !hasNonceOrHash) return false;
          if (/^(\*|https?:|data:)$/.test(l)) return false;
          return true;
        });
        return [d.name, ...(kept.length ? kept : ["'self'"])].join(" ");
      }
      return [d.name, ...d.values].join(" ");
    });
  const names = new Set(policy.directives.map((d) => d.name));
  if (!names.has("default-src") && !names.has("script-src")) parts.unshift("default-src 'self'");
  parts.push("object-src 'none'");
  if (!names.has("base-uri")) parts.push("base-uri 'none'");
  if (!names.has("frame-ancestors")) parts.push("frame-ancestors 'self'");
  if (!names.has("form-action")) parts.push("form-action 'self'");
  return parts.join("; ");
}

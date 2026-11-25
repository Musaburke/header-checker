import { describe, expect, it } from "vitest";
import { analyseCsp, DEFAULT_POLICY, judgeScripts, parsePolicies, parsePolicy, suggest } from "../src/shared/csp";

const header = (h: string) => analyseCsp({ header: h, reportOnly: null, meta: null });
const find = (a: ReturnType<typeof analyseCsp>, dir: string, level?: string) => a.findings.find((f) => f.directive === dir && (!level || f.level === level));

const STRICT = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'";

describe("parsePolicy", () => {
  it("lower-cases names, keeps values, ignores repeated directives", () => {
    const p = parsePolicy("Script-Src 'self'; script-src 'none'; img-src data:");
    expect(p.directives).toEqual([
      { name: "script-src", values: ["'self'"] },
      { name: "img-src", values: ["data:"] },
    ]);
  });
  it("splits several policies on commas", () => {
    expect(parsePolicies("default-src 'self', script-src 'none'")).toHaveLength(2);
    expect(parsePolicies(" , ")).toHaveLength(0);
  });
});

describe("analyseCsp: presence", () => {
  it("none: fail with full weight", () => {
    const a = analyseCsp({ header: null, reportOnly: null, meta: null });
    expect(a.source).toBe("none");
    expect(a.enforced).toBe(false);
    expect(a.level).toBe("fail");
    expect(a.cost).toBe(25);
    expect(a.suggestion).toBe(DEFAULT_POLICY);
  });
  it("strict policy passes with cost 0", () => {
    const a = header(STRICT);
    expect(a.cost).toBe(0);
    expect(a.level).toBe("pass");
    expect(a.summary).toBe("Strict");
    expect(a.enforced).toBe(true);
    expect(a.hasFrameAncestors).toBe(true);
  });
  it("report-only alone is a fail costing 20 and not enforced", () => {
    const a = analyseCsp({ header: null, reportOnly: STRICT, meta: null });
    expect(a.source).toBe("report-only");
    expect(a.enforced).toBe(false);
    expect(a.cost).toBe(20);
    expect(a.level).toBe("fail");
    expect(a.summary).toBe("Report-only");
  });
  it("report-only next to an enforced header is only info", () => {
    const a = analyseCsp({ header: STRICT, reportOnly: STRICT, meta: null });
    expect(a.source).toBe("header");
    expect(a.cost).toBe(0);
    expect(a.findings.some((f) => f.level === "info" && /report-only/i.test(f.text))).toBe(true);
  });
  it("meta CSP is recognised, enforced, and ignores frame-ancestors", () => {
    const a = analyseCsp({ header: null, reportOnly: null, meta: STRICT });
    expect(a.source).toBe("meta");
    expect(a.enforced).toBe(true);
    expect(a.hasFrameAncestors).toBe(false);
    expect(a.findings.some((f) => f.level === "info" && /<meta>/.test(f.text))).toBe(true);
  });
  it("header wins over meta", () => {
    expect(analyseCsp({ header: STRICT, reportOnly: null, meta: "script-src *" }).source).toBe("header");
  });
});

describe("analyseCsp: scripts", () => {
  it("unsafe-inline without nonce/hash fails", () => {
    const a = header("script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'");
    expect(find(a, "script-src", "fail")?.cost).toBe(10);
    expect(a.level).toBe("fail");
    expect(a.summary).toBe("Allows inline script");
  });
  it("unsafe-inline with a nonce is ignored (info)", () => {
    const a = header("script-src 'nonce-abc123' 'unsafe-inline'; object-src 'none'; base-uri 'none'");
    expect(a.findings.some((f) => f.level === "fail")).toBe(false);
    expect(find(a, "script-src", "info")?.text).toMatch(/ignored/);
    expect(find(a, "script-src", "pass")?.text).toMatch(/nonce/);
  });
  it("unsafe-inline with a hash is ignored (info)", () => {
    const a = header("script-src 'sha256-abc123=' 'unsafe-inline'; object-src 'none'; base-uri 'none'");
    expect(a.findings.some((f) => f.level === "fail")).toBe(false);
    expect(find(a, "script-src", "info")).toBeTruthy();
    expect(find(a, "script-src", "pass")?.text).toMatch(/hash/);
  });
  it("unsafe-eval warns", () => {
    const a = header("script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'");
    expect(find(a, "script-src", "warn")?.cost).toBe(4);
  });
  it.each(["*", "https:", "http:", "data:", "*.cdn.example.com", "https://*.example.com"])("broad source %s fails", (src) => {
    const a = header(`script-src 'self' ${src}; object-src 'none'; base-uri 'none'`);
    const f = find(a, "script-src", "fail");
    expect(f?.cost).toBe(8);
    expect(f?.text).toContain(src);
    expect(a.summary).toBe("Too broad");
  });
  it("strict-dynamic with a nonce makes broad sources harmless", () => {
    const a = header("script-src 'nonce-abc' 'strict-dynamic' https: *; object-src 'none'; base-uri 'none'");
    expect(a.findings.some((f) => f.level === "fail")).toBe(false);
    expect(a.cost).toBe(0);
  });
  it("strict-dynamic without nonce/hash does not excuse https:", () => {
    const a = header("script-src 'strict-dynamic' https:; object-src 'none'; base-uri 'none'");
    expect(find(a, "script-src", "fail")).toBeTruthy();
  });
  it("falls back to default-src for scripts", () => {
    expect(judgeScripts(parsePolicy("default-src 'self' 'unsafe-inline'")).from).toBe("default-src");
  });
  it("no script-src or default-src: scripts unrestricted, cost 12", () => {
    const a = header("object-src 'none'; base-uri 'none'");
    expect(a.summary).toBe("Scripts unrestricted");
    expect(find(a, "script-src", "fail")?.cost).toBe(12);
  });
  it("'none' is not broad", () => {
    expect(judgeScripts(parsePolicy("script-src 'none'")).broad).toEqual([]);
  });
});

describe("analyseCsp: other directives", () => {
  it("missing object-src and base-uri warn at cost 3 each", () => {
    const a = header("script-src 'self'");
    expect(find(a, "object-src", "warn")?.cost).toBe(3);
    expect(find(a, "base-uri", "warn")?.cost).toBe(3);
    expect(a.summary).toBe("Missing pieces");
    expect(a.level).toBe("warn");
  });
  it("default-src 'none' covers object-src", () => {
    const a = header("default-src 'none'; script-src 'self'; base-uri 'none'");
    expect(find(a, "object-src")).toBeUndefined();
  });
  it("frame-ancestors * warns, 'self' passes", () => {
    expect(find(header(`${STRICT}`.replace("frame-ancestors 'self'", "frame-ancestors *")), "frame-ancestors", "warn")).toBeTruthy();
    expect(find(header(STRICT), "frame-ancestors", "pass")).toBeTruthy();
  });
  it("missing form-action is info only, no cost", () => {
    const a = header("script-src 'self'; object-src 'none'; base-uri 'none'");
    expect(find(a, "form-action", "info")?.cost).toBe(0);
    expect(a.cost).toBe(0);
  });
  it("multiple policies: a concern met by any one policy counts", () => {
    const a = header("script-src 'self' 'unsafe-inline', script-src 'self'; object-src 'none'; base-uri 'none'");
    expect(a.policies).toHaveLength(2);
    expect(a.findings.some((f) => f.level === "fail")).toBe(false);
    expect(a.findings.some((f) => /2 policies/.test(f.text))).toBe(true);
  });
  it("cost is capped at the weight", () => {
    const a = analyseCsp({ header: null, reportOnly: "script-src * 'unsafe-inline' 'unsafe-eval'", meta: null });
    expect(a.cost).toBe(25);
  });
});

describe("suggest", () => {
  it("empty gives the default policy", () => {
    expect(suggest(undefined)).toBe(DEFAULT_POLICY);
  });
  it("adds object-src, base-uri, frame-ancestors, form-action and drops unsafe-inline without nonce", () => {
    expect(suggest(parsePolicy("script-src 'self' 'unsafe-inline'"))).toBe(
      "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'",
    );
  });
  it("keeps unsafe-inline when a nonce exists", () => {
    expect(suggest(parsePolicy("script-src 'nonce-abc' 'unsafe-inline'"))).toContain("script-src 'nonce-abc' 'unsafe-inline'");
  });
  it("drops wildcard and scheme sources, falling back to 'self'", () => {
    expect(suggest(parsePolicy("script-src * https:"))).toMatch(/^script-src 'self';/);
  });
  it("adds default-src 'self' when neither default-src nor script-src exist", () => {
    expect(suggest(parsePolicy("img-src data:")).startsWith("default-src 'self'; img-src data:")).toBe(true);
  });
  it("replaces a weak object-src with 'none' and keeps existing base-uri", () => {
    const s = suggest(parsePolicy("script-src 'self'; object-src *; base-uri 'self'"));
    expect(s).toContain("object-src 'none'");
    expect(s).not.toContain("object-src *");
    expect(s.match(/base-uri/g)).toHaveLength(1);
  });
  it("is reported by analyseCsp", () => {
    expect(header("script-src 'self' 'unsafe-inline'").suggestion).not.toContain("unsafe-inline");
  });
});

import { describe, expect, it } from "vitest";
import { checkDkim, checkDmarc, checkDomain, checkSpf, countSpfLookups, dkimKeyBits, normaliseDomain, parseSpf, parseTags, type TxtLookup } from "../src/shared/email";

const dns = (entries: Record<string, string[]>): TxtLookup => {
  const m = new Map(Object.entries(entries));
  return async (name) => m.get(name) ?? [];
};
const mx: TxtLookup = async () => ["mail.example.org"];
const key = (n: number) => "A".repeat(n);
const D = "example.org";

describe("normaliseDomain", () => {
  it.each([
    ["example.org", "example.org"],
    ["  EXAMPLE.org. ", "example.org"],
    ["https://www.Example.org/path?q=1#x", "www.example.org"],
    ["http://example.org:8080/", "example.org"],
    ["me@example.org", "example.org"],
    ["mailto://me@example.org", "example.org"],
  ])("%s -> %s", (i, o) => expect(normaliseDomain(i)).toBe(o));
  it.each(["", "   ", "localhost", "not a domain", "-bad.example.org", "example.123", "a..b.com", "x".repeat(64) + ".com"])("junk %j -> null", (i) => {
    expect(normaliseDomain(i)).toBeNull();
  });
});

describe("parseSpf", () => {
  it("parses qualifiers, mechanisms and values", () => {
    expect(parseSpf("v=spf1 ip4:1.2.3.4/24 -all ~mx redirect=_spf.a.com")).toEqual([
      { qualifier: "+", mechanism: "ip4", value: "1.2.3.4/24" },
      { qualifier: "-", mechanism: "all", value: "" },
      { qualifier: "~", mechanism: "mx", value: "" },
      { qualifier: "+", mechanism: "redirect", value: "_spf.a.com" },
    ]);
  });
});

describe("checkSpf", () => {
  const spf = (rec: string[], extra: Record<string, string[]> = {}) => checkSpf(D, dns({ [D]: rec, ...extra }));
  it("missing fails", async () => {
    const c = await spf([]);
    expect(c.level).toBe("fail");
    expect(c.status).toBe("Missing");
    expect(c.fix).toContain("v=spf1");
  });
  it("ignores non-SPF TXT records", async () => {
    expect((await spf(["google-site-verification=abc"])).status).toBe("Missing");
  });
  it("two records fail and a merged fix is offered", async () => {
    const c = await spf(["v=spf1 include:a.com -all", "v=spf1 include:b.com ~all"]);
    expect(c.level).toBe("fail");
    expect(c.status).toBe("Two records");
    expect(c.fix).toBe('example.org.  TXT  "v=spf1 include:a.com include:b.com -all"');
  });
  it("-all passes", async () => {
    const c = await spf(["v=spf1 ip4:1.2.3.4 -all"]);
    expect(c.level).toBe("pass");
    expect(c.status).toBe("Strict (-all)");
    expect(c.fix).toBeNull();
  });
  it("~all passes", async () => {
    const c = await spf(["v=spf1 ip4:1.2.3.4 ~all"]);
    expect(c.level).toBe("pass");
    expect(c.status).toBe("Soft (~all)");
  });
  it("?all fails", async () => {
    const c = await spf(["v=spf1 ip4:1.2.3.4 ?all"]);
    expect(c.level).toBe("fail");
    expect(c.status).toBe("Neutral (?all)");
    expect(c.fix).toBe('example.org.  TXT  "v=spf1 ip4:1.2.3.4 -all"');
  });
  it("+all and bare all fail", async () => {
    expect((await spf(["v=spf1 +all"])).status).toBe("Allows everyone");
    expect((await spf(["v=spf1 all"])).level).toBe("fail");
  });
  it("no all warns", async () => {
    const c = await spf(["v=spf1 ip4:1.2.3.4"]);
    expect(c.level).toBe("warn");
    expect(c.status).toBe("No ending");
  });
  it("redirect= is info-level status, passes", async () => {
    const c = await spf(["v=spf1 redirect=_spf.a.com"], { "_spf.a.com": ["v=spf1 ip4:1.1.1.1 -all"] });
    expect(c.status).toBe("Redirected");
    expect(c.level).toBe("pass");
  });
  it("ptr warns and is removed from the fix", async () => {
    const c = await spf(["v=spf1 ptr ip4:1.2.3.4 -all"]);
    expect(c.level).toBe("warn");
    expect(c.details.some((d) => /ptr/.test(d.text))).toBe(true);
    expect(c.fix).toBe('example.org.  TXT  "v=spf1 ip4:1.2.3.4 -all"');
  });
  it("more than 10 lookups through nested includes fails", async () => {
    const inner = "v=spf1 a mx ip4:1.1.1.1 ~all";
    const c = await spf(["v=spf1 include:s1.a include:s2.a include:s3.a include:s4.a -all"], { "s1.a": [inner], "s2.a": [inner], "s3.a": [inner], "s4.a": [inner] });
    expect(c.level).toBe("fail");
    expect(c.details.find((d) => /DNS lookups/.test(d.text))?.text).toMatch(/^12 DNS lookups/);
    expect(c.fixNote).toMatch(/under 10/);
  });
  it("9 lookups warns, fewer passes", async () => {
    const nine = "v=spf1 a mx a mx a mx a mx a -all";
    expect((await spf([nine])).level).toBe("warn");
    expect((await spf(["v=spf1 a mx -all"])).level).toBe("pass");
  });
  it("countSpfLookups follows includes and ignores ip4", async () => {
    const t = dns({ "x.a": ["v=spf1 a mx -all"] });
    expect(await countSpfLookups("v=spf1 include:x.a ip4:1.2.3.4 -all", t)).toBe(3);
  });
  it("countSpfLookups survives include loops", async () => {
    const t = dns({ "a.a": ["v=spf1 include:b.a"], "b.a": ["v=spf1 include:a.a"] });
    expect(await countSpfLookups("v=spf1 include:a.a", t)).toBeLessThan(10);
  });
});

describe("checkDmarc", () => {
  const dmarc = (rec: string[]) => checkDmarc(D, dns({ [`_dmarc.${D}`]: rec }));
  it("missing fails", async () => {
    const c = await dmarc([]);
    expect(c.level).toBe("fail");
    expect(c.status).toBe("Missing");
  });
  it("two records fail", async () => {
    expect((await dmarc(["v=DMARC1; p=none", "v=DMARC1; p=reject"])).status).toBe("Two records");
  });
  it("p=none warns as monitor only", async () => {
    const c = await dmarc(["v=DMARC1; p=none; rua=mailto:r@example.org"]);
    expect(c.level).toBe("warn");
    expect(c.status).toBe("Monitor only");
    expect(c.fix).toContain("p=quarantine");
    expect(c.fixNote).toBeDefined();
  });
  it("p=quarantine with rua passes", async () => {
    const c = await dmarc(["v=DMARC1; p=quarantine; rua=mailto:r@example.org"]);
    expect(c.level).toBe("pass");
    expect(c.status).toBe("Quarantine");
    expect(c.fix).toBeNull();
  });
  it("p=reject with rua passes", async () => {
    const c = await dmarc(["v=DMARC1; p=reject; rua=mailto:r@example.org"]);
    expect(c.level).toBe("pass");
    expect(c.status).toBe("Reject");
  });
  it("pct<100 warns", async () => {
    const c = await dmarc(["v=DMARC1; p=reject; pct=50; rua=mailto:r@example.org"]);
    expect(c.level).toBe("warn");
    expect(c.details.some((d) => /pct=50/.test(d.text))).toBe(true);
  });
  it("no rua warns and the fix adds one", async () => {
    const c = await dmarc(["v=DMARC1; p=reject"]);
    expect(c.level).toBe("warn");
    expect(c.fix).toBe('_dmarc.example.org.  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@example.org"');
  });
  it("sp=none under an enforcing p warns", async () => {
    const c = await dmarc(["v=DMARC1; p=reject; sp=none; rua=mailto:r@example.org"]);
    expect(c.level).toBe("warn");
    expect(c.details.some((d) => /weaker/.test(d.text))).toBe(true);
  });
  it("invalid p fails", async () => {
    const c = await dmarc(["v=DMARC1; p=bogus; rua=mailto:r@example.org"]);
    expect(c.level).toBe("fail");
    expect(c.status).toBe("Invalid");
  });
  it("parseTags keeps first duplicate and lower-cases keys", () => {
    expect([...parseTags("v=DMARC1; P=none; p=reject")]).toEqual([["v", "DMARC1"], ["p", "none"]]);
  });
});

describe("checkDkim", () => {
  const sel = ["google", "s1"];
  const run = (entries: Record<string, string[]>) => checkDkim(D, dns(entries), sel);
  it("none found is info, not a failure", async () => {
    const c = await run({});
    expect(c.level).toBe("info");
    expect(c.status).toBe("Not found");
    expect(c.value).toBeNull();
  });
  it("2048-bit key at a selector passes", async () => {
    const c = await run({ "google._domainkey.example.org": [`v=DKIM1; k=rsa; p=${key(392)}`] });
    expect(c.level).toBe("pass");
    expect(c.status).toBe("1 key found");
    expect(c.found).toBe("Published at google.");
    expect(c.details[0].text).toBe("google: 2048-bit RSA key.");
  });
  it("1024-bit key warns", async () => {
    const c = await run({ "s1._domainkey.example.org": [`v=DKIM1; p=${key(216)}`] });
    expect(c.level).toBe("warn");
    expect(c.details[0].text).toMatch(/1024-bit/);
    expect(c.fix).toMatch(/2048-bit/);
  });
  it("revoked key (empty p=) is info and does not warn", async () => {
    const c = await run({ "google._domainkey.example.org": ["v=DKIM1; k=rsa; p="] });
    expect(c.details[0]).toEqual({ level: "info", text: "google: key revoked (empty p=)." });
    expect(c.level).toBe("pass");
  });
  it("ed25519 key passes", async () => {
    const c = await run({ "google._domainkey.example.org": [`v=DKIM1; k=ed25519; p=${key(44)}`] });
    expect(c.details[0].text).toBe("google: Ed25519 key.");
  });
  it("dkimKeyBits thresholds", () => {
    expect(dkimKeyBits("p=" + key(44))).toBeNull();
    expect(dkimKeyBits("p=" + key(216))).toBe(1024);
    expect(dkimKeyBits("p=" + key(392))).toBe(2048);
    expect(dkimKeyBits("p=" + key(800))).toBe(4096);
    expect(dkimKeyBits("v=DKIM1")).toBeNull();
  });
});

describe("checkDomain letters", () => {
  const good = {
    [D]: ["v=spf1 include:_spf.a.com -all"],
    "_spf.a.com": ["v=spf1 ip4:1.1.1.1 -all"],
    [`_dmarc.${D}`]: ["v=DMARC1; p=reject; rua=mailto:r@example.org"],
    [`google._domainkey.${D}`]: [`v=DKIM1; p=${key(392)}`],
  };
  const letter = async (e: Record<string, string[]>) => (await checkDomain(D, dns(e), mx)).letter;
  it("everything strong is A+", async () => {
    const r = await checkDomain(D, dns(good), mx);
    expect(r.letter).toBe("A+");
    expect(r.domain).toBe(D);
    expect(r.checks.map((c) => c.id)).toEqual(["spf", "dmarc", "dkim", "mx"]);
    expect(r.verdict).toBe("Forged mail using this domain should be stopped.");
  });
  it("reject but DKIM not found is A", async () => {
    const { [`google._domainkey.${D}`]: _, ...e } = good;
    expect(await letter(e)).toBe("A");
  });
  it("no SPF and no DMARC is F", async () => {
    const r = await checkDomain(D, dns({}), mx);
    expect(r.letter).toBe("F");
    expect(r.verdict).toBe("Anyone can send mail that looks like it comes from this domain.");
  });
  it("no DMARC alone is D", async () => {
    const { [`_dmarc.${D}`]: _, ...e } = good;
    const r = await checkDomain(D, dns(e), mx);
    expect(r.letter).toBe("D");
    expect(r.verdict).toMatch(/^No DMARC/);
  });
  it("SPF failing under good DMARC is C", async () => {
    expect(await letter({ ...good, [D]: [] })).toBe("C");
  });
  it("one or two warnings is B, three is C", async () => {
    expect(await letter({ ...good, [`_dmarc.${D}`]: ["v=DMARC1; p=none; rua=mailto:r@example.org"] })).toBe("B");
    expect(await letter({ ...good, [`_dmarc.${D}`]: ["v=DMARC1; p=none; rua=mailto:r@example.org"], [`google._domainkey.${D}`]: [`v=DKIM1; p=${key(216)}`] })).toBe("B");
  });
  it("monitor-only verdict", async () => {
    const r = await checkDomain(D, dns({ ...good, [`_dmarc.${D}`]: ["v=DMARC1; p=none; rua=mailto:r@example.org"] }), mx);
    expect(r.verdict).toMatch(/next step is quarantine/);
  });
});

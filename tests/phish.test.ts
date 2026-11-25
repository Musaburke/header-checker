import { describe, expect, it } from "vitest";
import { analyseHeaders, orgDomain, parseAddress, parseAuthResults, parseHeaders, parseReceived } from "../src/shared/phish";

const AR_PASS = "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=bank.com; dkim=pass header.d=bank.com; dmarc=pass header.from=bank.com";
const msg = (...lines: string[]) => lines.join("\n") + "\n\nbody";
const titles = (r: ReturnType<typeof analyseHeaders>) => r.signals.map((s) => s.title);

describe("parseHeaders", () => {
  it("unfolds continuation lines", () => {
    const h = parseHeaders("Subject: hello\n  world\n\tagain\nTo: a@b.com");
    expect(h).toEqual([
      { name: "Subject", value: "hello world again" },
      { name: "To", value: "a@b.com" },
    ]);
  });
  it("stops at the first blank line", () => {
    const h = parseHeaders("A: 1\r\nB: 2\r\n\r\nC: 3\r\n");
    expect(h.map((x) => x.name)).toEqual(["A", "B"]);
  });
  it("skips leading blank lines and junk lines", () => {
    const h = parseHeaders("\n\nA: 1\nnot a header\nB : bad name\nC: 3");
    expect(h.map((x) => x.name)).toEqual(["A", "C"]);
  });
});

describe("parseAddress", () => {
  it("angle address with display name", () => {
    expect(parseAddress('"Bank, Inc" <Support@Bank.com>')).toEqual({ display: "Bank, Inc", email: "support@bank.com", domain: "bank.com" });
  });
  it("bare address", () => {
    expect(parseAddress("a@b.com")).toEqual({ display: "", email: "a@b.com", domain: "b.com" });
  });
  it("null for nothing or no @", () => {
    expect(parseAddress(null)).toBeNull();
    expect(parseAddress("<>")).toBeNull();
  });
});

describe("orgDomain", () => {
  it.each([
    ["mail.paypal.co.uk", "paypal.co.uk"],
    ["paypal.co.uk", "paypal.co.uk"],
    ["a.b.example.com", "example.com"],
    ["example.com", "example.com"],
    ["x.example.com.au", "example.com.au"],
    ["EXAMPLE.com.", "example.com"],
  ])("%s -> %s", (i, o) => expect(orgDomain(i)).toBe(o));
});

describe("parseReceived", () => {
  it("reads from, ip, by, with and date", () => {
    const h = parseReceived("from mail.a.com (mail.a.com [203.0.113.9]) by mx.b.com with ESMTPS id 1; Tue, 05 Mar 2024 10:00:00 +0000 (UTC)");
    expect(h.from).toBe("mail.a.com");
    expect(h.fromIp).toBe("203.0.113.9");
    expect(h.by).toBe("mx.b.com");
    expect(h.with).toBe("ESMTPS");
    expect(h.date?.toISOString()).toBe("2024-03-05T10:00:00.000Z");
  });
  it("bad date gives null", () => {
    expect(parseReceived("from a by b; garbage").date).toBeNull();
  });
});

describe("parseAuthResults", () => {
  it("parses authserv id, results and props", () => {
    const r = parseAuthResults("mx.example.net; spf=pass smtp.mailfrom=a@b.com; dkim=fail header.d=\"b.com\" (bad); dmarc=none header.from=b.com");
    expect(r.authBy).toBe("mx.example.net");
    expect(r.results.map((x) => [x.method, x.result])).toEqual([["spf", "pass"], ["dkim", "fail"], ["dmarc", "none"]]);
    expect(r.results[0].props["smtp.mailfrom"]).toBe("a@b.com");
    expect(r.results[1].props["header.d"]).toBe("b.com");
  });
});

describe("analyseHeaders", () => {
  it("empty input: nothing to read", () => {
    const r = analyseHeaders("");
    expect(r.verdict.title).toBe("Nothing to read");
    expect(r.verdict.level).toBe("info");
  });
  it("clean pass: Looks genuine", () => {
    const r = analyseHeaders(msg("From: Bank <alerts@bank.com>", "Subject: Hi", AR_PASS, "DKIM-Signature: v=1; d=bank.com; s=x", "Return-Path: <bounce@mail.bank.com>", "Message-ID: <1@bank.com>"));
    expect(r.verdict.title).toBe("Looks genuine");
    expect(r.verdict.level).toBe("pass");
    expect(r.signals.some((s) => s.level === "fail" || s.level === "warn")).toBe(false);
    expect(r.subject).toBe("Hi");
    expect(r.authBy).toBe("mx.example.net");
  });
  it("DMARC fail: Treat this as phishing", () => {
    const r = analyseHeaders(msg("From: a@bank.com", "Authentication-Results: mx.example.net; dmarc=fail header.from=bank.com"));
    expect(r.verdict.title).toBe("Treat this as phishing");
    expect(r.verdict.level).toBe("fail");
    expect(titles(r)).toContain("DMARC failed");
  });
  it("uses the topmost Authentication-Results only", () => {
    const r = analyseHeaders(msg("From: a@bank.com", "Authentication-Results: mx.example.net; dmarc=fail header.from=bank.com", "Authentication-Results: forged.example; dmarc=pass header.from=bank.com"));
    expect(r.authBy).toBe("mx.example.net");
    expect(r.verdict.title).toBe("Treat this as phishing");
  });
  it("missing Authentication-Results warns", () => {
    const r = analyseHeaders(msg("From: a@bank.com"));
    expect(titles(r)).toContain("No authentication results");
    expect(r.verdict.title).toBe("Be careful");
  });
  it("SPF fail is a fail, softfail a warn", () => {
    const f = analyseHeaders(msg("From: a@b.com", "Authentication-Results: x; spf=fail smtp.mailfrom=b.com; dmarc=pass header.from=b.com"));
    expect(f.signals.find((s) => s.title === "SPF fail")?.level).toBe("fail");
    const s = analyseHeaders(msg("From: a@b.com", "Authentication-Results: x; spf=softfail; dmarc=pass header.from=b.com"));
    expect(s.signals.find((x) => x.title === "SPF softfail")?.level).toBe("warn");
  });
  it("display name hiding a different address fails", () => {
    const r = analyseHeaders(msg('From: "support@paypal.com" <x@evil.example>', AR_PASS.replace(/bank\.com/g, "evil.example")));
    expect(titles(r)).toContain("Display name hides a different address");
    expect(r.verdict.title).toBe("Treat this as phishing");
  });
  it("display name with same address is fine", () => {
    const r = analyseHeaders(msg('From: "a@bank.com" <a@bank.com>', AR_PASS));
    expect(titles(r)).not.toContain("Display name hides a different address");
  });
  it("Reply-To on another domain fails; same org does not", () => {
    const bad = analyseHeaders(msg("From: a@bank.com", "Reply-To: scam@gmail.com", AR_PASS));
    expect(titles(bad)).toContain("Replies go somewhere else");
    const ok = analyseHeaders(msg("From: a@bank.com", "Reply-To: help@mail.bank.com", AR_PASS));
    expect(titles(ok)).not.toContain("Replies go somewhere else");
  });
  it("Return-Path on another domain is info only", () => {
    const r = analyseHeaders(msg("From: a@bank.com", "Return-Path: <b@sendgrid.net>", AR_PASS));
    expect(r.signals.find((s) => s.title === "Bounces go to another domain")?.level).toBe("info");
    expect(r.verdict.title).toBe("Looks genuine");
  });
  it("punycode From domain warns", () => {
    const r = analyseHeaders(msg("From: a@xn--pypal-4ve.com", AR_PASS));
    expect(titles(r)).toContain("Look-alike characters");
  });
  it("DKIM signed by another domain warns", () => {
    const r = analyseHeaders(msg("From: a@bank.com", "DKIM-Signature: v=1; d=other.net; s=x", AR_PASS));
    expect(titles(r)).toContain("Signed by a different domain");
  });
  it("Received chain is reversed with delays", () => {
    const r = analyseHeaders(msg(
      "From: a@bank.com",
      "Received: from b.example (b.example [10.0.0.2]) by c.example with SMTP; Tue, 05 Mar 2024 10:10:00 +0000",
      "Received: from a.example (a.example [203.0.113.5]) by b.example with SMTP; Tue, 05 Mar 2024 10:00:00 +0000",
    ));
    expect(r.hops.map((h) => h.by)).toEqual(["b.example", "c.example"]);
    expect(r.hops[0].delay).toBeNull();
    expect(r.hops[1].delay).toBe(600);
  });
  it("slow hop and clock skew are flagged", () => {
    const slow = analyseHeaders(msg(
      "From: a@bank.com",
      "Received: from b by c; Tue, 05 Mar 2024 12:00:00 +0000",
      "Received: from a by b; Tue, 05 Mar 2024 10:00:00 +0000",
    ));
    expect(titles(slow)).toContain("A slow hop");
    const skew = analyseHeaders(msg(
      "From: a@bank.com",
      "Received: from b by c; Tue, 05 Mar 2024 09:00:00 +0000",
      "Received: from a by b; Tue, 05 Mar 2024 10:00:00 +0000",
    ));
    expect(titles(skew)).toContain("Clocks disagree");
  });
  it("no pass and no problems: Nothing clearly wrong", () => {
    const r = analyseHeaders(msg("From: a@bank.com", "Authentication-Results: x; dmarc=pass header.from=bank.com").replace("dmarc=pass", "spf=neutral"));
    expect(r.verdict.level === "warn" || r.verdict.level === "info").toBe(true);
  });
  it("body text after the blank line is ignored", () => {
    const r = analyseHeaders("From: a@bank.com\n\nReply-To: scam@gmail.com");
    expect(r.replyTo).toBeNull();
  });
});

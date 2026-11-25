import { describe, expect, it } from "vitest";
import { blockReason, parseIPv6 } from "../src/server/ip";
import { GuardError, checkHost, fetchChain, findMetaCsp, parseTarget, readCapped, redactCookie, type Deps } from "../src/server/ssrf";
import { sameOrigin, scan } from "../src/server/worker";

const code = (fn: () => unknown) => {
  try {
    fn();
  } catch (e) {
    return e instanceof GuardError ? e.code : "other";
  }
  return "ok";
};

const asyncCode = async (p: Promise<unknown>) => {
  try {
    await p;
  } catch (e) {
    return e instanceof GuardError ? e.code : "other";
  }
  return "ok";
};

describe("IP blocklist", () => {
  it.each([
    "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.10", "198.18.0.1",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:169.254.169.254",
    "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2001:0:4136:e378::1", "2001:db8::1", "ff02::1", "fec0::1", "::127.0.0.1",
  ])("blocks %s", (ip) => {
    expect(blockReason(ip)).not.toBeNull();
  });

  it.each(["1.1.1.1", "8.8.8.8", "140.82.112.3", "172.32.0.1", "2606:4700:4700::1111", "2a00:1450:4009:81f::200e"])("allows %s", (ip) => {
    expect(blockReason(ip)).toBeNull();
  });

  it("parses IPv6 shapes", () => {
    expect(parseIPv6("::ffff:127.0.0.1")).toEqual([0, 0, 0, 0, 0, 0xffff, 0x7f00, 1]);
    expect(parseIPv6("[::1]")).toEqual([0, 0, 0, 0, 0, 0, 0, 1]);
    expect(parseIPv6("1:2:3:4:5:6:7:8")).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(parseIPv6("fe80::1%25eth0")).toBeNull();
    expect(parseIPv6("1::2::3")).toBeNull();
    expect(blockReason("not-an-ip")).not.toBeNull();
  });
});

describe("parseTarget refuses what it should", () => {
  it.each([
    ["http://127.0.0.1/", "blocked-address"],
    ["http://2130706433/", "blocked-address"], // decimal 127.0.0.1
    ["http://0x7f.0x0.0x0.0x1/", "blocked-address"], // hex
    ["http://0177.0.0.1/", "blocked-address"], // octal
    ["http://127.1/", "blocked-address"], // short form
    ["http://[::1]/", "blocked-address"],
    ["http://[::ffff:127.0.0.1]/", "blocked-address"],
    ["http://[::]/", "blocked-address"],
    ["http://169.254.169.254/latest/meta-data/", "blocked-address"],
    ["http://[fd00::1]/", "blocked-address"],
    ["http://localhost/", "blocked-host"],
    ["http://app.localhost/", "blocked-host"],
    ["http://metadata.google.internal/", "blocked-host"],
    ["http://printer.local/", "blocked-host"],
    ["http://intranet/", "blocked-host"],
    ["file:///etc/passwd", "bad-scheme"],
    ["gopher://example.org/", "bad-scheme"],
    ["javascript:alert(1)", "bad-scheme"],
    ["ftp://example.org/", "bad-scheme"],
    ["https://user:pass@example.org/", "credentials"],
    ["https://example.org@127.0.0.1/", "credentials"],
    ["https://example.org:6379/", "bad-port"],
    ["https://example.org:22/", "bad-port"],
    ["https://exa mple.org/", "bad-input"],
    ["https://example.org\\@127.0.0.1/", "bad-input"],
    ["https://example.org/\u0000", "bad-input"],
    ["", "bad-input"],
    ["a".repeat(3000), "bad-input"],
  ])("%s -> %s", (input, expected) => {
    expect(code(() => parseTarget(input))).toBe(expected);
  });

  it("refuses non-strings", () => {
    expect(code(() => parseTarget(42))).toBe("bad-input");
    expect(code(() => parseTarget({ url: "x" }))).toBe("bad-input");
  });

  it("adds https:// to bare domains and allows real sites", () => {
    expect(parseTarget("github.com").toString()).toBe("https://github.com/");
    expect(parseTarget("  https://www.gov.uk/path?q=1 ").hostname).toBe("www.gov.uk");
    expect(parseTarget("http://example.com:80/").protocol).toBe("http:");
  });
});

// A fake network: DNS answers from a table, HTTP answers from a table.
function fakeNet(dns: Record<string, string[]>, pages: Record<string, () => Response>): Deps & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    resolve: async (host) => dns[host] ?? [],
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const u = String(input);
      calls.push(u);
      expect(init?.redirect).toBe("manual");
      const page = pages[u];
      if (!page) throw new TypeError("connect failed");
      return page();
    }) as typeof fetch,
  };
}

const redirect = (to: string, status = 301) => () => new Response(null, { status, headers: { location: to } });
const ok = (headers: Record<string, string> = {}, body = "<html></html>") => () =>
  new Response(body, { status: 200, headers: { "content-type": "text/html", ...headers } });

describe("DNS and redirect checks", () => {
  const signal = new AbortController().signal;

  it("refuses a public name that resolves to a private address", async () => {
    const net = fakeNet({ "evil.example.org": ["10.0.0.5"] }, {});
    expect(await asyncCode(checkHost(new URL("https://evil.example.org/"), net.resolve, signal))).toBe("blocked-address");
  });

  it("refuses when any one of several addresses is private", async () => {
    const net = fakeNet({ "mixed.example.org": ["93.184.216.34", "127.0.0.1"] }, {});
    expect(await asyncCode(checkHost(new URL("https://mixed.example.org/"), net.resolve, signal))).toBe("blocked-address");
  });

  it("refuses a name with no addresses", async () => {
    const net = fakeNet({}, {});
    expect(await asyncCode(checkHost(new URL("https://nothing.example.org/"), net.resolve, signal))).toBe("dns-failed");
  });

  it("refuses a redirect to a metadata address and never connects to it", async () => {
    const net = fakeNet(
      { "a.example.org": ["93.184.216.34"] },
      { "https://a.example.org/": redirect("http://169.254.169.254/latest/meta-data/") },
    );
    expect(await asyncCode(fetchChain(new URL("https://a.example.org/"), net, signal))).toBe("blocked-address");
    expect(net.calls).toEqual(["https://a.example.org/"]);
  });

  it("refuses a redirect to a name that resolves internally", async () => {
    const net = fakeNet(
      { "a.example.org": ["93.184.216.34"], "inside.example.org": ["192.168.0.10"] },
      { "https://a.example.org/": redirect("https://inside.example.org/admin") },
    );
    expect(await asyncCode(fetchChain(new URL("https://a.example.org/"), net, signal))).toBe("blocked-address");
    expect(net.calls).toHaveLength(1);
  });

  it("refuses a redirect to localhost and to file:", async () => {
    const one = fakeNet({ "a.example.org": ["93.184.216.34"] }, { "https://a.example.org/": redirect("http://localhost:8080/") });
    expect(await asyncCode(fetchChain(new URL("https://a.example.org/"), one, signal))).toBe("bad-port");
    const two = fakeNet({ "a.example.org": ["93.184.216.34"] }, { "https://a.example.org/": redirect("file:///etc/passwd") });
    expect(await asyncCode(fetchChain(new URL("https://a.example.org/"), two, signal))).toBe("bad-scheme");
  });

  it("follows 5 redirects but not 6", async () => {
    const dns = { "a.example.org": ["93.184.216.34"] };
    const pages: Record<string, () => Response> = {};
    for (let i = 0; i < 6; i++) pages[`https://a.example.org/${i}`] = redirect(`/${i + 1}`, 302);
    pages["https://a.example.org/6"] = ok();
    expect(await asyncCode(fetchChain(new URL("https://a.example.org/0"), fakeNet(dns, pages), signal))).toBe("too-many-redirects");
    expect(await asyncCode(fetchChain(new URL("https://a.example.org/1"), fakeNet(dns, pages), signal))).toBe("ok");
  });

  it("times out after the deadline", async () => {
    const controller = new AbortController();
    const net: Deps = {
      resolve: async () => ["93.184.216.34"],
      fetch: ((_: unknown, init?: RequestInit) =>
        new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(new Error("aborted"))))) as typeof fetch,
    };
    const p = fetchChain(new URL("https://slow.example.org/"), net, controller.signal);
    setTimeout(() => controller.abort(), 20);
    expect(await asyncCode(p)).toBe("timeout");
  });
});

describe("response handling", () => {
  it("caps the body it reads", async () => {
    const big = new Response("x".repeat(600 * 1024));
    const r = await readCapped(big, 256 * 1024);
    expect(r.bytes).toBe(256 * 1024);
    expect(r.truncated).toBe(true);
  });

  it("drops cookie values", () => {
    const c = redactCookie("session=SECRETVALUE123; Path=/; Secure; HttpOnly; SameSite=Lax");
    expect(c.name).toBe("session");
    expect(JSON.stringify(c)).not.toContain("SECRETVALUE123");
    expect(c.attributes).toEqual(["Path=/", "Secure", "HttpOnly", "SameSite=Lax"]);
  });

  it("finds a meta CSP", () => {
    expect(findMetaCsp(`<head><meta http-equiv="Content-Security-Policy" content="default-src 'self'"></head>`)).toBe("default-src 'self'");
    expect(findMetaCsp(`<meta name="viewport" content="width=device-width">`)).toBeNull();
  });

  it("scans end to end with redirects, cookies and the http check", async () => {
    const net = fakeNet(
      { "site.example.org": ["93.184.216.34"], "www.site.example.org": ["93.184.216.34"] },
      {
        "https://site.example.org/": redirect("https://www.site.example.org/"),
        "https://www.site.example.org/": () => {
          const h = new Headers({ "content-type": "text/html", "strict-transport-security": "max-age=63072000" });
          h.append("set-cookie", "sid=abc; Secure; HttpOnly");
          return new Response("<meta http-equiv='content-security-policy' content=\"object-src 'none'\">", { headers: h });
        },
        "http://site.example.org/": redirect("https://site.example.org/"),
      },
    );
    const facts = await scan(new URL("https://site.example.org/"), net);
    expect(facts.finalUrl).toBe("https://www.site.example.org/");
    expect(facts.hops).toHaveLength(2);
    expect(facts.cookies[0]).toEqual({ name: "sid", attributes: ["Secure", "HttpOnly"] });
    expect(facts.metaCsp).toBe("object-src 'none'");
    expect(facts.httpsRedirect.redirectsToHttps).toBe(true);
    expect(facts.headers.find(([k]) => k === "set-cookie")).toBeUndefined();
  });
});

describe("API origin check", () => {
  const req = (h: Record<string, string>) => new Request("https://audit.example.org/api/scan", { method: "POST", headers: h });
  it("accepts its own pages only", () => {
    expect(sameOrigin(req({ origin: "https://audit.example.org", "sec-fetch-site": "same-origin" }))).toBe(true);
    expect(sameOrigin(req({ origin: "https://evil.example.net", "sec-fetch-site": "cross-site" }))).toBe(false);
    expect(sameOrigin(req({ origin: "https://evil.example.net" }))).toBe(false);
    expect(sameOrigin(req({}))).toBe(false);
  });
});

describe("bare host with a port", () => {
  it("treats host:port as a host, then refuses the port", () => {
    expect(code(() => parseTarget("example.com:8080"))).toBe("bad-port");
    expect(code(() => parseTarget("localhost:3000"))).toBe("bad-port");
    expect(code(() => parseTarget("example.com:443"))).toBe("ok");
    expect(code(() => parseTarget("mailto:a@example.com"))).toBe("bad-scheme");
    expect(code(() => parseTarget("javascript:alert(1)"))).toBe("bad-scheme");
  });
});

describe("DoH fallback", () => {
  it("tries the next resolver when one fails", async () => {
    const { dohResolver } = await import("../src/server/ssrf");
    const seen: string[] = [];
    const fake = (async (u: string) => {
      seen.push(new URL(u).host);
      if (u.startsWith("https://bad.example")) throw new Error("reset");
      return new Response(JSON.stringify({ Status: 0, Answer: u.includes("type=A&") || u.endsWith("type=A") ? [{ type: 1, data: "93.184.215.14" }] : [] }));
    }) as unknown as typeof fetch;
    const r = dohResolver(fake, ["https://bad.example/dns-query", "https://good.example/resolve"]);
    expect(await r("example.org", new AbortController().signal)).toEqual(["93.184.215.14"]);
    expect(seen).toContain("bad.example");
  });

  it("fails closed when every resolver fails", async () => {
    const { dohResolver } = await import("../src/server/ssrf");
    const fake = (async () => new Response("no", { status: 500 })) as unknown as typeof fetch;
    const r = dohResolver(fake, ["https://a.example/dns-query"]);
    expect(await asyncCode(r("example.org", new AbortController().signal))).toBe("dns-failed");
  });
});

import { describe, expect, it, vi } from "vitest";
import { checkPassword, MAX_PASSWORD, parseRange, rangeUrl, sha1Hex, splitHash, windowAround } from "../src/shared/pwned";

// SHA-1("password") is a published test value (it is the HIBP docs' own example).
const PASSWORD_HASH = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";

describe("sha1Hex", () => {
  it("hashes known values to upper-case hex", async () => {
    expect(await sha1Hex("password")).toBe(PASSWORD_HASH);
    expect(await sha1Hex("")).toBe("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709");
    expect(await sha1Hex("abc")).toBe("A9993E364706816ABA3E25717850C26C9CD0D89D");
  });

  it("hashes the UTF-8 bytes, so accents and emoji work", async () => {
    // SHA-1 of the UTF-8 encoding of "pässwörd"
    const bytes = new TextEncoder().encode("pässwörd");
    const want = [...new Uint8Array(await crypto.subtle.digest("SHA-1", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    expect(await sha1Hex("pässwörd")).toBe(want);
    expect(await sha1Hex("pässwörd")).not.toBe(await sha1Hex("passwörd"));
  });
});

describe("splitHash and rangeUrl", () => {
  it("splits 5 + 35", () => {
    expect(splitHash(PASSWORD_HASH.toLowerCase())).toEqual({ prefix: "5BAA6", suffix: "1E4C9B93F3F0682250B6CF8331B7EE68FD8" });
  });

  it("refuses anything that is not a 40-char hash", () => {
    expect(() => splitHash("5BAA6")).toThrow();
    expect(() => splitHash("Z".repeat(40))).toThrow();
  });

  it("only ever builds a URL from a 5-char hex prefix", () => {
    expect(rangeUrl("5BAA6")).toBe("https://api.pwnedpasswords.com/range/5BAA6");
    for (const bad of ["5BAA", "5BAA61", "5baa6", "../x1", "5BAA6?q=1", PASSWORD_HASH]) expect(() => rangeUrl(bad)).toThrow();
  });
});

describe("parseRange", () => {
  const body = ["1E4C9B93F3F0682250B6CF8331B7EE68FD8:52373976", "0018A45C4D1DEF81644B54AB7F969B88D65:1", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0", "", "junk line", "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2"].join("\r\n");

  it("separates real lines from padding and sorts them", () => {
    const r = parseRange(body);
    expect(r.returned).toBe(4);
    expect(r.padding).toBe(1);
    expect(r.entries.map((e) => e.suffix)).toEqual(["0018A45C4D1DEF81644B54AB7F969B88D65", "00D4F6E8FA6EECAD2A3AA415EEC418D38EC", "1E4C9B93F3F0682250B6CF8331B7EE68FD8"]);
    expect(r.entries[2].count).toBe(52373976);
  });

  it("rejects an empty or oversized reply", () => {
    expect(() => parseRange("")).toThrow();
    expect(() => parseRange("<html>error</html>")).toThrow();
    expect(() => parseRange("A".repeat(300 * 1024))).toThrow();
  });
});

describe("windowAround", () => {
  const entries = ["10", "20", "30", "40", "50", "60", "70", "80", "90"].map((n) => ({ suffix: n.padEnd(35, "0"), count: 1 }));

  it("centres on a found suffix and marks it", () => {
    const w = windowAround(entries, "50".padEnd(35, "0"), 5);
    expect(w.map((r) => r.suffix.slice(0, 2))).toEqual(["30", "40", "50", "60", "70"]);
    expect(w.filter((r) => r.mine)).toHaveLength(1);
    expect(w[2].mine).toBe(true);
  });

  it("inserts a placeholder where a missing suffix would sit", () => {
    const w = windowAround(entries, "55".padEnd(35, "0"), 5);
    const mine = w.find((r) => r.mine)!;
    expect(mine.count).toBe(0);
    expect(w.map((r) => r.suffix.slice(0, 2))).toEqual(["40", "50", "55", "60", "70"]);
  });

  it("stays in range at both ends", () => {
    expect(windowAround(entries, "00".padEnd(35, "0"), 5)[0].mine).toBe(true);
    expect(windowAround(entries, "FF".padEnd(35, "F"), 5).at(-1)!.mine).toBe(true);
    expect(windowAround(entries, "FF".padEnd(35, "F"), 5)).toHaveLength(5);
  });
});

describe("checkPassword", () => {
  it("sends only the 5-char prefix and matches locally", async () => {
    const fetchRange = vi.fn(async (_prefix: string) => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:52373976\n0018A45C4D1DEF81644B54AB7F969B88D65:1\nABCDEABCDEABCDEABCDEABCDEABCDEABCDE:0");
    const r = await checkPassword("password", fetchRange);
    expect(fetchRange).toHaveBeenCalledTimes(1);
    expect(fetchRange.mock.calls[0][0]).toBe("5BAA6");
    expect(r).toMatchObject({ prefix: "5BAA6", count: 52373976, returned: 3, real: 2, padding: 1 });
  });

  it("never passes the password or the full hash to the network layer", async () => {
    const seen: string[] = [];
    await checkPassword("correct horse battery staple", async (p) => {
      seen.push(p);
      return "0018A45C4D1DEF81644B54AB7F969B88D65:1";
    });
    const full = await sha1Hex("correct horse battery staple");
    expect(seen).toEqual([full.slice(0, 5)]);
    expect(seen.join()).not.toContain("horse");
    expect(seen.join()).not.toContain(full.slice(5));
  });

  it("reports 0 for a password not in the reply", async () => {
    const r = await checkPassword("password", async () => "0018A45C4D1DEF81644B54AB7F969B88D65:1");
    expect(r.count).toBe(0);
    expect(r.window.find((w) => w.mine)?.suffix).toBe(r.suffix);
  });

  it("refuses empty and over-long input without a request", async () => {
    const fetchRange = vi.fn(async () => "");
    await expect(checkPassword("", fetchRange)).rejects.toThrow();
    await expect(checkPassword("x".repeat(MAX_PASSWORD + 1), fetchRange)).rejects.toThrow();
    expect(fetchRange).not.toHaveBeenCalled();
  });
});

describe("head (what a real check shows)", () => {
  it("never includes your own suffix", async () => {
    const r = await checkPassword("password", async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:52373976\n0018A45C4D1DEF81644B54AB7F969B88D65:1\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2");
    expect(r.head!.map((x) => x.suffix)).not.toContain(r.suffix);
    expect(r.head!.length).toBe(2);
  });
});

// Address checks for the SSRF guard.
// Every address the scanner is about to connect to goes through isBlockedAddress().
// The rule is "allow only globally routable unicast": anything private, loopback,
// link-local, shared, documentation, multicast or reserved is refused, and IPv6 forms
// that embed an IPv4 address (mapped, NAT64, 6to4, Teredo) are refused outright or
// unwrapped and checked as IPv4.

/** Parse a dotted-quad IPv4 string (already normalised by the URL parser or DNS). */
export function parseIPv4(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out;
}

/** Expand an IPv6 string into eight 16-bit groups. Handles "::" and a trailing dotted IPv4. */
export function parseIPv6(input: string): number[] | null {
  let ip = input.trim().toLowerCase();
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1);
  // Zone IDs (fe80::1%eth0) only make sense for link-local, which is blocked anyway.
  if (ip.includes("%")) return null;
  if (!/^[0-9a-f:.]+$/.test(ip)) return null;

  // A trailing dotted IPv4 (::ffff:127.0.0.1) becomes two hex groups first.
  const lastColon = ip.lastIndexOf(":");
  const maybeV4 = ip.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    const v4 = parseIPv4(maybeV4);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    ip = ip.slice(0, lastColon + 1) + hi + ":" + lo;
  }

  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const toGroups = (s: string) => (s === "" ? [] : s.split(":"));
  const head = toGroups(halves[0]);
  const rest = halves.length === 2 ? toGroups(halves[1]) : [];
  const tail: number[] = [];
  const need = 8;
  let groups: string[];
  if (halves.length === 2) {
    const fill = need - head.length - rest.length;
    if (fill < 0) return null;
    groups = [...head, ...Array(fill).fill("0"), ...rest];
  } else {
    groups = head;
  }
  if (groups.length !== need) return null;
  const nums: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return [...nums, ...tail];
}

function inV4(a: number[], base: [number, number, number, number], bits: number): boolean {
  const ip = ((a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]) >>> 0;
  const b = ((base[0] << 24) | (base[1] << 16) | (base[2] << 8) | base[3]) >>> 0;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ip & mask) === (b & mask);
}

// IANA IPv4 Special-Purpose Address Registry (RFC 6890 and updates), plus multicast and class E.
const V4_BLOCKED: Array<[[number, number, number, number], number, string]> = [
  [[0, 0, 0, 0], 8, "this network"],
  [[10, 0, 0, 0], 8, "private network address"],
  [[100, 64, 0, 0], 10, "carrier-grade NAT"],
  [[127, 0, 0, 0], 8, "loopback address (the server itself)"],
  [[169, 254, 0, 0], 16, "link-local address, where cloud metadata services live"],
  [[172, 16, 0, 0], 12, "private network address"],
  [[192, 0, 0, 0], 24, "IETF protocol assignments"],
  [[192, 0, 2, 0], 24, "documentation"],
  [[192, 88, 99, 0], 24, "6to4 relay anycast"],
  [[192, 168, 0, 0], 16, "private network address"],
  [[198, 18, 0, 0], 15, "benchmarking"],
  [[198, 51, 100, 0], 24, "documentation"],
  [[203, 0, 113, 0], 24, "documentation"],
  [[224, 0, 0, 0], 4, "multicast"],
  [[240, 0, 0, 0], 4, "reserved"],
];

export function v4BlockReason(ip: number[]): string | null {
  for (const [base, bits, why] of V4_BLOCKED) if (inV4(ip, base, bits)) return why;
  return null;
}

export function v6BlockReason(g: number[]): string | null {
  const allZeroUpTo = (n: number) => g.slice(0, n).every((x) => x === 0);
  if (g.every((x) => x === 0)) return "unspecified address";
  if (allZeroUpTo(7) && g[7] === 1) return "loopback";
  // ::ffff:a.b.c.d (IPv4-mapped) and ::a.b.c.d (IPv4-compatible, deprecated): check the IPv4 inside.
  if (allZeroUpTo(5) && (g[5] === 0xffff || g[5] === 0)) {
    const v4 = [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255];
    return v4BlockReason(v4) ?? (g[5] === 0 ? "IPv4-compatible address (deprecated)" : null);
  }
  // 64:ff9b::/96 and 64:ff9b:1::/48 NAT64: the IPv4 inside could be anything; refuse.
  if (g[0] === 0x64 && g[1] === 0xff9b) return "NAT64 translation prefix";
  if (g[0] === 0x100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return "discard-only prefix";
  if (g[0] === 0x2001 && g[1] === 0) return "Teredo tunnel";
  if (g[0] === 0x2001 && g[1] === 0xdb8) return "documentation";
  if (g[0] === 0x2002) return "6to4 tunnel";
  if ((g[0] & 0xfe00) === 0xfc00) return "unique local (private) address";
  if ((g[0] & 0xffc0) === 0xfe80) return "link-local";
  if ((g[0] & 0xffc0) === 0xfec0) return "site-local (deprecated)";
  if ((g[0] & 0xff00) === 0xff00) return "multicast";
  // Only 2000::/3 is allocated global unicast. Everything else is unallocated or special.
  if ((g[0] & 0xe000) !== 0x2000) return "not a global unicast address";
  return null;
}

/** Returns why an address is blocked, or null when it is a public address. Unparseable input is blocked. */
export function blockReason(address: string): string | null {
  const v4 = parseIPv4(address);
  if (v4) return v4BlockReason(v4);
  const v6 = parseIPv6(address);
  if (v6) return v6BlockReason(v6);
  return "not a valid IP address";
}

export function isIpLiteral(host: string): boolean {
  return parseIPv4(host) !== null || (host.startsWith("[") && host.endsWith("]"));
}

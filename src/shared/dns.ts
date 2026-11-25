// DNS-over-HTTPS from the browser, straight to public resolvers that send CORS headers.
// Only the domain name is sent; nothing goes through Header Audit's own server.
// 1.1.1.1 comes first because some ISPs hijack the cloudflare-dns.com name.

export const DOH = ["https://1.1.1.1/dns-query", "https://dns.google/resolve"];

interface Answer {
  type: number;
  data: string;
}

async function query(name: string, type: "TXT" | "MX", signal?: AbortSignal): Promise<Answer[]> {
  for (const ep of DOH) {
    try {
      const res = await fetch(`${ep}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: "application/dns-json" }, signal });
      if (!res.ok) continue;
      const body = (await res.json()) as { Status: number; Answer?: Answer[] };
      // 0 = found, 3 = name does not exist. Anything else is a resolver problem: try the next one.
      if (body.Status !== 0 && body.Status !== 3) continue;
      return body.Answer ?? [];
    } catch {
      if (signal?.aborted) throw new Error("The DNS lookup was cancelled.");
    }
  }
  throw new Error("The DNS lookup failed. Check your connection and try again.");
}

/** TXT data arrives as one or more quoted strings; a record is their concatenation. */
export function joinTxt(data: string): string {
  const parts = data.match(/"((?:[^"\\]|\\.)*)"/g);
  if (!parts) return data;
  return parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, "$1")).join("");
}

export function dohTxt(signal?: AbortSignal) {
  return async (name: string) => (await query(name, "TXT", signal)).filter((a) => a.type === 16).map((a) => joinTxt(a.data));
}

export function dohMx(signal?: AbortSignal) {
  return async (name: string) =>
    (await query(name, "MX", signal))
      .filter((a) => a.type === 15)
      .map((a) => a.data.split(/\s+/))
      .sort((a, b) => Number(a[0]) - Number(b[0]))
      .map((p) => (p[1] ?? p[0]).replace(/\.$/, ""));
}

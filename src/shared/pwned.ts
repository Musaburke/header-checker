// Pwned Passwords range check (k-anonymity). The password is hashed with SHA-1 on this device; only the
// first 5 of the 40 hex characters are sent. The reply lists every known suffix under that prefix and the
// match happens here. Nothing in this module logs, stores or sends the password or the full hash.
// API: https://haveibeenpwned.com/API/v3#PwnedPasswords

export const RANGE_URL = "https://api.pwnedpasswords.com/range/";
/** Generous cap: longer input is almost certainly a paste mistake, and hashing it is pointless. */
export const MAX_PASSWORD = 1024;
/** A padded reply held about 2,050 to 2,200 lines of 40 bytes or so in our checks; anything far bigger is not a real reply. */
export const MAX_REPLY_BYTES = 256 * 1024;
/** How many suffix rows the result shows around where yours sits. */
export const WINDOW = 7;

export interface RangeEntry {
  suffix: string;
  count: number;
}

export interface WindowRow {
  suffix: string;
  count: number;
  mine: boolean;
}

export interface PwnedResult {
  prefix: string;
  suffix: string;
  /** Times this exact password appears in the breach data; 0 when absent. */
  count: number;
  /** Lines in the reply, padding included. */
  returned: number;
  /** Lines that are real hashes (count above 0). */
  real: number;
  /** Lines the API added as padding (count 0) so every reply is about the same size. */
  padding: number;
  /** Real suffixes around where yours sits, sorted. When absent, a placeholder row marks the spot. */
  window: WindowRow[];
  /** The first real lines of the reply, never including yours. Real checks show these instead of the
   *  window, because rows next to yours (or yours with its count) would let a screenshot identify the hash. */
  head?: WindowRow[];
  checkedAt: string;
}

const HEX40 = /^[0-9A-F]{40}$/;
const PREFIX = /^[0-9A-F]{5}$/;
const LINE = /^([0-9A-F]{35}):(\d{1,12})$/;

export async function sha1Hex(text: string, subtle: SubtleCrypto = crypto.subtle): Promise<string> {
  const digest = await subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function splitHash(hash: string): { prefix: string; suffix: string } {
  const h = hash.toUpperCase();
  if (!HEX40.test(h)) throw new Error("Not a SHA-1 hash.");
  return { prefix: h.slice(0, 5), suffix: h.slice(5) };
}

/** The only URL this module ever builds. Refuses anything but a 5-character hex prefix. */
export function rangeUrl(prefix: string): string {
  if (!PREFIX.test(prefix)) throw new Error("A range prefix is exactly 5 hex characters.");
  return RANGE_URL + prefix;
}

/** Parse a range reply. Malformed lines are skipped; a reply with no valid line is rejected. */
export function parseRange(body: string): { entries: RangeEntry[]; returned: number; padding: number } {
  if (body.length > MAX_REPLY_BYTES) throw new Error("The reply was far larger than a real one.");
  const entries: RangeEntry[] = [];
  let returned = 0;
  let padding = 0;
  for (const raw of body.split(/\r?\n/)) {
    const m = LINE.exec(raw.trim().toUpperCase());
    if (!m) continue;
    returned++;
    const count = Number(m[2]);
    if (count === 0) padding++;
    else entries.push({ suffix: m[1], count });
  }
  if (!returned) throw new Error("The reply held no hash suffixes.");
  entries.sort((a, b) => (a.suffix < b.suffix ? -1 : a.suffix > b.suffix ? 1 : 0));
  return { entries, returned, padding };
}

/** Rows around where `suffix` sits in the sorted list. When it is absent, a count-0 row marks its place. */
export function windowAround(entries: RangeEntry[], suffix: string, size = WINDOW): WindowRow[] {
  let at = entries.findIndex((e) => e.suffix >= suffix);
  if (at === -1) at = entries.length;
  const found = entries[at]?.suffix === suffix;
  const rows: WindowRow[] = entries.map((e) => ({ suffix: e.suffix, count: e.count, mine: false }));
  if (found) rows[at].mine = true;
  else rows.splice(at, 0, { suffix, count: 0, mine: true });
  const half = Math.floor(size / 2);
  const start = Math.max(0, Math.min(at - half, rows.length - size));
  return rows.slice(start, start + size);
}

export async function checkPassword(password: string, fetchRange: (prefix: string) => Promise<string>, subtle?: SubtleCrypto): Promise<PwnedResult> {
  if (!password) throw new Error("Type a password to check.");
  if (password.length > MAX_PASSWORD) throw new Error(`That is longer than ${MAX_PASSWORD} characters.`);
  const { prefix, suffix } = splitHash(await sha1Hex(password, subtle));
  const { entries, returned, padding } = parseRange(await fetchRange(prefix));
  const hit = entries.find((e) => e.suffix === suffix);
  return {
    prefix,
    suffix,
    count: hit?.count ?? 0,
    returned,
    real: entries.length,
    padding,
    window: windowAround(entries, suffix),
    head: entries.filter((e) => e.suffix !== suffix).slice(0, WINDOW - 1).map((e) => ({ suffix: e.suffix, count: e.count, mine: false })),
    checkedAt: new Date().toISOString(),
  };
}

// SPF, DMARC and DKIM checks for a domain. DNS comes from a TXT lookup function, which in the
// browser is DNS-over-HTTPS (dns.ts) and in tests a fake. Rules: RFC 7208 (SPF), RFC 7489 (DMARC),
// RFC 6376 (DKIM); see docs/sources.md.

import type { Level } from "./csp";

export type TxtLookup = (name: string) => Promise<string[]>;

export interface EmailItem {
  level: Level;
  text: string;
}

export interface EmailCheck {
  id: "spf" | "dmarc" | "dkim" | "mx";
  name: string;
  level: Level;
  status: string;
  value: string | null;
  stops: string;
  found: string;
  details: EmailItem[];
  fix: string | null;
  fixNote?: string;
}

export interface EmailReport {
  domain: string;
  checkedAt: string;
  checks: EmailCheck[];
  letter: string;
  verdict: string;
}

export function normaliseDomain(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^[a-z]+:\/\//, "").replace(/^[^@]*@/, "").split(/[/?#:]/)[0].replace(/\.$/, "");
  if (s.length > 253 || !/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}[a-z0-9]$/.test(s)) return null;
  return s;
}

// ---------- SPF ----------

export interface SpfTerm {
  qualifier: "+" | "-" | "~" | "?";
  mechanism: string;
  value: string;
}

export function parseSpf(record: string): SpfTerm[] {
  return record
    .trim()
    .split(/\s+/)
    .slice(1)
    .map((t) => {
      const q = "+-~?".includes(t[0]) ? (t[0] as SpfTerm["qualifier"]) : "+";
      const body = "+-~?".includes(t[0]) ? t.slice(1) : t;
      const m = /^([a-z0-9]+)([:=/](.*))?$/i.exec(body);
      return { qualifier: q, mechanism: (m?.[1] ?? body).toLowerCase(), value: m?.[3] ?? "" };
    });
}

const LOOKUP_TERMS = new Set(["include", "a", "mx", "ptr", "exists", "redirect"]);

/** Count DNS lookups the way receivers do, following include: and redirect= (RFC 7208 §4.6.4). */
export async function countSpfLookups(record: string, txt: TxtLookup, depth = 0, seen = new Set<string>()): Promise<number> {
  let n = 0;
  for (const t of parseSpf(record)) {
    if (!LOOKUP_TERMS.has(t.mechanism)) continue;
    n++;
    if ((t.mechanism === "include" || t.mechanism === "redirect") && t.value && depth < 4 && !seen.has(t.value) && n < 12) {
      seen.add(t.value);
      const inner = (await txt(t.value).catch(() => [])).find((r) => /^v=spf1(\s|$)/i.test(r));
      if (inner) n += await countSpfLookups(inner, txt, depth + 1, seen);
    }
  }
  return n;
}

export async function checkSpf(domain: string, txt: TxtLookup): Promise<EmailCheck> {
  const base = {
    id: "spf" as const,
    name: "SPF",
    stops: "Lists the servers allowed to send mail for this domain, so receivers can spot mail from anywhere else.",
  };
  const records = (await txt(domain)).filter((r) => /^v=spf1(\s|$)/i.test(r));
  if (!records.length) {
    return { ...base, level: "fail", status: "Missing", value: null, found: "No SPF record, so any server can claim to send mail as this domain.", details: [], fix: `${domain}.  TXT  "v=spf1 include:<your mail provider> -all"`, fixNote: "Your provider's help pages give the exact include. If the domain sends no mail at all, publish v=spf1 -all." };
  }
  if (records.length > 1) {
    return { ...base, level: "fail", status: "Two records", value: records.join("\n"), found: "More than one SPF record is published. Receivers treat that as an error and ignore SPF entirely.", details: [], fix: `${domain}.  TXT  "${mergeSpf(records)}"`, fixNote: "Merge them into one record and delete the others." };
  }
  const record = records[0];
  const terms = parseSpf(record);
  const details: EmailItem[] = [];
  let level: Level = "pass";
  const worse = (l: Level) => {
    if (l === "fail" || (l === "warn" && level === "pass")) level = l;
  };

  const all = terms.find((t) => t.mechanism === "all");
  const redirect = terms.find((t) => t.mechanism === "redirect");
  let status = "";
  if (all?.qualifier === "-") {
    details.push({ level: "pass", text: "-all: mail from any other server should be rejected." });
    status = "Strict (-all)";
  } else if (all?.qualifier === "~") {
    details.push({ level: "pass", text: "~all: mail from other servers is marked as suspicious. Fine when DMARC is set to quarantine or reject." });
    status = "Soft (~all)";
  } else if (all?.qualifier === "?") {
    details.push({ level: "fail", text: "?all: other servers are neither allowed nor refused, so SPF protects nothing." });
    worse("fail");
    status = "Neutral (?all)";
  } else if (all?.qualifier === "+") {
    details.push({ level: "fail", text: "+all: every server on the internet is allowed to send as this domain." });
    worse("fail");
    status = "Allows everyone";
  } else if (redirect) {
    details.push({ level: "info", text: `Policy comes from ${redirect.value} via redirect=.` });
    status = "Redirected";
  } else {
    details.push({ level: "warn", text: "No all at the end, so mail from unlisted servers gets a neutral result." });
    worse("warn");
    status = "No ending";
  }

  if (terms.some((t) => t.mechanism === "ptr")) {
    details.push({ level: "warn", text: "ptr is slow, unreliable and deprecated by RFC 7208. Replace it with ip4:, ip6: or include:." });
    worse("warn");
  }
  const lookups = await countSpfLookups(record, txt);
  if (lookups > 10) {
    details.push({ level: "fail", text: `${lookups} DNS lookups. The limit is 10; past it receivers return an error and SPF fails for real mail too.` });
    worse("fail");
  } else {
    details.push({ level: lookups >= 9 ? "warn" : "pass", text: `${lookups} of the 10 allowed DNS lookups used.` });
    if (lookups >= 9) worse("warn");
  }
  const includes = terms.filter((t) => t.mechanism === "include").map((t) => t.value);
  if (includes.length) details.push({ level: "info", text: `Sends through: ${includes.join(", ")}.` });

  const found = level === "pass" ? "One valid record that ends by refusing or flagging unknown senders." : details.filter((d) => d.level === "fail" || d.level === "warn").map((d) => d.text)[0];
  const fixed = [...record.trim().split(/\s+/).filter((t) => !/^[-~?+]?all$/i.test(t) && !/^[-~?+]?ptr(:\S*)?$/i.test(t)), "-all"].join(" ");
  return { ...base, level, status, value: record, found, details, fix: level === "pass" ? null : `${domain}.  TXT  "${fixed}"`, fixNote: lookups > 10 ? "To get under 10 lookups, replace include: entries with the ip4:/ip6: ranges they stand for, or drop providers you no longer use." : undefined };
}

function mergeSpf(records: string[]): string {
  const terms = new Set<string>();
  for (const r of records) for (const t of r.split(/\s+/).slice(1)) if (!/^[-~?+]?all$/i.test(t)) terms.add(t);
  return `v=spf1 ${[...terms].join(" ")} -all`;
}

// ---------- DMARC ----------

export function parseTags(record: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const part of record.split(";")) {
    const i = part.indexOf("=");
    if (i === -1) continue;
    const k = part.slice(0, i).trim().toLowerCase();
    if (k && !m.has(k)) m.set(k, part.slice(i + 1).trim());
  }
  return m;
}

export async function checkDmarc(domain: string, txt: TxtLookup): Promise<EmailCheck> {
  const base = {
    id: "dmarc" as const,
    name: "DMARC",
    stops: "Tells receivers what to do with mail that fails SPF and DKIM for this domain, and is the only check tied to the From address people see.",
  };
  const name = `_dmarc.${domain}`;
  const records = (await txt(name)).filter((r) => /^v=DMARC1\s*(;|$)/i.test(r));
  const suggested = `${name}.  TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}"`;
  if (!records.length) return { ...base, level: "fail", status: "Missing", value: null, found: "No DMARC record, so mail forging this domain in the From line is delivered as normal.", details: [], fix: suggested, fixNote: "Start with p=none and a rua address to read reports for a few weeks, then move to quarantine and reject." };
  if (records.length > 1) return { ...base, level: "fail", status: "Two records", value: records.join("\n"), found: "More than one DMARC record is published, so receivers ignore DMARC.", details: [], fix: suggested };

  const record = records[0];
  const tags = parseTags(record);
  const p = (tags.get("p") ?? "").toLowerCase();
  const sp = tags.get("sp")?.toLowerCase();
  const pct = Number(tags.get("pct") ?? "100");
  const rua = tags.get("rua");
  const details: EmailItem[] = [];
  let level: Level = "pass";
  let status = "";

  if (p === "reject") {
    details.push({ level: "pass", text: "p=reject: forged mail is refused outright." });
    status = "Reject";
  } else if (p === "quarantine") {
    details.push({ level: "pass", text: "p=quarantine: forged mail goes to spam." });
    status = "Quarantine";
  } else if (p === "none") {
    details.push({ level: "warn", text: "p=none: reports only. Forged mail is still delivered." });
    level = "warn";
    status = "Monitor only";
  } else {
    details.push({ level: "fail", text: `p=${p || "(missing)"} isn't valid, so the record is ignored.` });
    level = "fail";
    status = "Invalid";
  }
  if (sp && sp !== p) {
    const weak = sp === "none" && p !== "none";
    details.push({ level: weak ? "warn" : "info", text: `sp=${sp}: subdomains get a ${weak ? "weaker " : ""}different policy.` });
    if (weak && level === "pass") level = "warn";
  }
  if (Number.isFinite(pct) && pct < 100) {
    details.push({ level: "warn", text: `pct=${pct}: the policy applies to only ${pct}% of failing mail.` });
    if (level === "pass") level = "warn";
  }
  if (rua) details.push({ level: "pass", text: `Aggregate reports go to ${rua}.` });
  else {
    details.push({ level: "warn", text: "No rua= address, so nobody sees who is sending as this domain." });
    if (level === "pass") level = "warn";
  }
  const adkim = tags.get("adkim")?.toLowerCase();
  const aspf = tags.get("aspf")?.toLowerCase();
  if (adkim === "s" || aspf === "s") details.push({ level: "info", text: "Strict alignment is on: the signing and sending domains must match exactly." });

  const nextP = p === "none" ? "quarantine" : p === "quarantine" || p === "reject" ? p : "quarantine";
  const fixRecord = `v=DMARC1; p=${nextP}${rua ? `; rua=${rua}` : `; rua=mailto:dmarc@${domain}`}`;
  const found = level === "pass" ? `Enforced at ${status.toLowerCase()}, with reports switched on.` : details.filter((d) => d.level !== "pass" && d.level !== "info").map((d) => d.text)[0];
  return { ...base, level, status, value: record, found, details, fix: level === "pass" ? null : `${name}.  TXT  "${fixRecord}"`, fixNote: p === "none" ? "Read the reports first so you know every service that sends for you, then tighten the policy." : undefined };
}

// ---------- DKIM ----------

/** DKIM selectors can't be listed, so we try the ones common providers use. */
export const COMMON_SELECTORS = [
  "google", "selector1", "selector2", "default", "k1", "k2", "k3", "s1", "s2", "dkim", "mail", "smtp",
  "fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "zoho", "mxvault", "mandrill", "mailjet",
  "everlytickey1", "cm", "sig1", "key1", "dk", "20230601", "20221208", "20210112", "mte1", "pm", "scph0123",
];

export function dkimKeyBits(record: string): number | null {
  const p = parseTags(record).get("p");
  if (!p) return null;
  const len = p.replace(/\s/g, "").length;
  // Base64 length of an RSA SubjectPublicKeyInfo: ~216 chars for 1024-bit, ~392 for 2048-bit.
  if (len < 100) return null; // ed25519 keys are 44 chars and have no RSA size.
  if (len < 250) return 1024;
  if (len < 450) return 2048;
  return 4096;
}

export async function checkDkim(domain: string, txt: TxtLookup, selectors = COMMON_SELECTORS): Promise<EmailCheck> {
  const base = {
    id: "dkim" as const,
    name: "DKIM",
    stops: "Signs each message so receivers can tell it really came from this domain and wasn't changed on the way.",
  };
  const results = await Promise.all(
    selectors.map(async (s) => {
      const recs = await txt(`${s}._domainkey.${domain}`).catch(() => []);
      const rec = recs.find((r) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(r));
      return rec ? { selector: s, record: rec } : null;
    }),
  );
  const found = results.filter((r): r is { selector: string; record: string } => r !== null);
  if (!found.length) {
    return {
      ...base,
      level: "info",
      status: "Not found",
      value: null,
      found: `No key at the ${selectors.length} common selectors. That doesn't mean DKIM is off: selectors are private names. Paste a message's headers below and look for s= in DKIM-Signature.`,
      details: [],
      fix: null,
    };
  }
  const details: EmailItem[] = [];
  let level: Level = "pass";
  for (const f of found) {
    const tags = parseTags(f.record);
    const p = tags.get("p") ?? "";
    const k = (tags.get("k") ?? "rsa").toLowerCase();
    const bits = dkimKeyBits(f.record);
    if (!p) details.push({ level: "info", text: `${f.selector}: key revoked (empty p=).` });
    else if (k === "ed25519") details.push({ level: "pass", text: `${f.selector}: Ed25519 key.` });
    else if (bits !== null && bits < 2048) {
      details.push({ level: "warn", text: `${f.selector}: ${bits}-bit RSA key. 2048-bit is the current advice.` });
      level = "warn";
    } else details.push({ level: "pass", text: `${f.selector}: ${bits ?? "?"}-bit RSA key.` });
  }
  return {
    ...base,
    level,
    status: `${found.length} key${found.length === 1 ? "" : "s"} found`,
    value: found.map((f) => `${f.selector}._domainkey: ${f.record.slice(0, 60)}${f.record.length > 60 ? "…" : ""}`).join("\n"),
    found: level === "pass" ? `Published at ${found.map((f) => f.selector).join(", ")}.` : "A key shorter than 2048 bits is published.",
    details,
    fix: level === "pass" ? null : "Rotate to a 2048-bit key in your mail provider's settings, publish it under a new selector, then remove the old one.",
  };
}

// ---------- MX ----------

export async function checkMx(domain: string, mx: TxtLookup): Promise<EmailCheck> {
  const hosts = await mx(domain);
  return {
    id: "mx",
    name: "Mail servers (MX)",
    level: "info",
    status: hosts.length ? `${hosts.length} server${hosts.length === 1 ? "" : "s"}` : "None",
    value: hosts.length ? hosts.join("\n") : null,
    stops: "Says where mail for this domain is delivered. Shown for context; it isn't graded.",
    found: hosts.length ? `Mail is received by ${hosts.slice(0, 3).join(", ")}${hosts.length > 3 ? " and others" : ""}.` : "This domain receives no mail. If it sends none either, lock it down with v=spf1 -all and p=reject.",
    details: [],
    fix: null,
  };
}

export async function checkDomain(domain: string, txt: TxtLookup, mx: TxtLookup): Promise<EmailReport> {
  const [spf, dmarc, dkim, mxc] = await Promise.all([checkSpf(domain, txt), checkDmarc(domain, txt), checkDkim(domain, txt), checkMx(domain, mx)]);
  const checks = [spf, dmarc, dkim, mxc];
  const fails = [spf, dmarc].filter((c) => c.level === "fail").length;
  const warns = [spf, dmarc, dkim].filter((c) => c.level === "warn").length;
  let letter = "A";
  if (dmarc.level === "fail") letter = spf.level === "fail" ? "F" : "D";
  else if (spf.level === "fail") letter = "C";
  else if (warns) letter = warns >= 3 ? "C" : "B";
  if (letter === "A" && dmarc.status === "Reject" && spf.level === "pass" && dkim.level === "pass") letter = "A+";
  const verdict =
    fails === 2
      ? "Anyone can send mail that looks like it comes from this domain."
      : dmarc.level === "fail"
        ? "No DMARC, so forged mail using this domain in the From line still gets delivered."
        : dmarc.status === "Monitor only"
          ? "Forgeries are reported but still delivered. The next step is quarantine."
          : spf.level === "fail"
            ? "DMARC is on, but SPF needs fixing so real mail keeps passing."
            : warns
              ? "Forged mail using this domain should be stopped. A few settings could be tighter."
              : "Forged mail using this domain should be stopped.";
  return { domain, checkedAt: new Date().toISOString(), checks, letter, verdict };
}

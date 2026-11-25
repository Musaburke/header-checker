// Reads an email's raw headers and explains what they show. Runs only in the browser: the pasted
// text is never sent anywhere. Formats: RFC 5322 (headers), RFC 8601 (Authentication-Results),
// RFC 5321 (Received). See docs/sources.md.

import type { Level } from "./csp";

export interface Header {
  name: string;
  value: string;
}

export interface Hop {
  from: string;
  fromIp: string | null;
  by: string;
  with: string;
  date: Date | null;
  /** Seconds since the previous hop, when both dates parse. */
  delay: number | null;
  raw: string;
}

export interface AuthResult {
  method: "spf" | "dkim" | "dmarc" | "arc" | "compauth";
  result: string;
  /** e.g. header.from, smtp.mailfrom, header.d */
  props: Record<string, string>;
}

export interface Address {
  display: string;
  email: string;
  domain: string;
}

export interface Signal {
  level: Level;
  title: string;
  text: string;
}

export interface PhishReport {
  headers: Header[];
  hops: Hop[];
  auth: AuthResult[];
  authBy: string | null;
  from: Address | null;
  replyTo: Address | null;
  returnPath: Address | null;
  sender: Address | null;
  messageIdDomain: string | null;
  subject: string | null;
  date: string | null;
  dkimDomains: string[];
  signals: Signal[];
  verdict: { level: Level; title: string; text: string };
}

export const MAX_INPUT = 200_000;

/** Split raw text into unfolded headers. Stops at the first blank line (the body). */
export function parseHeaders(raw: string): Header[] {
  const text = raw.replace(/\r\n?/g, "\n").replace(/^\s+/, "");
  const out: Header[] = [];
  for (const line of text.split("\n")) {
    if (line.trim() === "") {
      if (out.length) break;
      continue;
    }
    if (/^[ \t]/.test(line) && out.length) {
      out[out.length - 1].value += " " + line.trim();
      continue;
    }
    const i = line.indexOf(":");
    if (i <= 0 || /\s/.test(line.slice(0, i))) continue;
    out.push({ name: line.slice(0, i).trim(), value: line.slice(i + 1).trim() });
  }
  return out;
}

const all = (hs: Header[], name: string) => hs.filter((h) => h.name.toLowerCase() === name);
const first = (hs: Header[], name: string) => all(hs, name)[0]?.value ?? null;

export function parseAddress(value: string | null): Address | null {
  if (!value) return null;
  const angle = /<([^<>\s]+@[^<>\s]+)>/.exec(value);
  const bare = /([^\s<>"(),;:]+@[^\s<>"(),;:]+)/.exec(value);
  const email = (angle?.[1] ?? bare?.[1] ?? "").toLowerCase();
  if (!email.includes("@")) return null;
  let display = angle ? value.slice(0, value.indexOf("<")).trim() : "";
  display = display.replace(/^"(.*)"$/, "$1").replace(/\\"/g, '"').trim();
  return { display, email, domain: email.split("@")[1].replace(/[>.]+$/, "") };
}

// Second-level suffixes where the registrable name is three labels (example.co.uk).
const SECOND_LEVEL = new Set(["co", "com", "org", "net", "ac", "gov", "edu", "ltd", "plc", "me", "nhs", "sch", "police", "mod", "ne", "or", "go"]);

/** A close-enough "organisational domain" for alignment: mail.paypal.co.uk -> paypal.co.uk. */
export function orgDomain(domain: string): string {
  const labels = domain.toLowerCase().replace(/\.$/, "").split(".");
  if (labels.length <= 2) return labels.join(".");
  const tld = labels[labels.length - 1];
  const sld = labels[labels.length - 2];
  if (tld.length === 2 && SECOND_LEVEL.has(sld)) return labels.slice(-3).join(".");
  return labels.slice(-2).join(".");
}

export function parseReceived(value: string): Omit<Hop, "delay"> {
  const semi = value.lastIndexOf(";");
  const main = semi === -1 ? value : value.slice(0, semi);
  const dateText = semi === -1 ? "" : value.slice(semi + 1).trim();
  const from = /\bfrom\s+(\S+)/i.exec(main)?.[1] ?? "";
  const by = /\bby\s+(\S+)/i.exec(main)?.[1] ?? "";
  const withProto = /\bwith\s+(\S+)/i.exec(main)?.[1] ?? "";
  const ip = /\[(IPv6:)?([0-9a-f:.]+)\]/i.exec(main)?.[2] ?? /\((?:[^()]*\s)?(\d{1,3}(?:\.\d{1,3}){3})\)/.exec(main)?.[1] ?? null;
  const d = dateText ? new Date(dateText.replace(/\s*\([^)]*\)\s*$/, "")) : null;
  return { from, fromIp: ip, by, with: withProto, date: d && !Number.isNaN(d.getTime()) ? d : null, raw: value };
}

export function parseAuthResults(value: string): { authBy: string; results: AuthResult[] } {
  const parts = value.split(";").map((s) => s.trim()).filter(Boolean);
  const authBy = (parts.shift() ?? "").split(/\s+/)[0];
  const results: AuthResult[] = [];
  for (const p of parts) {
    const m = /^(spf|dkim|dmarc|arc|compauth)\s*=\s*([a-z]+)/i.exec(p);
    if (!m) continue;
    const props: Record<string, string> = {};
    for (const pm of p.matchAll(/([a-z]+\.[a-z-]+)\s*=\s*("[^"]*"|[^\s;()]+)/gi)) props[pm[1].toLowerCase()] = pm[2].replace(/^"|"$/g, "");
    results.push({ method: m[1].toLowerCase() as AuthResult["method"], result: m[2].toLowerCase(), props });
  }
  return { authBy, results };
}

export function analyseHeaders(raw: string): PhishReport {
  const headers = parseHeaders(raw.slice(0, MAX_INPUT));
  const signals: Signal[] = [];
  const add = (level: Level, title: string, text: string) => signals.push({ level, title, text });

  // Received: newest first in the message, so reverse for the route from sender to you.
  const hops: Hop[] = all(headers, "received")
    .map((h) => parseReceived(h.value))
    .reverse()
    .map((h) => ({ ...h, delay: null }));
  for (let i = 1; i < hops.length; i++) {
    const a = hops[i - 1].date;
    const b = hops[i].date;
    if (a && b) hops[i].delay = Math.round((b.getTime() - a.getTime()) / 1000);
  }

  // The receiving server's Authentication-Results is the topmost one. Lower ones can be forged by the sender.
  const arHeader = first(headers, "authentication-results");
  const { authBy, results: auth } = arHeader ? parseAuthResults(arHeader) : { authBy: null, results: [] as AuthResult[] };

  const from = parseAddress(first(headers, "from"));
  const replyTo = parseAddress(first(headers, "reply-to"));
  const returnPath = parseAddress(first(headers, "return-path"));
  const sender = parseAddress(first(headers, "sender"));
  const mid = first(headers, "message-id");
  const messageIdDomain = mid ? (/@([^>\s]+)>?/.exec(mid)?.[1] ?? null)?.toLowerCase() ?? null : null;
  const dkimDomains = all(headers, "dkim-signature").map((h) => /\bd=([^;\s]+)/i.exec(h.value)?.[1]?.toLowerCase()).filter((d): d is string => !!d);

  const get = (m: AuthResult["method"]) => auth.find((a) => a.method === m);
  const dmarc = get("dmarc");
  const spf = get("spf");
  const dkim = auth.filter((a) => a.method === "dkim");

  if (!headers.length) {
    return { headers, hops, auth, authBy, from, replyTo, returnPath, sender, messageIdDomain, subject: null, date: null, dkimDomains, signals, verdict: { level: "info", title: "Nothing to read", text: "Paste the full headers: everything above the first blank line of the original message." } };
  }

  // Authentication
  if (!arHeader) add("warn", "No authentication results", "There is no Authentication-Results header, so we can't see whether the receiving server checked SPF, DKIM or DMARC. Some mail apps strip it.");
  if (dmarc) {
    if (dmarc.result === "pass") add("pass", "DMARC passed", `The From domain ${dmarc.props["header.from"] ?? from?.domain ?? ""} was confirmed by SPF or DKIM.`);
    else if (dmarc.result === "fail") add("fail", "DMARC failed", `Nothing confirms this message came from ${dmarc.props["header.from"] ?? from?.domain ?? "the From domain"}. A forged From line looks exactly like this.`);
    else add("warn", `DMARC ${dmarc.result}`, dmarc.result === "none" ? "The From domain publishes no DMARC policy, so a forgery wouldn't be caught here." : "The DMARC check didn't give a clear answer.");
  } else if (arHeader) add("warn", "No DMARC result", "The receiving server didn't record a DMARC check.");

  if (spf) {
    const mf = spf.props["smtp.mailfrom"];
    if (spf.result === "pass") add("pass", "SPF passed", `The sending server is allowed to send for ${mf ? (mf.includes("@") ? mf.split("@")[1] : mf) : "the envelope domain"}.`);
    else if (spf.result === "fail" || spf.result === "softfail") add(spf.result === "fail" ? "fail" : "warn", `SPF ${spf.result}`, "The server that sent this isn't on the sending domain's list.");
    else add("info", `SPF ${spf.result}`, "SPF gave no clear answer.");
  }
  if (dkim.length) {
    const passed = dkim.filter((d) => d.result === "pass");
    if (passed.length) add("pass", "DKIM signature valid", `Signed by ${passed.map((d) => (d.props["header.d"] ?? d.props["header.i"] ?? "?").replace(/^.*@/, "")).join(", ")} and unchanged since.`);
    else add("warn", `DKIM ${dkim[0].result}`, "No valid signature, so the message may have been changed or wasn't signed by the domain.");
  }

  // Addresses
  if (from) {
    const fromOrg = orgDomain(from.domain);
    const embedded = /[^\s<>"]+@[^\s<>"]+\.[a-z]{2,}/i.exec(from.display)?.[0]?.toLowerCase();
    if (embedded && embedded !== from.email) add("fail", "Display name hides a different address", `The name shown is "${from.display}", but the real address is ${from.email}.`);
    if (replyTo && orgDomain(replyTo.domain) !== fromOrg) add("fail", "Replies go somewhere else", `Replies go to ${replyTo.email}, not ${from.domain}. Scams use this so your answer reaches them.`);
    if (returnPath && orgDomain(returnPath.domain) !== fromOrg) {
      add("info", "Bounces go to another domain", `Return-Path is ${returnPath.domain}. Normal for mailing services, suspicious when the message claims to be personal.`);
    }
    if (dkimDomains.length && !dkimDomains.some((d) => orgDomain(d) === fromOrg)) add("warn", "Signed by a different domain", `The DKIM signature is from ${dkimDomains.join(", ")}, not ${fromOrg}.`);
    if (/(^|\.)xn--/.test(from.domain)) add("warn", "Look-alike characters", `${from.domain} uses non-Latin letters (punycode), a trick for domains that look like a real brand.`);
    if (messageIdDomain && orgDomain(messageIdDomain) !== fromOrg && !dkimDomains.some((d) => orgDomain(d) === orgDomain(messageIdDomain))) {
      add("info", "Message-ID from another system", `The Message-ID was made by ${messageIdDomain}.`);
    }
  } else add("warn", "No From address", "We couldn't find a From address in the headers.");

  // Route
  if (hops.length) {
    const origin = hops[0];
    if (origin.fromIp && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(origin.fromIp) && hops.length === 1)
      add("info", "Starts on a private network", "The first hop comes from a private address, which is normal inside a company's own mail system.");
    const slow = hops.find((h) => h.delay !== null && h.delay > 3600);
    if (slow) add("info", "A slow hop", `One server held the message for ${Math.round(slow.delay! / 60)} minutes. Usually a queue, occasionally a sign it was re-sent.`);
    if (hops.some((h) => h.delay !== null && h.delay < -300)) add("info", "Clocks disagree", "A later hop is stamped earlier than the one before it. Usually a wrong clock, sometimes forged Received lines.");
  }

  const fails = signals.filter((s) => s.level === "fail");
  const warns = signals.filter((s) => s.level === "warn");
  let verdict: PhishReport["verdict"];
  if (fails.length) verdict = { level: "fail", title: "Treat this as phishing", text: `${fails.map((f) => f.title).join(". ")}. Don't click links or reply; report it.` };
  else if (warns.length) verdict = { level: "warn", title: "Be careful", text: `${warns.map((w) => w.title).join(". ")}. Check with the sender another way before acting on it.` };
  else if (dmarc?.result === "pass") verdict = { level: "pass", title: "Looks genuine", text: `The message really comes from ${from?.domain ?? "the domain it claims"}. That proves who sent it, not that what it says is safe.` };
  else verdict = { level: "info", title: "Nothing clearly wrong", text: "No warning signs, but no DMARC pass either, so the sender isn't proven." };

  return { headers, hops, auth, authBy, from, replyTo, returnPath, sender, messageIdDomain, subject: first(headers, "subject"), date: first(headers, "date"), dkimDomains, signals, verdict };
}

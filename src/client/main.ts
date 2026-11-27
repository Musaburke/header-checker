import { $, h, rise } from "./dom";
import { SAMPLE_HEADERS } from "./sample";
import { gradeScan, type Check, type Grade } from "../shared/grade";
import { EMAIL_PLAIN, PLAIN, PROVIDERS } from "../shared/plain";
import { PLATFORMS, type Fix, type Platform } from "../shared/fixes";
import { checkDomain, COMMON_SELECTORS, normaliseDomain, type EmailCheck, type EmailReport } from "../shared/email";
import { dohMx, dohTxt } from "../shared/dns";
import { analyseHeaders, MAX_INPUT, type PhishReport } from "../shared/phish";
import type { Level } from "../shared/csp";
import type { ScanError, ScanFacts } from "../shared/types";
import { checkPassword, MAX_PASSWORD, MAX_REPLY_BYTES, rangeUrl, type PwnedResult } from "../shared/pwned";

document.documentElement.classList.add("js");

const WORD: Record<Level, string> = { pass: "Good", warn: "Weak", fail: "Fix", info: "Note" };
/** The phishing check grades someone else's email, so its words warn rather than ask for a fix. */
const SIGNAL_WORD: Record<Level, string> = { pass: "Good", warn: "Odd", fail: "Danger", info: "Note" };
const band = (letter: string): Level => (letter.startsWith("A") ? "pass" : letter === "B" || letter === "C" ? "warn" : "fail");
const dateFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric" });
const host = (u: string) => {
  try {
    return new URL(u).host;
  } catch {
    return u;
  }
};

// ---------- Entrance: tiles rise once as they come into view ----------

function watchEntrances(): void {
  const els = document.querySelectorAll("[data-in]");
  if (!("IntersectionObserver" in window)) {
    els.forEach((el) => el.classList.add("is-in"));
    return;
  }
  const io = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        e.target.classList.add("is-in");
        io.unobserve(e.target);
      }
    },
    { rootMargin: "0px 0px -8% 0px", threshold: 0.08 },
  );
  els.forEach((el, i) => {
    (el as HTMLElement).style.transitionDelay = el.closest(".hero") ? `${i * 80}ms` : "";
    io.observe(el);
  });
}

// ---------- Views: Home (scan box + explainer) and Results ----------

type View = "home" | "results";
function setView(v: View): void {
  document.body.dataset.view = v;
  if (v === "results") window.scrollTo({ top: 0, behavior: "auto" });
}

// ---------- Hero ----------

/** Two glass cards beside the scan box, filled from the real example scan, so the first screen shows the tool working. */
function heroExample(facts: ScanFacts): void {
  const g = gradeScan(facts);
  const site = host(facts.finalUrl);
  const grade = document.querySelector<HTMLElement>("#ex-grade");
  const fix = document.querySelector<HTMLElement>("#ex-fix");
  if (!grade || !fix) return;
  const worst = [...g.checks].sort((a, b) => b.cost - a.cost)[0];
  grade.replaceChildren(
    h("p", { class: "ex-label" }, `Example: ${site}`),
    h("p", { class: "ex-grade" }, h("span", {}, g.letter), h("span", { class: "ex-score" }, `${g.score} of 100`)),
    h("p", { class: "ex-note" }, `${g.checks.filter((c) => c.cost).length} to fix · ${g.checks.filter((c) => c.weight && !c.cost).length} passed`),
  );
  grade.hidden = false;
  if (worst?.cost && worst.fix) {
    fix.replaceChildren(
      h("p", { class: "ex-label" }, "Top fix"),
      h("p", { class: "ex-plain" }, PLAIN[worst.id] ?? worst.stops),
      h("p", { class: "ex-name" }, worst.name, h("span", { class: "pts" }, `−${worst.cost} points`)),
    );
    fix.hidden = false;
  }
}

/** The bar frosts over once the hero has scrolled away, and the light fields stop drifting when out of view. */
function watchHero(): void {
  const nav = document.querySelector("[data-nav]");
  const hero = document.querySelector(".hero");
  const light = document.querySelector(".light");
  if (!hero) return;
  new IntersectionObserver(
    ([e]) => {
      nav?.classList.toggle("is-scrolled", !e.isIntersecting);
      light?.classList.toggle("is-paused", !e.isIntersecting);
    },
    { rootMargin: "-35% 0px 0px 0px" },
  ).observe(hero);
  if (!document.querySelector(".hero")) nav?.classList.add("is-scrolled");
}

// ---------- Rows: one band per check ----------

interface RowModel {
  id: string;
  name: string;
  /** What could happen, in plain words. Shown first; the header name sits under it. */
  plain?: string;
  level: Level;
  status: string;
  value: string | null;
  stops: string;
  found: string;
  details: Array<{ level: Level; text: string; directive?: string }>;
  cost?: number;
  weight?: number;
  fix: Fix | null;
  record?: string | null;
  recordNote?: string;
  directives?: Array<{ name: string; values: string[] }>;
}

let rowSeq = 0;
let preferredPlatform: Platform = "header";

/** Three separate sections, each with its own heading: what to fix, what passed, and (added by the caller) how it was checked. */
function renderSplit(rows: RowModel[]): HTMLElement[] {
  const bad = rows.filter((r) => r.level === "fail" || r.level === "warn");
  const good = rows.filter((r) => r.level !== "fail" && r.level !== "warn");
  const out: HTMLElement[] = [];
  out.push(
    bad.length
      ? h("section", { class: "res-section" }, h("h3", { class: "group-h" }, `${bad.length} to fix`), renderRows(bad, []))
      : h("section", { class: "res-section" }, h("h3", { class: "group-h" }, "Nothing to fix"), h("p", { class: "all-good" }, "Every check got full marks.")),
  );
  if (good.length) out.push(h("section", { class: "res-section" }, h("h3", { class: "group-h" }, `${good.length} passed`), renderRows(good, [])));
  return out;
}

/** The "how we checked it" section: its own heading, content shown. */
function infoSection(title: string, ...kids: HTMLElement[]): HTMLElement {
  return h("section", { class: "res-section res-info" }, h("h3", { class: "group-h" }, title), h("div", { class: "info-box" }, kids));
}

function renderRows(rows: RowModel[], openIds: string[]): HTMLElement {
  const list = h("ul", { class: "rows" });
  const items: HTMLElement[] = [];
  for (const r of rows) {
    const id = `row-${++rowSeq}`;
    const body = h("div", { class: "row-body", id: `${id}-body`, role: "region", "aria-labelledby": `${id}-head` }, h("div", {}, rowInner(r)));
    const head = h(
      "button",
      { type: "button", class: "row-head", id: `${id}-head`, "aria-expanded": "false", "aria-controls": `${id}-body` },
      r.plain && (r.level === "fail" || r.level === "warn")
        ? h("span", { class: "row-name" }, h("span", { class: "row-plain" }, r.plain), h("span", { class: "row-tech" }, r.name, r.cost ? h("span", { class: "pts" }, `−${r.cost} points`) : null))
        : h("span", { class: "row-name" }, r.name),
      h("span", { class: "row-status" }, h("span", {}, r.status)),
      h("span", { class: `row-cost${r.cost ? "" : " zero"}` }, r.weight === undefined ? "" : r.cost ? `−${r.cost}` : r.weight ? "0" : "–"),
      h("span", { class: "row-mark" }, WORD[r.level]),
    );
    const li = h("li", { class: "row", "data-level": r.level, "data-id": r.id }, h("h3", { class: "row-h" }, head), body);
    body.inert = true;
    head.addEventListener("click", () => setOpen(li, !li.classList.contains("is-open")));
    items.push(li);
    list.append(li);
  }
  for (const li of items) if (openIds.includes(li.dataset.id ?? "")) setOpen(li, true);
  rise(items);
  return list;
}

function setOpen(li: HTMLElement, open: boolean): void {
  li.classList.toggle("is-open", open);
  li.querySelector(".row-head")?.setAttribute("aria-expanded", String(open));
  const body = li.querySelector<HTMLElement>(".row-body");
  if (body) body.inert = !open;
}

function rowInner(r: RowModel): HTMLElement {
  const facts = h(
    "dl",
    { class: "facts" },
    h("div", {}, h("dt", {}, "What it stops"), h("dd", {}, r.stops)),
    h("div", {}, h("dt", {}, "What we found"), h("dd", {}, r.found)),
  );
  if (r.details.length) {
    facts.append(
      h(
        "div",
        {},
        h("dt", {}, "Details"),
        h(
          "dd",
          {},
          h(
            "ul",
            { class: "findings" },
            r.details.map((d) => h("li", {}, h("span", { class: "chip", "data-level": d.level }, WORD[d.level]), h("span", {}, d.text))),
          ),
        ),
      ),
    );
  }
  if (r.directives?.length) facts.append(h("div", {}, h("dt", {}, "The policy, directive by directive"), h("dd", {}, directiveList(r.directives))));
  else if (r.value) facts.append(h("div", {}, h("dt", {}, "Sent"), h("dd", {}, h("pre", { class: "sent" }, r.value))));

  let right: HTMLElement;
  if (r.fix) right = fixPanel(r.fix);
  else if (r.record) right = recordPanel(r.record, r.recordNote);
  else right = h("p", { class: "fix-none" }, r.level === "info" ? "Nothing to change here." : "Nothing to fix. This one is right.");
  return h("div", { class: "row-inner" }, facts, right);
}

function directiveList(ds: Array<{ name: string; values: string[] }>): HTMLElement {
  return h(
    "ul",
    { class: "directives" },
    ds.map((d) => {
      const LIMIT = 6;
      const code = h("code", {}, d.values.slice(0, LIMIT).join(" ") || "(no value)");
      const li = h("li", {}, h("b", {}, d.name), h("span", {}, code));
      if (d.values.length > LIMIT) {
        const more = h("button", { type: "button", class: "more-values", "aria-label": `Show all ${d.values.length} values of ${d.name}` }, `+${d.values.length - LIMIT} more`);
        more.addEventListener("click", () => {
          code.textContent = d.values.join(" ");
          more.remove();
        });
        li.lastElementChild?.append(more);
      }
      return li;
    }),
  );
}

function copyButton(get: () => string): HTMLButtonElement {
  const b = h("button", { type: "button", class: "copy" }, "Copy");
  b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(get());
      b.textContent = "Copied";
    } catch {
      b.textContent = "Select and copy";
    }
    setTimeout(() => (b.textContent = "Copy"), 1600);
  });
  return b;
}

function fixPanel(fix: Fix): HTMLElement {
  const pre = h("pre", {}, h("code", {}, fix[preferredPlatform]));
  const where = h("p", { class: "fix-where" }, PLATFORMS.find((p) => p.id === preferredPlatform)!.file);
  const tabs = h("div", { class: "fix-tabs", role: "tablist", "aria-label": "Where you set headers" });
  const select = (p: Platform) => {
    preferredPlatform = p;
    pre.firstElementChild!.textContent = fix[p];
    where.textContent = PLATFORMS.find((x) => x.id === p)!.file;
    tabs.querySelectorAll("button").forEach((b) => {
      const on = b.dataset.p === p;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
    });
  };
  for (const p of PLATFORMS) {
    const b = h("button", { type: "button", role: "tab", "data-p": p.id, "aria-selected": String(p.id === preferredPlatform), tabindex: p.id === preferredPlatform ? 0 : -1 }, p.name);
    b.addEventListener("click", () => select(p.id));
    b.addEventListener("keydown", (e) => arrowTabs(e, tabs, (btn) => select(btn.dataset.p as Platform)));
    tabs.append(b);
  }
  return h(
    "div",
    { class: "fix" },
    h("h4", {}, "The fix"),
    tabs,
    where,
    pre,
    h("div", { class: "fix-foot" }, fix.note ? h("p", { class: "fix-note" }, fix.note) : h("span"), copyButton(() => pre.textContent ?? "")),
  );
}

function recordPanel(record: string, note?: string): HTMLElement {
  const pre = h("pre", {}, h("code", {}, record));
  return h(
    "div",
    { class: "fix" },
    h("h4", {}, "The fix"),
    h("p", { class: "fix-where" }, "A DNS record, set at your domain’s DNS host"),
    pre,
    h("div", { class: "fix-foot" }, note ? h("p", { class: "fix-note" }, note) : h("span"), copyButton(() => pre.textContent ?? "")),
  );
}

function arrowTabs(e: KeyboardEvent, list: HTMLElement, choose: (b: HTMLButtonElement) => void): void {
  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
  const btns = [...list.querySelectorAll<HTMLButtonElement>("[role=tab]")];
  const i = btns.indexOf(e.currentTarget as HTMLButtonElement);
  const next = e.key === "Home" ? 0 : e.key === "End" ? btns.length - 1 : (i + (e.key === "ArrowRight" ? 1 : -1) + btns.length) % btns.length;
  e.preventDefault();
  btns[next].focus();
  choose(btns[next]);
}

// ---------- Results layout: cards on the left, a sticky summary on the right ----------

/** A ring of even pieces, one per check. Cyan is points kept, grey is points lost. Hover or tab to a piece and
 *  the line under the ring names it. */
function ring(parts: Array<{ name: string; kept: number; detail: string }>, letter: string, band: Level): HTMLElement {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 120 120");
  svg.setAttribute("class", "ring");
  const n = parts.length, r = 50, c = 2 * Math.PI * r;
  const gapDeg = n > 6 ? 3 : 4;
  const segLen = (c * (360 / n - gapDeg)) / 360;
  const hint = "Hover a piece to see its header.";
  const label = h("p", { class: "ring-label", "aria-live": "polite" }, hint);
  const arc = (cls: string, len: number, start: number) => {
    const el = document.createElementNS(NS, "circle");
    el.setAttribute("cx", "60"); el.setAttribute("cy", "60"); el.setAttribute("r", String(r));
    el.setAttribute("class", cls);
    el.setAttribute("stroke-dasharray", `${len} ${c}`);
    el.setAttribute("transform", `rotate(${start} 60 60)`);
    return el;
  };
  parts.forEach((p, i) => {
    const start = -90 + (i * 360) / n + gapDeg / 2;
    const g = document.createElementNS(NS, "g");
    g.setAttribute("class", "seg");
    g.setAttribute("tabindex", "0");
    g.setAttribute("role", "img");
    g.setAttribute("aria-label", `${p.name}: ${p.detail}`);
    g.style.setProperty("--i", String(i));
    g.append(arc("ring-track", segLen, start));
    if (p.kept > 0.01) g.append(arc("ring-fill", segLen * Math.min(1, p.kept), start));
    const show = () => (label.textContent = `${p.name}: ${p.detail}`);
    const hide = () => (label.textContent = hint);
    g.addEventListener("pointerenter", show);
    g.addEventListener("focus", show);
    g.addEventListener("pointerleave", hide);
    g.addEventListener("blur", hide);
    svg.append(g);
  });
  const txt = document.createElementNS(NS, "text");
  txt.setAttribute("x", "60"); txt.setAttribute("y", "60"); txt.setAttribute("class", `ring-letter band-${band}`);
  txt.setAttribute("text-anchor", "middle"); txt.setAttribute("dominant-baseline", "central");
  txt.setAttribute("aria-label", `Grade ${letter}`);
  txt.textContent = letter;
  svg.append(txt);
  return h("div", { class: "ring-wrap" }, svg, label);
}

function scanAnother(label: string): HTMLElement {
  const a = h("a", { class: "again", href: "/" }, label);
  a.addEventListener("click", (e) => {
    e.preventDefault();
    window.scrollTo({ top: 0, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    document.querySelector<HTMLInputElement>(".ask:not([hidden]) input, .ask:not([hidden]) textarea")?.focus({ preventScroll: true });
  });
  return a;
}

function layout(main: HTMLElement[], aside: Element[]): HTMLElement {
  return h("div", { class: "res-grid" }, h("div", { class: "res-main" }, main), h("aside", { class: "res-side glass" }, aside as Node[]));
}

// ---------- Website results ----------

function checkToRow(c: Check, g: Grade): RowModel {
  const row: RowModel = { ...c, plain: PLAIN[c.id], details: c.details.map((d) => ({ level: d.level, text: d.text, directive: d.directive })) };
  if (c.id === "csp" && g.csp.policies.length) row.directives = g.csp.policies.flatMap((p) => p.directives);
  return row;
}

function renderWeb(facts: ScanFacts, example: boolean): void {
  const g = gradeScan(facts);
  const site = host(facts.finalUrl);
  $("#web-heading").textContent = `Results for ${site}`;
  const sub = $("#web-sub");
  sub.replaceChildren(
    example
      ? h("span", {}, h("b", {}, "Example scan"), ` of ${site}, taken ${dateFmt.format(new Date(facts.scannedAt))}. Scan your own site above.`)
      : h("span", {}, `Scanned ${new Date(facts.scannedAt).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })}. `, h("b", {}, `${g.checks.filter((c) => c.weight).length} checks`), ", worth 100 points."),
  );

  const route = infoSection(
    "The route we took",
    h(
      "ol",
      { class: "hops" },
      facts.hops.map((hop) =>
        h("li", {}, h("span", { class: "u" }, hop.url), h("span", { class: "s" }, String(hop.status)), h("span", { class: "a" }, `Checked ${hop.address}: public${hop.location ? `, sent on to ${host(new URL(hop.location, hop.url).toString())}` : ""}`)),
      ),
    ),
    h(
      "ol",
      { class: "hops" },
      h(
        "li",
        {},
        h("span", { class: "u" }, `http://${host(facts.input)}/`),
        h("span", { class: "s" }, facts.httpsRedirect.status ? String(facts.httpsRedirect.status) : "–"),
        h("span", { class: "a" }, facts.httpsRedirect.redirectsToHttps === true ? "Plain http sends visitors to https." : facts.httpsRedirect.note ?? "Plain http was checked too."),
      ),
    ),
    h(
      "p",
      { class: "ledger-note" },
      `${facts.hops.length} of 5 allowed hops. ${facts.bytesRead ? `${Math.max(1, Math.round(facts.bytesRead / 1024))} KB of the page read${facts.truncated ? " (stopped at the 256 KB cap)" : ""}` : "No page body read"}, only to look for a CSP in a meta tag.`,
    ),
  );

  const graded = g.checks.filter((c) => c.weight);
  const side = [
    ring(
      graded.map((c) => ({ name: c.name, kept: 1 - c.cost / c.weight, detail: c.cost ? `lost ${c.cost} of ${c.weight} points` : `kept all ${c.weight} points` })),
      g.letter,
      band(g.letter),
    ),
    h("p", { class: "side-score" }, `${g.score} of 100`),
    h("p", { class: "ring-key" }, h("span", { class: "k k-kept" }), "Points kept", h("span", { class: "k k-lost" }), "Points lost"),
    h("p", { class: "side-counts" }, `${graded.filter((c) => c.cost).length} to fix · ${graded.filter((c) => !c.cost).length} passed`),
    scanAnother("Scan another site"),
  ];
  const ordered = [...g.checks].sort((x, y) => (y.cost ?? 0) - (x.cost ?? 0));
  const main = [...renderSplit(ordered.map((c) => checkToRow(c, g))), route];
  rise(main);
  $("#web-out").replaceChildren(layout(main, side));
}

function renderFailure(out: HTMLElement, title: string, text: string): void {
  out.replaceChildren(h("div", { class: "failbox", role: "alert" }, h("h3", {}, title), h("p", {}, text)));
}

const ERROR_TITLE: Partial<Record<ScanError["code"], string>> = {
  "blocked-address": "Private or reserved address",
  "blocked-host": "Internal or reserved name",
  "bad-scheme": "Only web addresses",
  "bad-port": "Only the standard ports",
  credentials: "No passwords in addresses",
  "rate-limited": "Slow down a little",
  timeout: "The site took too long",
  "too-many-redirects": "Too many redirects",
  "dns-failed": "We couldn’t find that site",
  "fetch-failed": "We couldn’t reach that site",
};

let webBusy: AbortController | null = null;

async function scanWeb(raw: string): Promise<void> {
  const input = $("#web-url") as HTMLInputElement;
  const err = $("#web-error");
  const btn = $("#web-form .go") as HTMLButtonElement;
  const out = $("#web-out");
  err.hidden = true;
  input.removeAttribute("aria-invalid");
  if (!raw.trim()) {
    err.textContent = "Type a web address, such as example.org.";
    err.hidden = false;
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }
  webBusy?.abort();
  webBusy = new AbortController();
  const panel = $("#panel-web");
  panel.classList.add("busy");
  panel.setAttribute("aria-busy", "true");
  btn.disabled = true;
  btn.textContent = "Scanning…";
  $("#web-sub").textContent = `Fetching ${raw.trim()}. This takes a few seconds.`;
  try {
    const res = await fetch("/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: raw.trim() }), signal: webBusy.signal });
    const body = (await res.json().catch(() => null)) as ScanFacts | ScanError | null;
    if (!res.ok || !body || "code" in body) {
      const e = body && "code" in body ? body : { code: "fetch-failed" as const, error: "The scan failed. Try again in a moment." };
      $("#web-heading").textContent = "No result";
      $("#web-sub").textContent = raw.trim();
      renderFailure(out, ERROR_TITLE[e.code] ?? "The scan didn’t work", e.error);
      return;
    }
    renderWeb(body, false);
    const url = new URL(location.origin + "/");
    url.searchParams.set("url", raw.trim());
    if (location.search !== url.search) history.pushState({ view: "results" }, "", url);
    setView("results");
  } catch (e) {
    if ((e as Error).name === "AbortError") return;
    $("#web-heading").textContent = "No result";
    renderFailure(out, "We couldn’t reach Header Audit", "Check your connection and try again.");
  } finally {
    panel.classList.remove("busy");
    panel.removeAttribute("aria-busy");
    btn.disabled = false;
    btn.textContent = "Scan";
  }
}

// ---------- Email records ----------

function emailToRow(c: EmailCheck): RowModel {
  return { id: c.id, name: c.name, plain: EMAIL_PLAIN[c.id], level: c.level, status: c.status, value: c.value, stops: c.stops, found: c.found, details: c.details, fix: null, record: c.fix, recordNote: c.fixNote };
}

function renderMail(r: EmailReport, example: boolean): void {
  $("#mail-heading").textContent = `Can someone fake email from ${r.domain}?`;
  $("#mail-sub").replaceChildren(
    example
      ? h("span", {}, h("b", {}, "Example check"), ` of ${r.domain}, taken ${dateFmt.format(new Date(r.checkedAt))}. Check your own domain above.`)
      : h("span", {}, "Checked just now, straight from your browser."),
  );
  const provider = PROVIDERS[r.domain];
  const note = provider
    ? h("div", { class: "provider-note" }, h("p", {}, h("b", {}, `${r.domain} is run by ${provider}.`), ` This checks whether someone could fake email from @${r.domain}. ${provider} sets these records, not you, so there’s nothing for you to change. It says nothing about your own inbox or account.`))
    : null;
  const core = r.checks.filter((c) => c.id !== "mx");
  const looked = infoSection(
    "What we looked up",
    h(
      "ul",
      { class: "ledger" },
      h("li", {}, h("span", {}, `${r.domain}, TXT`), h("b", {}, "SPF")),
      h("li", {}, h("span", {}, `_dmarc.${r.domain}, TXT`), h("b", {}, "DMARC")),
      h("li", {}, h("span", {}, `${COMMON_SELECTORS.length} common selectors under _domainkey.${r.domain}`), h("b", {}, "DKIM")),
      h("li", {}, h("span", {}, `${r.domain}, MX`), h("b", {}, "Mail servers")),
    ),
    h("p", { class: "ledger-note" }, "SPF and DMARC decide the grade. DKIM is graded when a key is found."),
  );
  const side = [
    ring(core.map((c) => ({ name: c.name, kept: c.level === "pass" ? 1 : c.level === "warn" ? 0.5 : 0, detail: c.status })), r.letter, band(r.letter)),
    h("p", { class: "side-verdict" }, r.verdict),
    h("p", { class: "ring-key" }, h("span", { class: "k k-kept" }), "Passed", h("span", { class: "k k-lost" }), "Weak or missing"),
    scanAnother("Check another domain"),
  ];
  const main = [...(note ? [note] : []), ...renderSplit(r.checks.map(emailToRow)), looked];
  rise(main);
  $("#mail-out").replaceChildren(layout(main, side));
}

let mailBusy: AbortController | null = null;

async function checkMail(raw: string): Promise<void> {
  const input = $("#mail-domain") as HTMLInputElement;
  const err = $("#mail-error");
  const btn = $("#mail-form .go") as HTMLButtonElement;
  err.hidden = true;
  input.removeAttribute("aria-invalid");
  // People often type their own address; only the part after @ is checked.
  const domain = normaliseDomain(raw.includes("@") ? raw.slice(raw.lastIndexOf("@") + 1) : raw);
  if (!domain) {
    err.textContent = raw.trim() ? "That isn’t a domain name. Try something like example.org." : "Type a domain, such as example.org.";
    err.hidden = false;
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }
  mailBusy?.abort();
  mailBusy = new AbortController();
  const panel = $("#panel-mail");
  panel.classList.add("busy");
  btn.disabled = true;
  btn.textContent = "Checking…";
  $("#mail-sub").textContent = `Looking up ${domain}…`;
  try {
    const report = await checkDomain(domain, dohTxt(mailBusy.signal), dohMx(mailBusy.signal));
    renderMail(report, false);
    const url = new URL(location.origin + "/");
    url.searchParams.set("domain", domain);
    if (location.search !== url.search) history.pushState({ view: "results" }, "", url);
    setView("results");
  } catch (e) {
    if ((e as Error).name === "AbortError") return;
    $("#mail-heading").textContent = "No result";
    $("#mail-sub").textContent = domain;
    renderFailure($("#mail-out"), "The DNS lookup didn’t work", e instanceof Error ? e.message : "Try again in a moment.");
  } finally {
    panel.classList.remove("busy");
    btn.disabled = false;
    btn.textContent = "Check";
  }
}

// ---------- Phishing check ----------

function renderPhish(r: PhishReport, sample: boolean): void {
  const out = $("#phish-out");
  if (!r.headers.length) {
    out.replaceChildren(h("div", { class: "verdict", "data-level": "info" }, h("h3", {}, r.verdict.title), h("p", {}, r.verdict.text)));
    return;
  }
  const verdict = h(
    "div",
    { class: "verdict", "data-level": r.verdict.level },
    h("h3", {}, r.verdict.title),
    h("div", {}, h("p", {}, r.verdict.text), sample ? h("p", { class: "about" }, "This is a made-up sample: a fake bank alert. Paste your own headers to replace it.") : null),
  );

  const authTile = (m: "spf" | "dkim" | "dmarc", label: string) => {
    const a = r.auth.find((x) => x.method === m);
    const level: Level = !a ? "info" : a.result === "pass" ? "pass" : a.result === "fail" ? "fail" : "warn";
    const detail = !a ? "Not recorded." : m === "spf" ? a.props["smtp.mailfrom"] ?? "" : m === "dkim" ? `Signed by ${(a.props["header.d"] ?? a.props["header.i"] ?? "?").replace(/^.*@/, "")}` : `For ${a.props["header.from"] ?? r.from?.domain ?? "?"}`;
    return h("div", { class: "auth" }, h("h4", {}, label), h("span", { class: "chip", "data-level": level }, a ? a.result : "none"), h("p", {}, detail));
  };

  const fromOrg = r.from?.domain ?? "";
  const same = (d: string | undefined) => !!d && !!fromOrg && (d === fromOrg || d.endsWith("." + fromOrg) || fromOrg.endsWith("." + d));
  const addrRow = (label: string, value: string | null, ok: boolean | null) => [
    h("dt", {}, label),
    h("dd", {}, value ?? "–"),
    ok === null ? h("span") : h("span", { class: "chip", "data-level": ok ? "pass" : "fail" }, ok ? "Matches" : "Differs"),
  ];
  const addresses = h(
    "div",
    { class: "out-tile" },
    h("h4", {}, "Who it says it’s from"),
    h(
      "dl",
      { class: "addr" },
      addrRow("From", r.from ? `${r.from.display ? `${r.from.display} ` : ""}<${r.from.email}>` : null, null),
      addrRow("Reply-To", r.replyTo?.email ?? null, r.replyTo ? same(r.replyTo.domain) : null),
      addrRow("Return-Path", r.returnPath?.email ?? null, r.returnPath ? same(r.returnPath.domain) : null),
      addrRow("Signed by", r.dkimDomains.join(", ") || null, r.dkimDomains.length ? r.dkimDomains.some(same) : null),
    ),
  );

  const route = h(
    "div",
    { class: "out-tile" },
    h("h4", {}, `The route, ${r.hops.length} hop${r.hops.length === 1 ? "" : "s"} from sender to inbox`),
    r.hops.length
      ? h(
          "ol",
          { class: "trail" },
          r.hops.map((hop, i) =>
            h(
              "li",
              { class: i === r.hops.length - 1 ? "end" : "" },
              h("span", { class: "h" }, hop.from ? `${hop.from} → ${hop.by || "next server"}` : `Received by ${hop.by || "an unnamed server"}`),
              h("span", { class: "t" }, hop.delay === null ? (i === 0 ? "Start" : "–") : `+${hop.delay} s`),
              h("span", { class: "d" }, [hop.fromIp ? `From ${hop.fromIp}` : "Handed over inside the provider", hop.with ? `with ${hop.with}` : "", hop.date ? hop.date.toUTCString().replace(" GMT", " UTC") : ""].filter(Boolean).join(" · ")),
            ),
          ),
        )
      : h("p", { class: "empty" }, "No Received lines, so the route can’t be shown."),
  );

  const signals = h(
    "div",
    { class: "out-tile" },
    h("h4", {}, "What we noticed"),
    h(
      "ul",
      { class: "signals" },
      r.signals.map((s) => h("li", {}, h("span", { class: "chip", "data-level": s.level }, SIGNAL_WORD[s.level]), h("div", {}, h("b", {}, s.title), h("p", {}, s.text)))),
    ),
  );

  const main = [signals, addresses, route];
  rise(main);
  out.replaceChildren(layout(main, [verdict, h("div", { class: "auth-row" }, authTile("spf", "SPF"), authTile("dkim", "DKIM"), authTile("dmarc", "DMARC")), scanAnother("Check another email")]));
}

// ---------- Password breach check ----------

const num = new Intl.NumberFormat("en-GB");
const times = (n: number) => `${num.format(n)} time${n === 1 ? "" : "s"}`;

function clearPassword(): void {
  const input = document.querySelector<HTMLInputElement>("#pass-input");
  if (!input) return;
  input.value = "";
  input.type = "password";
  const show = document.querySelector("#pass-show");
  show?.setAttribute("aria-pressed", "false");
  if (show) show.textContent = "Show";
}

/** The one network call: the 5-character prefix, no cookies, no referrer, nothing cached. */
function fetchRange(signal: AbortSignal) {
  return async (prefix: string): Promise<string> => {
    const res = await fetch(rangeUrl(prefix), {
      method: "GET",
      headers: { "Add-Padding": "true" },
      mode: "cors",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
      signal,
    });
    if (!res.ok) throw new Error(`Have I Been Pwned answered ${res.status}. Try again in a moment.`);
    const len = Number(res.headers.get("content-length") ?? 0);
    if (len > MAX_REPLY_BYTES) throw new Error("The reply was far larger than a real one.");
    return res.text();
  };
}

function hashCells(r: PwnedResult, example: boolean): HTMLElement {
  // The suffix is set in groups of five so it reads like the prefix and wraps cleanly on a phone.
  const groups = r.suffix.match(/.{1,5}/g) ?? [r.suffix];
  return h(
    "div",
    { class: "pw-flow" },
    h("p", { class: "pw-in" }, h("span", {}, example ? "Typed" : "Your password"), example ? h("code", {}, "password") : h("code", { "aria-label": "hidden" }, "••••••••••")),
    h("p", { class: "pw-arrow" }, "SHA-1 gives 40 characters"),
    h(
      "p",
      { class: "pw-hash", "aria-label": `SHA-1 hash: first five characters ${r.prefix}, then 35 more${example ? "" : ", hidden"}` },
      h("code", { class: "pw-pre" }, r.prefix),
      // A real check masks the 35 characters that stay here: an unsalted SHA-1 of a leaked password is
      // easy to reverse, so a screenshot or a glance over the shoulder must not show it.
      groups.map((g) => h("code", { class: "pw-suf" }, example ? g : "•••••")),
    ),
  );
}

function renderPass(r: PwnedResult, example: boolean): void {
  const found = r.count > 0;
  $("#pass-heading").textContent = example ? "Example: the password “password”" : found ? "This password has leaked" : "Not in the breach data";
  $("#pass-sub").replaceChildren(
    example
      ? h("span", {}, h("b", {}, "Example check"), `, taken ${dateFmt.format(new Date(r.checkedAt))}. Check your own above.`)
      : h("span", {}, "Checked just now. Only the first 5 characters, ", h("b", {}, r.prefix), ", left this page."),
  );

  const left = (what: string, value: string | null, sent: boolean) =>
    h("li", {}, h("span", {}, what, value ? h("code", {}, value) : null), h("b", { class: "chip", "data-level": sent ? "info" : "pass" }, sent ? "Sent" : "Stayed here"));
  const ledger = h(
    "div",
    { class: "pw-ledger" },
    h("h4", {}, "What left this page"),
    h(
      "ul",
      { class: "ledger" },
      left("The password", null, false),
      left("Its full SHA-1 hash", null, false),
      left("The other 35 characters ", example ? r.suffix.slice(0, 6) + "…" : null, false),
      left("The first 5 characters ", r.prefix, true),
      left("A request for padding ", "Add-Padding: true", true),
    ),
    h("p", { class: "ledger-note" }, "Sent to Have I Been Pwned’s Pwned Passwords service, straight from your browser. Our server isn’t involved."),
  );

  const step1 = h(
    "li",
    { class: "pw-step pw-step-1" },
    h("div", { class: "stage-tile", "data-ui": true }, hashCells(r, example), h("p", { class: "pw-key" }, h("span", { class: "pw-dot pre" }), "Sent", h("span", { class: "pw-dot suf" }), "Never leaves")),
    h("h3", {}, "Hashed on this device"),
    h("p", {}, "SHA-1 turns any password into 40 characters. The same password always gives the same hash, so it can be looked up without being seen."),
  );

  const step2 = h(
    "li",
    { class: "pw-step pw-step-2" },
    h(
      "div",
      { class: "stage-tile", "data-ui": true },
      h("pre", { class: "pw-req" }, h("code", {}, `GET /range/${r.prefix}\nHost: api.pwnedpasswords.com\nAdd-Padding: true`)),
      h(
        "ul",
        { class: "mini" },
        h("li", {}, h("span", {}, "Possible prefixes"), h("b", {}, "1,048,576")),
        h("li", {}, h("span", {}, `Real hashes under ${r.prefix}`), h("b", {}, num.format(r.real))),
        h("li", {}, h("span", {}, "Padding lines added"), h("b", {}, num.format(r.padding))),
      ),
    ),
    h("h3", {}, "Five characters sent"),
    h("p", {}, `${num.format(r.real)} known passwords share this prefix, so it can’t say which one you typed. Padding keeps every reply about the same size.`),
  );

  // The example shows the rows around its match. A real check shows the reply's first rows and a masked
  // row for yours, so nothing on screen narrows down which line was yours.
  const shown = example || !r.head ? r.window : [...r.head, { suffix: r.suffix, count: r.count, mine: true }];
  const rows = shown.map((w) =>
    h(
      "li",
      { class: w.mine ? (w.count ? "mine hit" : "mine miss") : "" },
      h("code", {}, w.mine && !example ? "Yours: " + "•".repeat(12) : w.suffix),
      h("b", {}, w.mine && !w.count ? "Not in the reply" : w.mine && !example ? "Found" : num.format(w.count)),
    ),
  );
  const step3 = h(
    "li",
    { class: "pw-step pw-step-3" },
    h("div", { class: "stage-tile", "data-band": found ? "fail" : "pass", "data-ui": true }, h("ul", { class: "pw-list", "aria-label": example ? "Suffixes near yours in the reply" : "The first lines of the reply, and yours" }, rows)),
    h("h3", {}, "Matched on this page"),
    h("p", {}, found ? `Your last 35 characters were in the reply, seen ${times(r.count)}. Only this page knows which line was yours.` : `${num.format(r.returned)} lines came back and none matched yours. Only this page knows that.`),
  );

  const steps = h("ol", { class: "stages pw-steps" }, step1, step2, step3);

  const advice = found
    ? [
        ["Change it now", "On every account that uses it, starting with your email, which can reset all the others."],
        ["One password per site", "A password manager makes and remembers a different one for each."],
        ["Turn on two-step verification", "A leaked password alone then isn’t enough to get in."],
      ]
    : [
        ["Not found isn’t a pass", "It means no breach in this data held it. A short or guessable password can still be cracked."],
        ["Make it long", "Three random words is a good start. A password manager can make one for you."],
        ["Use it once", "If one site leaks it, nothing else falls with it."],
      ];
  const next = h(
    "div",
    { class: "pw-next" },
    h("h3", { class: "group-h" }, found ? "What to do now" : "Keep it that way"),
    h("ul", { class: "pw-tips" }, advice.map(([t, d]) => h("li", {}, h("b", {}, t), h("p", {}, d)))),
  );

  const explain = h("details", { class: "route pw-explain" }, h("summary", {}, "How the check stays private"), ledger, steps, h("a", { class: "more", href: "/how.html#password" }, "Read how it works"));

  const side = [
    h("p", { class: `side-big band-${found ? "fail" : "pass"}` }, num.format(r.count)),
    h("p", { class: "side-verdict" }, `${r.count === 1 ? "time" : "times"} in breach data. ${found ? "Change it everywhere it’s used." : "Not found, but that alone doesn’t make it strong."}`),
    scanAnother("Check another password"),
  ];
  const main = [next, explain];
  rise(main);
  $("#pass-out").replaceChildren(layout(main, side));
}

let passBusy: AbortController | null = null;

async function checkPass(): Promise<void> {
  const input = $("#pass-input") as HTMLInputElement;
  const err = $("#pass-error");
  const btn = $("#pass-form .go") as HTMLButtonElement;
  err.hidden = true;
  input.removeAttribute("aria-invalid");
  if (!input.value) {
    err.textContent = "Type a password to check.";
    err.hidden = false;
    input.setAttribute("aria-invalid", "true");
    input.focus();
    return;
  }
  passBusy?.abort();
  passBusy = new AbortController();
  const signal = AbortSignal.any([passBusy.signal, AbortSignal.timeout(10_000)]);
  const panel = $("#panel-pass");
  panel.classList.add("busy");
  panel.setAttribute("aria-busy", "true");
  btn.disabled = true;
  btn.textContent = "Checking…";
  $("#pass-sub").textContent = "Hashing, then asking for the first 5 characters…";
  try {
    // The value is read straight into the check and not kept anywhere else.
    renderPass(await checkPassword(input.value, fetchRange(signal)), false);
    // The password never goes in the address: the results view is pushed with no query at all.
    history.pushState({ view: "results" }, "", location.origin + "/#password");
    setView("results");
  } catch (e) {
    if ((e as Error).name === "AbortError" && passBusy.signal.aborted) return;
    $("#pass-heading").textContent = "Not checked";
    const timedOut = (e as Error).name === "TimeoutError";
    $("#pass-sub").textContent = "";
    const why = e instanceof TypeError ? "Check your connection and try again." : e instanceof Error ? e.message : "Try again in a moment.";
    renderFailure($("#pass-out"), timedOut ? "Have I Been Pwned took too long" : "Couldn’t reach Have I Been Pwned", `${why} Your password itself never left this page.`);
  } finally {
    panel.classList.remove("busy");
    panel.removeAttribute("aria-busy");
    btn.disabled = false;
    btn.textContent = "Check password";
  }
}

// ---------- Tabs ----------

type Tab = "web" | "mail" | "scam" | "pass";
const TABS: Array<{ tab: Tab; button: string; form: string; panel: string }> = [
  { tab: "web", button: "#tab-web", form: "#web-form", panel: "#panel-web" },
  { tab: "mail", button: "#tab-mail", form: "#mail-form", panel: "#panel-mail" },
  { tab: "scam", button: "#tab-scam", form: "#phish-form", panel: "#panel-scam" },
  { tab: "pass", button: "#tab-pass", form: "#pass-form", panel: "#panel-pass" },
];
const tabOf = (b: HTMLElement): Tab => TABS.find((t) => t.button === `#${b.id}`)?.tab ?? "web";

function selectTab(which: Tab, focus = false): void {
  for (const t of TABS) {
    const on = t.tab === which;
    const b = $(t.button);
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
    ($(t.form) as HTMLFormElement).hidden = !on;
    $(t.panel).hidden = !on;
    if (on && focus) b.focus();
  }
  document.body.dataset.tab = which;
  // The open question follows the tab, so the password tab leads with where the password goes.
  const faq = document.querySelector<HTMLDetailsElement>(which === "pass" ? "#faq-password" : ".faq details");
  if (faq) faq.open = true;
  // Leaving the password tab clears the field, so a typed password never sits in a hidden input.
  if (which !== "pass") clearPassword();
}

function routeFromHash(): void {
  const hash = location.hash.slice(1);
  if (hash === "email") selectTab("mail");
  else if (hash === "phish" || hash === "scam") selectTab("scam");
  else if (hash === "password") selectTab("pass");
  else if (hash === "scan" || hash === "") selectTab(new URL(location.href).searchParams.has("domain") ? "mail" : "web");
}

// ---------- Start ----------

async function loadExample<T>(path: string): Promise<T | null> {
  try {
    const res = await fetch(path);
    return res.ok ? ((await res.json()) as T) : null;
  } catch {
    return null;
  }
}

async function start(): Promise<void> {
  watchEntrances();
  watchHero();
  const tabs = $(".tabs");
  for (const t of tabs.querySelectorAll<HTMLButtonElement>("[role=tab]")) {
    t.addEventListener("click", () => selectTab(tabOf(t)));
    t.addEventListener("keydown", (e) => arrowTabs(e, tabs, (b) => selectTab(tabOf(b))));
  }
  $("#web-form").addEventListener("submit", (e) => {
    e.preventDefault();
    void scanWeb(($("#web-url") as HTMLInputElement).value);
  });
  $("#mail-form").addEventListener("submit", (e) => {
    e.preventDefault();
    void checkMail(($("#mail-domain") as HTMLInputElement).value);
  });
  $("#pass-form").addEventListener("submit", (e) => {
    e.preventDefault();
    void checkPass();
  });
  const show = $("#pass-show");
  show.addEventListener("click", () => {
    const input = $("#pass-input") as HTMLInputElement;
    const on = input.type === "password";
    input.type = on ? "text" : "password";
    show.setAttribute("aria-pressed", String(on));
    show.textContent = on ? "Hide" : "Show";
  });
  ($("#pass-input") as HTMLInputElement).maxLength = MAX_PASSWORD;
  const text = $("#phish-text") as HTMLTextAreaElement;
  text.maxLength = MAX_INPUT;
  $("#phish-form").addEventListener("submit", (e) => {
    e.preventDefault();
    renderPhish(analyseHeaders(text.value), text.value === SAMPLE_HEADERS);
    history.pushState({ view: "results" }, "", location.origin + "/#scam");
    setView("results");
  });
  $("#phish-sample").addEventListener("click", () => {
    text.value = SAMPLE_HEADERS;
    renderPhish(analyseHeaders(SAMPLE_HEADERS), true);
    history.pushState({ view: "results" }, "", location.origin + "/#scam");
    setView("results");
  });
  window.addEventListener("hashchange", routeFromHash);
  routeFromHash();
  // Back from a result returns to Home; a shared ?url= or ?domain= link opens straight on its result.
  window.addEventListener("popstate", (e) => setView((e.state as { view?: View } | null)?.view === "results" ? "results" : "home"));
  const q = new URL(location.href).searchParams;
  setView(q.has("url") || q.has("domain") ? "results" : "home");
  document.querySelector("#foot-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const v = (document.querySelector("#foot-url") as HTMLInputElement).value;
    selectTab("web");
    ($("#web-url") as HTMLInputElement).value = v;
    void scanWeb(v);
  });

  // The paste box starts empty; the results panel shows the made-up sample until something is pasted.
  renderPhish(analyseHeaders(SAMPLE_HEADERS), true);

  const params = new URL(location.href).searchParams;
  const wantUrl = params.get("url");
  const wantDomain = params.get("domain");

  const [web, mail, pass] = await Promise.all([
    loadExample<ScanFacts>("/examples/github.json"),
    loadExample<EmailReport>("/examples/github-email.json"),
    loadExample<PwnedResult>("/examples/password.json"),
  ]);
  if (pass) renderPass(pass, true);
  else $("#pass-sub").textContent = "Check a password above to see if it has been in a breach.";
  if (wantUrl) {
    ($("#web-url") as HTMLInputElement).value = wantUrl.slice(0, 2048);
    void scanWeb(wantUrl.slice(0, 2048));
  } else if (web) renderWeb(web, true);
  if (web) heroExample(web);
  else $("#web-sub").textContent = "Scan a site above to see its headers graded.";

  if (wantDomain) {
    ($("#mail-domain") as HTMLInputElement).value = wantDomain.slice(0, 253);
    void checkMail(wantDomain);
  } else if (mail) renderMail(mail, true);
  else $("#mail-sub").textContent = "Check a domain above to see its email records graded.";
}

/** How it works: the side menu lights the chapter you're reading. */
function watchMenu(): void {
  const links = [...document.querySelectorAll<HTMLAnchorElement>(".how-menu a")];
  if (!links.length) return;
  const io = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        links.forEach((a) => a.classList.toggle("is-here", a.hash === `#${e.target.id}`));
      }
    },
    { rootMargin: "-30% 0px -60% 0px" },
  );
  links.forEach((a) => {
    const t = document.querySelector(a.hash);
    if (t) io.observe(t);
  });
}

if (document.body.dataset.page === "tool") void start();
else {
  watchEntrances();
  watchMenu();
}

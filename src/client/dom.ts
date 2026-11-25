// Tiny DOM builder. Text always goes in as text nodes, never as HTML, so nothing a scanned site
// sends (header values, cookie names) can become markup. The page's CSP also requires Trusted
// Types, which would block any innerHTML assignment anyway.

type Child = Node | string | number | null | undefined | false;
type Attrs = Record<string, string | number | boolean | null | undefined>;

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...kids: Array<Child | Child[]>): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v === null || v === undefined) continue;
    if (k.startsWith("on")) throw new Error("Use addEventListener, not attributes, for events.");
    el.setAttribute(k === "className" ? "class" : k, v === true ? "" : String(v));
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined || k === false) continue;
    el.append(typeof k === "number" ? String(k) : k);
  }
  return el;
}

export function $(sel: string, root: ParentNode = document): HTMLElement {
  const el = root.querySelector<HTMLElement>(sel);
  if (!el) throw new Error(`Missing ${sel}`);
  return el;
}

export const reduceMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Stagger the parts of a freshly drawn result. */
export function rise(els: Element[]): void {
  els.forEach((el, i) => {
    el.classList.add("rise");
    (el as HTMLElement).style.setProperty("--i", String(Math.min(i, 14)));
  });
}

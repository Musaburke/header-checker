# Header Audit

**Live:** https://header-audit.muburke07.workers.dev

Paste a web address and see how well its security headers protect visitors: a grade for each header, what it stops, and the exact line to fix it for Cloudflare, Netlify, nginx or Apache. A second tab checks a domain's SPF, DMARC and DKIM, and reads pasted email headers to spot phishing. A third checks whether a password has been in a breach without sending it.

| Home | A result |
| --- | --- |
| ![Header Audit's home page: "Security, in plain words." above a scan box with Website, Email domain, Suspicious email and Password tabs, between two example cards: github.com graded A, 87 of 100, and a top fix for Cross-Origin-Opener-Policy](docs/home.jpg) | ![Results for packet-story.pages.dev: graded A+, 95 of 100, with 2 to fix (Cross-Origin-Resource-Policy and Cross-Origin-Embedder-Policy missing) and 10 passed, including a strict Content-Security-Policy and a year of Strict-Transport-Security](docs/result.jpg) |

## Run it

```sh
npm install
npm run dev        # builds the client, then wrangler dev on http://localhost:8791
```

Checks (type check, 273 unit tests, build):

```sh
npm run check
```

## What it checks

**Website tab.** The Worker fetches the address and returns the raw facts: every redirect hop, response headers, cookie names and flags (values removed), any `<meta>` CSP, and whether plain `http://` sends you to `https://`. The browser grades them:

- Content-Security-Policy, directive by directive: `'unsafe-inline'`, `'unsafe-eval'`, wildcards and `https:` sources, missing `object-src`, `base-uri`, `frame-ancestors`, report-only versus enforced, nonces, hashes and `'strict-dynamic'`.
- Strict-Transport-Security, X-Content-Type-Options, framing (CSP `frame-ancestors` or X-Frame-Options), Referrer-Policy, Permissions-Policy, COOP, CORP, COEP, cookie flags, server and version leaks, and the HTTPS redirect.
- One score out of 100 with every lost point listed. Weights are on the How it works page.

**Email tab.**

- Domain check: SPF (record count, `all` qualifier, `ptr`, the 10-lookup limit through every `include:`), DMARC (policy, subdomain policy, `pct`, reporting) and DKIM at common selectors, looked up from your browser over DNS-over-HTTPS.
- Phishing check: paste raw headers to see the Received chain as a route, the Authentication-Results, and any From, Return-Path or Reply-To mismatch, with a plain verdict. Parsing runs in the browser; the text is never sent anywhere.

**Password tab.** The browser hashes the password with SHA-1 (Web Crypto), sends only the first 5 of the 40 hex characters to Have I Been Pwned's Pwned Passwords range API with `Add-Padding: true`, and looks for the other 35 in the reply on the page. The result shows the hash split into what was sent and what stayed, the request, and the first rows of the reply with yours masked. The password and full hash are never logged, stored, put in the URL or sent (`src/shared/pwned.ts`).

## Security

The scanner is a server that fetches addresses strangers give it, so server-side request forgery is the main risk. Every hop, including every redirect, is checked: http and https only, ports 80 and 443, no credentials, internal names refused, DNS resolved first and refused if any address is private, loopback, link-local, metadata or reserved (including IPv4 hidden in IPv6). Five redirects at most, 8 seconds, 256 KB, and 10 scans a minute per address. See [docs/threat-model.md](docs/threat-model.md).

The site itself sends a strict CSP with no inline script and Trusted Types (`public/_headers`).

## Layout

```
src/server/   Worker: SSRF guard (ssrf.ts, ip.ts) and /api/scan (worker.ts)
src/shared/   Graders shared by client and tests: csp, grade, fixes, email, phish, dns, pwned
src/client/   Page rendering (no framework, no innerHTML)
public/       index.html, how.html, styles.css, _headers, example scans, fonts
tests/        vitest unit tests
docs/         threat-model.md, sources.md
```

Every rule and claim is sourced in [docs/sources.md](docs/sources.md).

Fonts: Switzer (Fontshare) and Instrument Serif (SIL Open Font License), served from `public/fonts/`.

## Deploy

One Cloudflare Worker serves the pages in `public/` and runs `/api/*`. Live since 27 Nov 2026 on Workers (`header-audit`). To redeploy:

```sh
npm run check
npx wrangler deploy
```

Checked on the live site: a scan of a public site works, `169.254.169.254` and `localhost` are refused, other sites cannot call the API (`forbidden-origin`), and a burst of 40 requests gets a 429. The `SCAN_LIMIT` binding is Cloudflare's rate limiter, which counts loosely per location, so treat 10 a minute as a guide, not an exact cap. `global_fetch_strictly_public` is set in `wrangler.jsonc`.

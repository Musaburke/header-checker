# Threat model

Header Audit is a public page plus one API, `POST /api/scan`, that fetches a URL the visitor types and returns the response headers. A server that fetches arbitrary URLs is the textbook setup for server-side request forgery (SSRF), so that is the main thing this document is about.

## What we protect

| Asset | Why it matters |
| --- | --- |
| Internal networks reachable from the Worker | Admin panels and services that trust internal traffic. |
| Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) | Hand out credentials to anything that asks. |
| The Worker's capacity and Cloudflare account | Abuse as a free proxy, scanner or DoS amplifier. |
| Visitors' pasted email headers | Contain names, addresses, IPs and subjects. |
| Passwords typed into the Password tab | The most sensitive thing on the page; must never leave it. |
| Visitors' browsers | XSS through rendering attacker-controlled header values. |

## Attackers

- A visitor typing hostile URLs into the form or calling the API directly.
- A hostile website being scanned: it controls its DNS, redirects, headers and body.
- Another website trying to use our API from its own pages.

## Threats and defences

### 1. SSRF to internal or metadata addresses

**Attack.** Ask the scanner for `http://169.254.169.254/latest/meta-data/`, `http://localhost`, `http://10.0.0.1`, or a disguised form such as `http://2130706433`, `http://0x7f.1`, `http://[::ffff:127.0.0.1]`, `http://[64:ff9b::a00:1]`.

**Defence** (`src/server/ssrf.ts`, `src/server/ip.ts`):
1. Input refused if over 2048 characters, or containing whitespace, control characters or backslashes.
2. Parsed with the WHATWG URL parser, which normalises decimal, octal, hex and short IPv4 forms before any check runs.
3. Only `http:` and `https:`; only ports 80 and 443; no `user:password@`.
4. IP literals are checked against every special-purpose range in RFC 6890: loopback, RFC 1918 private, link-local, CGNAT `100.64/10`, `0/8`, multicast, broadcast, documentation, benchmarking, reserved, and IPv6 loopback, ULA, link-local, site-local, multicast. IPv6 forms that carry an IPv4 address (mapped, NAT64, 6to4, Teredo) are refused outright or unwrapped and checked as IPv4, because the address inside could be anything.
5. Internal-looking names refused before DNS: single labels, `localhost`, `.local`, `.internal`, `.lan`, `.corp`, `.home.arpa`, metadata hostnames and others.
6. Names are resolved over DNS-over-HTTPS (A and AAAA). If **any** address is non-public, the scan is refused. A CNAME to an internal name is refused too.

**Tests.** `tests/ssrf.test.ts` covers each blocked range and encoding, plus allowed public addresses. Run `npm test`.

### 2. Redirect to an internal address

**Attack.** A public site answers `302 Location: http://169.254.169.254/`.

**Defence.** Fetch runs with `redirect: "manual"`. Every `Location` is parsed and passes all the checks above, including a fresh DNS lookup, before it is followed. At most 5 redirects. Tested with fake fetchers in `tests/ssrf.test.ts`.

### 3. DNS rebinding

**Attack.** The name resolves to a public address when we check it, then to `127.0.0.1` when the runtime connects.

**Limit.** A Worker cannot pin a connection to an address it checked; `fetch()` resolves again.

**Defence.** The `global_fetch_strictly_public` compatibility flag is set in `wrangler.jsonc`. With it, Cloudflare's own `fetch()` refuses private and internal destinations whatever DNS says. Our own check is the first layer; the flag is the second. Residual risk: low, and it depends on Cloudflare's enforcement.

### 4. Resource abuse

**Attack.** Slow-loris targets, huge bodies, redirect loops, or thousands of scans.

**Defence.**
- One 8 second deadline covers the whole redirect chain and DNS.
- At most 256 KB of body is read (only for HTML, to find a `<meta>` CSP), then the stream is cancelled.
- Request bodies over 4 KB refused.
- Rate limit: 10 scans per minute per visitor IP (`SCAN_LIMIT` binding; an in-memory fallback in tests).
- Fixed `User-Agent` naming the tool, so site owners can see and block it.

### 5. Using the API as an open proxy from other sites

**Defence.** The API only answers requests whose `Origin` matches its own origin and whose `Sec-Fetch-Site` is `same-origin`. It returns headers and redacted cookies, never the body, so it is a poor proxy anyway. Only `POST` with `application/json`.

### 6. Leaking a scanned site's secrets

**Defence.** `Set-Cookie` values are removed in the Worker; only the cookie name and its attributes leave. Header values are capped at 8000 characters each and at most 40 cookies are kept. Nothing is stored or logged except an error message on unexpected failures.

### 7. XSS from hostile header values

**Attack.** A scanned site sends a header like `X-Foo: <img src=x onerror=alert(1)>`.

**Defence.**
- The client builds every node with `textContent` and `createElement` (`src/client/dom.ts`); there is no `innerHTML`.
- The page's own CSP: `default-src 'none'; script-src 'self'`, no inline script, and `require-trusted-types-for 'script'; trusted-types 'none'`, so any `innerHTML`-style sink throws.
- The API itself sends `Content-Security-Policy: default-src 'none'` and `nosniff`, so its JSON can never render as a page.

### 8. Privacy of pasted email headers

**Defence.** The phishing check parses pasted headers entirely in the browser (`src/shared/phish.ts`). No request carries them. The email tab's DNS lookups go from the browser straight to public DNS-over-HTTPS resolvers (`1.1.1.1`, `dns.google`), allowed by `connect-src`; our server never sees the domain.

### 8b. Leaking a password being checked

**Attack.** Anything that carries the password, or enough of its hash to look it up, off the page: our server, a third party, the address bar, browser history, storage, logs, a password manager saving it, or the reply size giving away the prefix.

**Defence.** Hashing runs in the browser (`crypto.subtle.digest`). The only request is `GET https://api.pwnedpasswords.com/range/<5 hex chars>` built by `rangeUrl()`, which refuses anything but a 5-character hex prefix; unit tests check the network layer only ever sees that prefix. The fetch sends no cookies (`credentials: "omit"`), no referrer and is not cached. `Add-Padding: true` hides the prefix from anyone measuring the encrypted reply size; zero-count padding lines are dropped. The field has no `name`, so the form can never submit it, the page never writes it to the URL, storage or console, and switching tabs clears it. `autocomplete="off"` and the common password-manager ignore attributes discourage saving it. `connect-src` lists `api.pwnedpasswords.com` and nothing else new. The reply is capped at 256 KB and parsed line by line as text, never as markup.

**Residual.** Have I Been Pwned learns that someone at this IP checked a hash starting with those 5 characters, shared with about two thousand others. On a real check the screen shows only the prefix; the other 35 characters are masked, and the reply list shows the reply's first lines rather than the ones next to yours, because an unsalted SHA-1 of a leaked password is easy to reverse. A screenshot of a *found* result still shows the prefix and the count, which together could point to one line of that prefix's public reply; the count is the result, so it stays.

### 9. Clickjacking and framing of the tool

**Defence.** `frame-ancestors 'none'` and `X-Frame-Options: DENY` on every page.

## Out of scope / accepted risks

- A determined attacker can still use the scanner to send GET requests to public sites at 10 per minute. That is the same as visiting them.
- Grades reflect one response from one location; sites that vary headers by path, cookie or region may grade differently elsewhere.
- Have I Been Pwned is trusted to answer honestly. A false "not found" only means a weak password is not flagged; it can't expose the password.
- DoH resolvers are trusted to answer honestly. A poisoned answer could only point at a public address (private ones are refused, and the platform flag blocks the rest).
- The rate limiter is Cloudflare's own and counts loosely per location: a burst of 40 requests on the live site got one 429, not exactly 10 per minute. It slows abuse; it does not cap it exactly.

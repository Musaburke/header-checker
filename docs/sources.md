# Sources

Every rule Header Audit applies, and every claim on its pages, traced to where it comes from. Where a number is our own judgement rather than a standard, it says so.

## Website headers

| Claim or rule | Source |
| --- | --- |
| What each security header does; `X-XSS-Protection` is obsolete | [MDN: HTTP headers reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers), [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) |
| Recommended header values (nosniff, `strict-origin-when-cross-origin`, `frame-ancestors 'none'`, COOP `same-origin`) | [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/), [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) |
| CSP directive syntax, fallback to `default-src`, nonces, hashes, `'strict-dynamic'`, report-only vs enforced, `<meta>` CSP cannot set `frame-ancestors` | [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/) |
| `'unsafe-inline'` and `'unsafe-eval'` defeat XSS protection; `object-src 'none'` and `base-uri` should always be set | [web.dev: Mitigate XSS with a strict CSP](https://web.dev/articles/strict-csp), [W3C CSP3](https://www.w3.org/TR/CSP3/) |
| `'unsafe-inline'` is ignored when a nonce or hash is present | [W3C CSP3](https://www.w3.org/TR/CSP3/) |
| HSTS `max-age`, `includeSubDomains`, `preload` | [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797) |
| Preload list needs `max-age` of at least one year (31536000), `includeSubDomains` and `preload` | [hstspreload.org](https://hstspreload.org/) |
| A `max-age` under six months is graded as weak | Our call, matching [MDN HTTP Observatory scoring](https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring) |
| Cookie flags `Secure`, `HttpOnly`, `SameSite`; `SameSite=None` needs `Secure`; `__Host-` prefix | [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) |
| COOP, CORP, COEP and cross-origin isolation | [MDN: HTTP headers reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers) |
| `Server` and `X-Powered-By` version strings help attackers pick exploits | [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) |
| Grade weights (CSP 25, HSTS 15, HTTPS redirect 10, framing 10, cookies 10, nosniff 5, referrer 5, permissions 5, COOP 5, leaks 5, CORP 3, COEP 2) and letter bands | Our call, explained on the How it works page. Weighted by how much harm each header prevents. |

## Email

| Claim or rule | Source |
| --- | --- |
| SPF syntax, one record per domain, `all` qualifiers, `ptr` deprecated, limit of 10 DNS lookups | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) (§3.2, §4.6.4, §5.5) |
| DMARC tags `p`, `sp`, `pct`, `rua`, `adkim`, `aspf`; alignment | [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) |
| DKIM keys live at `<selector>._domainkey.<domain>` | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376) |
| RSA DKIM keys must be at least 1024 bits; 2048 recommended | [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301) |
| Authentication-Results header format | [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601) |
| Received lines, Return-Path, From, Reply-To | [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321), [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) |
| DKIM selectors tried (google, selector1, selector2, k1 and others) | Common provider defaults; a guess, labelled as one in the UI. |

## Password check

| Claim or rule | Source |
| --- | --- |
| Range API: send the first 5 characters of the SHA-1 hash, get back every suffix with a count; match locally | [Have I Been Pwned API v3: Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords) |
| `Add-Padding: true` pads replies with zero-count lines so size doesn't reveal the prefix (the docs say 800 to 1,000 results; prefixes that already hold more real hashes get only a few padding lines, 15 to 90 in our checks on 25 November 2026) | [HIBP API v3](https://haveibeenpwned.com/API/v3#PwnedPasswords), [Troy Hunt: Enhancing Pwned Passwords privacy with padding](https://www.troyhunt.com/enhancing-pwned-passwords-privacy-with-padding/) |
| 16^5 = 1,048,576 possible prefixes; SHA-1 used as a lookup key | [Troy Hunt: Understanding HIBP's use of SHA-1 and k-anonymity](https://www.troyhunt.com/understanding-have-i-been-pwneds-use-of-sha-1-and-k-anonymity/) |
| k-anonymity design of the range search | [Cloudflare: Validating leaked passwords with k-anonymity](https://blog.cloudflare.com/validating-leaked-passwords-with-k-anonymity/) |
| Services should block passwords from previous breaches | [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) (blocklists) |
| Advice: separate password for email, three random words, password managers, 2-step verification | [NCSC: Top tips for staying secure online](https://www.ncsc.gov.uk/collection/top-tips-for-staying-secure-online) |
| CORS on the range API (allows `Add-Padding`) | Checked by request on 25 November 2026 (`access-control-allow-headers: Add-Padding`). |
| The example: "password" appears 52,373,976 times; prefix 5BAA6 returned 2,056 lines (1,978 real, 78 padding) | Real reply captured 25 November 2026, stored in `public/examples/password.json`. Counts grow as breaches are added. |
| No attribution required for the range API | [HIBP API v3, licence section](https://haveibeenpwned.com/API/v3#License) |

## SSRF defences

| Claim or rule | Source |
| --- | --- |
| Validate scheme, port and resolved address; check every redirect; beware odd IP encodings and DNS rebinding | [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) |
| Private, loopback, link-local, CGNAT, multicast, documentation and reserved ranges | [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890) |
| Cloud metadata at `169.254.169.254` (link-local) | [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) |
| IPv4 hidden inside IPv6: NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32` | [RFC 6052](https://www.rfc-editor.org/rfc/rfc6052), [RFC 3056](https://www.rfc-editor.org/rfc/rfc3056), [RFC 4380](https://www.rfc-editor.org/rfc/rfc4380) |
| `global_fetch_strictly_public` makes Worker `fetch()` refuse private destinations | [Cloudflare Workers compatibility flags](https://developers.cloudflare.com/workers/configuration/compatibility-flags/) |
| Per-IP rate limit binding | [Cloudflare Workers rate limiting](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/) |

## Example scans

`public/examples/github.json` and `public/examples/github-email.json` are real scans of github.com made through this tool's own `wrangler dev` server on 24 November 2026. The page labels them as examples with that date. Headers change, so a fresh scan may differ.

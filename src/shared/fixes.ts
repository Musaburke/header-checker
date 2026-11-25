// Turns one recommended header into the exact lines for each place people set headers.

export type Platform = "header" | "cloudflare" | "netlify" | "nginx" | "apache";

export const PLATFORMS: Array<{ id: Platform; name: string; file: string }> = [
  { id: "header", name: "Header", file: "The raw header line" },
  { id: "cloudflare", name: "Cloudflare", file: "public/_headers (Cloudflare Pages and Workers static assets)" },
  { id: "netlify", name: "Netlify", file: "netlify.toml" },
  { id: "nginx", name: "nginx", file: "inside the server { } block" },
  { id: "apache", name: "Apache", file: ".htaccess or the VirtualHost (needs mod_headers)" },
];

export type Fix = Record<Platform, string> & { note?: string };

const quoteNginx = (v: string) => `"${v.replace(/"/g, '\\"')}"`;
const quoteToml = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

/** The usual case: set one response header to one value. */
export function headerFix(name: string, value: string, note?: string): Fix {
  return {
    header: `${name}: ${value}`,
    cloudflare: `/*\n  ${name}: ${value}`,
    netlify: `[[headers]]\n  for = "/*"\n  [headers.values]\n    ${name} = ${quoteToml(value)}`,
    nginx: `add_header ${name} ${quoteNginx(value)} always;`,
    apache: `Header always set ${name} ${quoteNginx(value)}`,
    ...(note ? { note } : {}),
  };
}

/** Stop sending headers that name the server software or its version. */
export function removeFix(names: string[]): Fix {
  const serverOnly = names.every((n) => n.toLowerCase() === "server");
  const others = names.filter((n) => n.toLowerCase() !== "server");
  return {
    header: names.map((n) => `${n}: (remove, or send it without a version)`).join("\n"),
    cloudflare: others.length ? `/*\n${others.map((n) => `  ! ${n}`).join("\n")}` : "# Cloudflare sets its own Server header; nothing to do here.",
    netlify: "# Netlify cannot remove these with netlify.toml; stop the app or framework adding them.",
    nginx: ["server_tokens off;", ...others.map((n) => `proxy_hide_header ${n};`)].join("\n"),
    apache: ["ServerTokens Prod", "ServerSignature Off", ...others.map((n) => `Header always unset ${n}`)].join("\n"),
    note: serverOnly
      ? "Version numbers tell an attacker which known bugs to try first."
      : "Version numbers tell an attacker which known bugs to try first. In Express, app.disable('x-powered-by'); in PHP, expose_php = Off.",
  };
}

export function httpsRedirectFix(): Fix {
  return {
    header: "HTTP/1.1 301 Moved Permanently\nLocation: https://example.org/",
    cloudflare: "# Dashboard: SSL/TLS > Edge Certificates > Always Use HTTPS: On",
    netlify: "# Netlify redirects http to https on its own once a certificate is issued.",
    nginx: "server {\n  listen 80;\n  server_name example.org;\n  return 301 https://$host$request_uri;\n}",
    apache: "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
    note: "Send every plain http request to the https address with a 301.",
  };
}

export function cookieFix(name: string): Fix {
  const prefixed = name.startsWith("__Host-") || name.startsWith("__Secure-") ? name : `__Host-${name}`;
  const line = `Set-Cookie: ${prefixed}=…; Path=/; Secure; HttpOnly; SameSite=Lax`;
  return {
    header: line,
    cloudflare: `// Cookies are set by your code, not _headers. In a Worker:\nheaders.append("Set-Cookie", "${prefixed}=" + value + "; Path=/; Secure; HttpOnly; SameSite=Lax");`,
    netlify: `// In a Netlify Function:\nheaders: { "Set-Cookie": "${prefixed}=" + value + "; Path=/; Secure; HttpOnly; SameSite=Lax" }`,
    nginx: "proxy_cookie_flags ~ secure httponly samesite=lax;",
    apache: 'Header always edit Set-Cookie "^(.*)$" "$1; Secure; HttpOnly; SameSite=Lax"',
    note: "The __Host- prefix makes the browser refuse the cookie unless it is Secure, has Path=/ and no Domain. Leave HttpOnly off only for a cookie your own scripts must read.",
  };
}

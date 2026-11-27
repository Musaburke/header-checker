// Local dev only. Copies public/ to .dev-public/ with the two https-only rules taken out of _headers:
// upgrade-insecure-requests and HSTS. Safari applies both on http://localhost, so it asks for
// https://localhost/styles.css and the page shows unstyled. Production keeps both.
import { cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";

rmSync(".dev-public", { recursive: true, force: true });
cpSync("public", ".dev-public", { recursive: true });
const headers = readFileSync("public/_headers", "utf8")
  .replace(/; upgrade-insecure-requests/, "")
  .replace(/^\s*Strict-Transport-Security:.*\n/m, "");
writeFileSync(".dev-public/_headers", headers);
console.log("dev assets in .dev-public (no upgrade-insecure-requests, no HSTS)");

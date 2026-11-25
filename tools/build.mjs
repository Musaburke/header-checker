// Bundles the browser code into public/app.js. No inline script anywhere, so the CSP can stay strict.
import { build } from "esbuild";

await build({
  entryPoints: ["src/client/main.ts"],
  bundle: true,
  format: "esm",
  target: "es2022",
  minify: true,
  sourcemap: true,
  outfile: "public/app.js",
  logLevel: "warning",
});
console.log("built public/app.js");

// Bundles the browser code into public/. No inline script anywhere, so the CSP can stay strict.
// Splitting keeps Three.js in its own chunk, loaded with import() after the page has painted.
import { build } from "esbuild";
import { rmSync, readdirSync } from "node:fs";

for (const f of readdirSync("public")) if (/^(app|orb|chunk-[\w-]+)\.js(\.map)?$/.test(f)) rmSync(`public/${f}`);

await build({
  entryPoints: { app: "src/client/main.ts" },
  bundle: true,
  splitting: true,
  format: "esm",
  target: "es2022",
  minify: true,
  sourcemap: true,
  outdir: "public",
  chunkNames: "chunk-[hash]",
  logLevel: "warning",
});
console.log("built public/app.js");

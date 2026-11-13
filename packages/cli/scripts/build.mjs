import { build } from "esbuild";
import { chmodSync, mkdirSync } from "node:fs";

mkdirSync(new URL("../dist/", import.meta.url), { recursive: true });
const outfile = new URL("../dist/index.js", import.meta.url);
await build({
  entryPoints: [new URL("../src/index.ts", import.meta.url).pathname],
  outfile: outfile.pathname,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  minify: true,
  banner: { js: "#!/usr/bin/env node" },
  external: ["node:*"]
});
chmodSync(outfile, 0o755);

// Marks dist/cjs as CommonJS (the package root is "type": "module") and keeps the
// cdac bin executable so npm does not drop it on publish.
import { chmodSync, writeFileSync } from "node:fs";
writeFileSync(new URL("../dist/cjs/package.json", import.meta.url), JSON.stringify({ type: "commonjs" }) + "\n");
chmodSync(new URL("../dist/cli.js", import.meta.url), 0o755);

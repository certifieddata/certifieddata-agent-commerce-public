// Packs the package, installs the tarball into a throwaway project and checks that
// require(), import and the cdac bin all work from what npm would actually ship.
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";

const pkgDir = new URL("..", import.meta.url).pathname;
const work = mkdtempSync(join(tmpdir(), "cd-payments-pack-"));
const run = (cmd, args, cwd) => execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

try {
  run("npm", ["pack", "--pack-destination", work, "--ignore-scripts"], pkgDir);
  const tgz = readdirSync(work).find((f) => f.endsWith(".tgz"));
  assert.ok(tgz, "npm pack produced no tarball");
  const app = join(work, "app");
  run("mkdir", ["-p", app]);
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "pack-test", version: "0.0.0", private: true }));
  run("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", join(work, tgz)], app);

  const checks = `typeof m.CertifiedDataAgentCommerceClient === "function" && typeof m.verifyWebhookSignature === "function" && typeof m.CDACError === "function" && typeof m.RECEIPT_SCHEMA_VERSION === "string"`;
  const cjs = run("node", ["-e", `const m = require("@certifieddata/payments"); if (!(${checks})) throw new Error("bad CJS exports: " + Object.keys(m)); console.log("cjs ok")`], app);
  assert.match(cjs, /cjs ok/);
  writeFileSync(join(app, "esm.mjs"), `import * as m from "@certifieddata/payments"; if (!(${checks})) throw new Error("bad ESM exports"); console.log("esm ok");\n`);
  assert.match(run("node", ["esm.mjs"], app), /esm ok/);
  const client = run("node", ["-e", `const { CertifiedDataAgentCommerceClient: C } = require("@certifieddata/payments"); const c = new C({ apiKey: "cdp_test_x" }); console.log(typeof c.transactions.create)`], app);
  assert.equal(client.trim(), "function");
  assert.match(run(join(app, "node_modules", ".bin", "cdac"), ["--help"], app), /cdac — CertifiedData Agent Commerce CLI/);
  console.log("pack test: require, import and cdac bin all work from the tarball");
} finally {
  rmSync(work, { recursive: true, force: true });
}

#!/usr/bin/env node
// Deterministic public-boundary check: fails if any tracked file contains a denylisted token.
// No network. Usage: node scripts/check-public-denylist.mjs
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const config = JSON.parse(readFileSync(join(here, "public-denylist.config.json"), "utf8"));

const allow = config.publicEnvAllowlist.map((p) =>
  p.endsWith("*") ? { prefix: p.slice(0, -1) } : { exact: p },
);
const isAllowed = (t) => allow.some((a) => (a.exact ? a.exact === t : t.startsWith(a.prefix)));

const rules = [];
for (const [category, tokens] of Object.entries(config.categories)) {
  for (const token of tokens) {
    if (isAllowed(token)) continue;
    const esc = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    rules.push({ category, token, re: new RegExp(`(?<![A-Za-z0-9_])${esc}(?![A-Za-z0-9_])`) });
  }
}

const files = execFileSync("git", ["ls-files", "-z"], { cwd: root, encoding: "utf8" })
  .split("\0")
  .filter(Boolean)
  .filter((f) => !config.excludeFiles.includes(f) && !f.startsWith("node_modules/"));

const hits = [];
for (const f of files) {
  let buf;
  try { buf = readFileSync(join(root, f)); } catch { continue; } // deleted in working tree
  if (buf.includes(0)) continue; // binary
  const lines = buf.toString("utf8").split("\n");
  lines.forEach((line, i) => {
    for (const r of rules) {
      if (config.allowTokenInFiles?.[r.token]?.includes(f)) continue;
      if (r.re.test(line)) hits.push(`${f}:${i + 1}  [${r.category}] ${r.token}`);
    }
  });
}

if (hits.length) {
  console.error(`Public denylist check FAILED (${hits.length} hit(s)):`);
  for (const h of hits) console.error("  " + h);
  process.exit(1);
}
console.log(`Public denylist check passed (${files.length} tracked files, ${rules.length} tokens).`);

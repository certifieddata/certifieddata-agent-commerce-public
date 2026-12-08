#!/usr/bin/env node
// Publish every public workspace package whose current version is not on npm yet.
//
// Used by .github/workflows/release.yml in place of `changeset publish` because
// `changeset publish` ignores the "ignore" list in .changeset/config.json and would
// try to publish @certifieddata/mcp-server, which has its own tag-driven workflow
// (publish-mcp-server.yml) and its own npm trusted publisher.
//
//   node scripts/release-publish.mjs --check   prints the unpublished packages, sets
//                                              GITHUB_OUTPUT unpublished=<count>
//   node scripts/release-publish.mjs           publishes them (npm trusted publishing
//                                              via OIDC in CI), tags <name>@<version>
//                                              and prints "New tag:" lines for
//                                              changesets/action.
import { execFileSync } from "node:child_process";
import { appendFileSync, readdirSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const config = JSON.parse(readFileSync(join(root, ".changeset/config.json"), "utf8"));
const ignored = new Set(config.ignore ?? []);
const check = process.argv.includes("--check");

function onNpm(name, version) {
  try {
    const out = execFileSync("npm", ["view", `${name}@${version}`, "version"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    return out.trim() === version;
  } catch (e) {
    const msg = String(e.stderr ?? e.message);
    if (msg.includes("E404") || msg.includes("404")) return false;
    throw e;
  }
}

const pending = [];
for (const dir of readdirSync(join(root, "packages"))) {
  const pj = join(root, "packages", dir, "package.json");
  if (!existsSync(pj)) continue;
  const pkg = JSON.parse(readFileSync(pj, "utf8"));
  if (pkg.private || ignored.has(pkg.name)) continue;
  if (!onNpm(pkg.name, pkg.version)) pending.push({ dir: join(root, "packages", dir), name: pkg.name, version: pkg.version });
}

console.log(pending.length ? `Unpublished: ${pending.map((p) => `${p.name}@${p.version}`).join(", ")}` : "All public packages are already on npm.");

if (check) {
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `unpublished=${pending.length}\n`);
  process.exit(0);
}

for (const p of pending) {
  console.log(`Publishing ${p.name}@${p.version}`);
  // Publish with npm directly: npm >= 11.5.1 does trusted publishing (OIDC) and
  // provenance. (pnpm publish forwards --no-git-checks to npm 11, which rejects it.)
  const raw = readFileSync(join(p.dir, "package.json"), "utf8");
  if (raw.includes('"workspace:')) {
    throw new Error(`${p.name} has workspace: dependency ranges; npm publish cannot rewrite them.`);
  }
  execFileSync("npm", ["publish", "--access", "public", "--provenance"], { cwd: p.dir, stdio: "inherit" });
  const tag = `${p.name}@${p.version}`;
  try {
    execFileSync("git", ["tag", tag], { cwd: root, stdio: "inherit" });
  } catch {
    console.log(`Tag ${tag} already exists`);
  }
  console.log(`New tag: ${tag}`);
}

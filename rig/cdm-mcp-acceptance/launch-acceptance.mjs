#!/usr/bin/env node
// Launcher for the published @certifieddata/cdm-mcp@0.1.0 acceptance run. Zero dependencies (Node built-ins
// plus the local sanitizer, which also uses only node:crypto). Never imports @certifieddata/cdm-mcp or npm packages.
//
// The workflow invokes THIS script, so RIG_PAYER_PRIVATE_KEY only ever exists in the launcher's environment
// and in the isolated signer's environment. The harness process (run-published-cdm-mcp-acceptance.mjs), which
// loads the published MCP package, is spawned with an explicit clean environment that never contains the key.
// Deleting a variable from process.env does not scrub /proc/self/environ on Linux, so the key must never be
// in the harness's initial environment at all.
//
//   pay      start isolated-signer.mjs (key only in its env) on a 0600 Unix socket in a 0700 temp dir,
//            wait for the socket, then start the harness with the clean env.
//   dry_run  refuse to run if RIG_PAYER_PRIVATE_KEY is set; start a keyless isolated signer; clean harness env.
//
// Clean harness env: PATH, HOME, TMPDIR, GITHUB_ACTIONS, BASE_RPC_URL, CDM_ACCEPTANCE_MODE,
//   CDM_ACCEPTANCE_INSTALL_DIR, CDM_ACCEPTANCE_SOCKET_PATH, CDM_ACCEPTANCE_TOKEN_FILE, CDM_ACCEPTANCE_SUMMARY_OUT.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { redactString } from "./sanitize.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const PINS = { direct: "0xf643f75b1c7cf5ddb2fc673ce9e938072d47be35", stripe: "0xd0434c08757fff48b8aee902d1863da4340eebb8" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const mode = process.env.CDM_ACCEPTANCE_MODE || "dry_run";
const installDir = process.env.CDM_ACCEPTANCE_INSTALL_DIR || process.env.CDM_MCP_PUBLISHED_DIR || "";
const summaryDir = process.env.CDM_ACCEPTANCE_SUMMARY_OUT || process.env.RESULTS_DIR || join(tmpdir(), "cdm-mcp-published-acceptance");
let key = (process.env.RIG_PAYER_PRIVATE_KEY || "").trim() || null;
delete process.env.RIG_PAYER_PRIVATE_KEY;

const secrets = [];
if (key) secrets.push(key, key.replace(/^0x/, ""), key.replace(/^0x/, "").toUpperCase());
const say = (line) => process.stderr.write(redactString(String(line), secrets) + "\n");

let dir = null, signer = null, harness = null, exitCode = 1;
const signerExited = () => signer && signer.exitCode !== null;

async function stopChild(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const done = new Promise((r) => child.once("exit", r));
  child.kill("SIGTERM");
  const t = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } }, 5000);
  await done;
  clearTimeout(t);
}
async function cleanup() {
  await stopChild(harness);
  await stopChild(signer);
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = null;
}
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(sig, async () => { await cleanup(); process.exit(130); });
}

function forwardSanitized(stream, out) {
  let buf = "";
  stream.on("data", (c) => {
    buf += c.toString("utf8");
    const lines = buf.split("\n");
    buf = lines.pop();
    for (const l of lines) out.write(redactString(l, secrets) + "\n");
  });
  stream.on("end", () => { if (buf) out.write(redactString(buf, secrets) + "\n"); });
}

try {
  if (!["dry_run", "pay"].includes(mode)) { say("[launcher] invalid CDM_ACCEPTANCE_MODE"); throw new Error("invalid_mode"); }
  if (!installDir) { say("[launcher] CDM_ACCEPTANCE_INSTALL_DIR is required"); throw new Error("install_dir_required"); }
  if (mode === "dry_run" && key) { say("[launcher] refusing: RIG_PAYER_PRIVATE_KEY is set in dry_run mode"); key = null; throw new Error("key_present_in_dry_run"); }
  if (mode === "pay" && !key) { say("[launcher] refusing: pay mode requires RIG_PAYER_PRIVATE_KEY"); throw new Error("key_missing_in_pay"); }

  dir = mkdtempSync(join(tmpdir(), "cdm-accept-"));
  chmodSync(dir, 0o700);
  const socketPath = join(dir, "s.sock");
  const tokenFile = join(dir, "token");
  const token = randomBytes(32).toString("hex");
  secrets.push(token);
  if (process.env.GITHUB_ACTIONS === "true") process.stdout.write("::add-mask::" + token + "\n");
  writeFileSync(tokenFile, token, { mode: 0o600 });
  chmodSync(tokenFile, 0o600);

  const signerEnv = { PATH: process.env.PATH, CDM_SIGNER_SOCKET: socketPath, CDM_SIGNER_TOKEN: token,
    CDM_DIRECT_PAYTO: PINS.direct, CDM_STRIPE_PAYTO: PINS.stripe };
  if (mode === "pay") signerEnv.RIG_PAYER_PRIVATE_KEY = key;
  key = null; // the launcher keeps no copy beyond the signer's env
  signer = spawn(process.execPath, [join(here, "isolated-signer.mjs")], { env: signerEnv, stdio: ["ignore", "ignore", "pipe"] });
  signer.stderr.on("data", () => {});
  for (let i = 0; i < 100 && !existsSync(socketPath) && !signerExited(); i++) await sleep(50);
  if (!existsSync(socketPath) || !lstatSync(socketPath).isSocket()) { say("[launcher] isolated signer failed to start"); throw new Error("signer_start_failed"); }
  if ((lstatSync(socketPath).mode & 0o777) !== 0o600) { say("[launcher] signer socket is not mode 0600"); throw new Error("signer_socket_mode"); }

  const harnessEnv = {
    PATH: process.env.PATH,
    CDM_ACCEPTANCE_MODE: mode,
    CDM_ACCEPTANCE_INSTALL_DIR: resolve(installDir),
    CDM_ACCEPTANCE_SOCKET_PATH: socketPath,
    CDM_ACCEPTANCE_TOKEN_FILE: tokenFile,
    CDM_ACCEPTANCE_SUMMARY_OUT: resolve(summaryDir),
  };
  for (const k of ["HOME", "TMPDIR", "GITHUB_ACTIONS", "BASE_RPC_URL"]) if (process.env[k] !== undefined) harnessEnv[k] = process.env[k];
  // Test-only synchronization hooks (never set by the workflows): let a unit test pause the harness at startup
  // or make it throw an error containing a marker, to inspect the real harness process.
  for (const k of ["CDM_ACCEPTANCE_TEST_HOLD_FILE", "CDM_ACCEPTANCE_TEST_THROW"]) if (process.env[k] !== undefined) harnessEnv[k] = process.env[k];
  if ("RIG_PAYER_PRIVATE_KEY" in harnessEnv) throw new Error("launcher_bug_key_in_harness_env");

  harness = spawn(process.execPath, [join(here, "run-published-cdm-mcp-acceptance.mjs")], { env: harnessEnv, stdio: ["ignore", "pipe", "pipe"] });
  forwardSanitized(harness.stdout, process.stdout);
  forwardSanitized(harness.stderr, process.stderr);
  exitCode = await new Promise((r) => harness.once("exit", (code, signal) => r(code === null ? (signal ? 1 : 0) : code)));
} catch (e) {
  if (exitCode === 0) exitCode = 1;
  if (exitCode === 1 && e?.message && !/^(invalid_mode|install_dir_required|key_present_in_dry_run|key_missing_in_pay|signer_start_failed|signer_socket_mode)$/.test(e.message)) say("[launcher] failed");
  exitCode = exitCode || 1;
} finally {
  key = null;
  await cleanup();
}
process.exit(exitCode);

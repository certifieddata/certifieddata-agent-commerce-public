#!/usr/bin/env node
// Launcher for the published @certifieddata/cdm-mcp@0.2.0 acceptance run. Zero dependencies (Node built-ins
// plus the local sanitizer, which also uses only node:crypto). Never imports @certifieddata/cdm-mcp or npm packages.
//
// The workflow invokes THIS script. RIG_PAYER_PRIVATE_KEY only ever exists in the launcher's own initial
// environment (from the workflow step). The isolated signer receives the key over a stdin pipe, never in its
// environment, so /proc/<signer_pid>/environ never contains it. The harness process, which loads the published
// MCP package, is spawned with an explicit clean environment that never contains the key.
//
//   pay      on Linux, require kernel.yama.ptrace_scope >= 1 (fail closed) so same-UID processes cannot read
//            the launcher's /proc/<pid>/environ; start isolated-signer.mjs --key-stdin on a 0600 Unix socket
//            in a 0700 temp dir, send the key over stdin, wait for the socket, then start the harness.
//   dry_run  refuse to run if RIG_PAYER_PRIVATE_KEY is set; start a keyless isolated signer; clean harness env.
//
// Clean harness env: PATH, HOME, TMPDIR, GITHUB_ACTIONS, BASE_RPC_URL, CDM_ACCEPTANCE_MODE,
//   CDM_ACCEPTANCE_INSTALL_DIR, CDM_ACCEPTANCE_SOCKET_PATH, CDM_ACCEPTANCE_TOKEN_FILE, CDM_ACCEPTANCE_SUMMARY_OUT.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { redactString } from "./sanitize.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const PINS = { direct: "0xf643f75b1c7cf5ddb2fc673ce9e938072d47be35", stripe: "0xd0434c08757fff48b8aee902d1863da4340eebb8" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Fail closed unless the Yama ptrace scope is a valid integer >= 1. Missing or unreadable file fails. */
export function requireYamaPtraceScope(filePath = "/proc/sys/kernel/yama/ptrace_scope") {
  let raw;
  try { raw = readFileSync(filePath, "utf8"); } catch { throw new Error("ptrace_scope_unavailable"); }
  const text = raw.trim();
  if (!/^\d{1,2}$/.test(text)) throw new Error("ptrace_scope_invalid");
  const value = Number.parseInt(text, 10);
  if (!Number.isInteger(value) || value < 1) throw new Error("ptrace_scope_too_low");
  return value;
}

/** Explicit clean environment for the harness. Never includes RIG_PAYER_PRIVATE_KEY or the signer token. */
export function buildHarnessEnv({ mode, installDir, socketPath, tokenFile, summaryDir, source = process.env }) {
  const env = {
    PATH: source.PATH,
    CDM_ACCEPTANCE_MODE: mode,
    CDM_ACCEPTANCE_INSTALL_DIR: resolve(installDir),
    CDM_ACCEPTANCE_SOCKET_PATH: socketPath,
    CDM_ACCEPTANCE_TOKEN_FILE: tokenFile,
    CDM_ACCEPTANCE_SUMMARY_OUT: resolve(summaryDir),
  };
  for (const k of ["HOME", "TMPDIR", "GITHUB_ACTIONS", "BASE_RPC_URL"]) if (source[k] !== undefined) env[k] = source[k];
  // Test-only synchronization hooks (never set by the workflows): let a unit test pause the harness at startup
  // or make it throw an error containing a marker, to inspect the real harness process.
  for (const k of ["CDM_ACCEPTANCE_TEST_HOLD_FILE", "CDM_ACCEPTANCE_TEST_THROW"]) if (source[k] !== undefined) env[k] = source[k];
  if ("RIG_PAYER_PRIVATE_KEY" in env) throw new Error("launcher_bug_key_in_harness_env");
  return env;
}

/** Explicit clean environment for the isolated signer. The key is never placed here; it goes over stdin. */
export function buildSignerEnv({ socketPath, token, source = process.env }) {
  const env = { PATH: source.PATH, CDM_SIGNER_SOCKET: socketPath, CDM_SIGNER_TOKEN: token,
    CDM_DIRECT_PAYTO: PINS.direct, CDM_STRIPE_PAYTO: PINS.stripe };
  if ("RIG_PAYER_PRIVATE_KEY" in env) throw new Error("launcher_bug_key_in_signer_env");
  return env;
}

async function main() {
  const mode = process.env.CDM_ACCEPTANCE_MODE || "dry_run";
  const installDir = process.env.CDM_ACCEPTANCE_INSTALL_DIR || process.env.CDM_MCP_PUBLISHED_DIR || "";
  const summaryDir = process.env.CDM_ACCEPTANCE_SUMMARY_OUT || process.env.RESULTS_DIR || join(tmpdir(), "cdm-mcp-published-acceptance");
  let key = (process.env.RIG_PAYER_PRIVATE_KEY || "").trim() || null;
  delete process.env.RIG_PAYER_PRIVATE_KEY;

  const secrets = [];
  if (key) secrets.push(key, key.replace(/^0x/, ""), key.replace(/^0x/, "").toUpperCase());

  // Never crash on a closed stdout/stderr pipe; cleanup still runs in finally.
  for (const s of [process.stdout, process.stderr]) s.on("error", () => {});
  process.on("SIGPIPE", () => {}); // a closed pipe must not kill the launcher before cleanup
  const write = (stream, text) => { try { stream.write(text); } catch { /* EPIPE or closed stream */ } };
  const say = (line) => write(process.stderr, redactString(String(line), secrets) + "\n");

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
      for (const l of lines) write(out, redactString(l, secrets) + "\n");
    });
    stream.on("end", () => { if (buf) write(out, redactString(buf, secrets) + "\n"); });
  }

  const known = /^(invalid_mode|install_dir_required|key_present_in_dry_run|key_missing_in_pay|signer_start_failed|signer_socket_mode|ptrace_scope_unavailable|ptrace_scope_invalid|ptrace_scope_too_low)$/;
  try {
    if (!["dry_run", "pay"].includes(mode)) { say("[launcher] invalid CDM_ACCEPTANCE_MODE"); throw new Error("invalid_mode"); }
    if (!installDir) { say("[launcher] CDM_ACCEPTANCE_INSTALL_DIR is required"); throw new Error("install_dir_required"); }
    if (mode === "dry_run" && key) { say("[launcher] refusing: RIG_PAYER_PRIVATE_KEY is set in dry_run mode"); key = null; throw new Error("key_present_in_dry_run"); }
    if (mode === "pay" && !key) { say("[launcher] refusing: pay mode requires RIG_PAYER_PRIVATE_KEY"); throw new Error("key_missing_in_pay"); }
    if (mode === "pay" && process.platform === "linux") {
      try {
        const scope = requireYamaPtraceScope();
        say("[launcher] kernel.yama.ptrace_scope=" + scope + " (pay mode requires >= 1)");
      } catch (e) {
        say("[launcher] refusing pay mode: kernel.yama.ptrace_scope must be >= 1 (" + e.message + ")");
        throw e;
      }
    }

    dir = mkdtempSync(join(tmpdir(), "cdm-accept-"));
    chmodSync(dir, 0o700);
    const socketPath = join(dir, "s.sock");
    const tokenFile = join(dir, "token");
    const token = randomBytes(32).toString("hex");
    secrets.push(token);
    if (process.env.GITHUB_ACTIONS === "true") write(process.stdout, "::add-mask::" + token + "\n");
    writeFileSync(tokenFile, token, { mode: 0o600 });
    chmodSync(tokenFile, 0o600);

    const withKey = mode === "pay";
    signer = spawn(process.execPath, [join(here, "isolated-signer.mjs"), ...(withKey ? ["--key-stdin"] : [])],
      { env: buildSignerEnv({ socketPath, token }), stdio: [withKey ? "pipe" : "ignore", "ignore", "pipe"] });
    signer.stderr.on("data", () => {});
    if (withKey) {
      signer.stdin.on("error", () => {}); // EPIPE if the signer exits early; detected below by the missing socket
      signer.stdin.write(key + "\n");
      signer.stdin.end();
    }
    key = null;
    for (let i = 0; i < 100 && !existsSync(socketPath) && !signerExited(); i++) await sleep(50);
    if (!existsSync(socketPath) || !lstatSync(socketPath).isSocket()) { say("[launcher] isolated signer failed to start"); throw new Error("signer_start_failed"); }
    if ((lstatSync(socketPath).mode & 0o777) !== 0o600) { say("[launcher] signer socket is not mode 0600"); throw new Error("signer_socket_mode"); }

    const harnessEnv = buildHarnessEnv({ mode, installDir, socketPath, tokenFile, summaryDir });
    harness = spawn(process.execPath, [join(here, "run-published-cdm-mcp-acceptance.mjs")], { env: harnessEnv, stdio: ["ignore", "pipe", "pipe"] });
    forwardSanitized(harness.stdout, process.stdout);
    forwardSanitized(harness.stderr, process.stderr);
    exitCode = await new Promise((r) => harness.once("exit", (code, signal) => r(code === null ? (signal ? 1 : 0) : code)));
  } catch (e) {
    if (exitCode === 0) exitCode = 1;
    if (exitCode === 1 && e?.message && !known.test(e.message)) say("[launcher] failed");
    exitCode = exitCode || 1;
  } finally {
    key = null;
    await cleanup();
  }
  process.exit(exitCode);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) await main();

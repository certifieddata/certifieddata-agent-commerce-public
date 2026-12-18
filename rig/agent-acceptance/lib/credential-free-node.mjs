import { spawnSync } from "node:child_process";

// Do not inherit the payer key, CI tokens, NODE_OPTIONS, or arbitrary proxy settings.
// This isolates the environment, not the filesystem or the OS user.
export function spawnCredentialFreeNode(args, { timeout, input, maxBuffer = 1024 * 1024 } = {}) {
  return spawnSync(process.execPath, args, {
    env: {}, encoding: "utf8", timeout, input, maxBuffer,
    windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
  });
}

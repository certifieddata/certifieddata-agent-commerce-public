#!/usr/bin/env node
// Re-check the rig's public log yourself:
//   node verify-log.mjs [log.json URL]
// Checks the hash chain, then downloads each run's result.json and compares its SHA-256 with the log.
// For the signature on a result: gh attestation verify result.json --repo certifieddata/certifieddata-agent-commerce-public
import { createHash } from "node:crypto";
import { verifyChain } from "./lib/publish.mjs";
import { RESULTS_BASE_URL } from "./lib/config.mjs";

const url = process.argv[2] || RESULTS_BASE_URL + "log.json";
const logRes = await fetch(url);
if (!logRes.ok) { console.log("No log at " + url + " yet (HTTP " + logRes.status + ")."); process.exit(1); }
const log = await logRes.json();
const chain = verifyChain(log.runs);
console.log((chain.ok ? "✓" : "✗") + " hash chain over " + log.runs.length + " runs" + (chain.ok ? "" : " breaks at entry " + chain.at + " (" + chain.why + ")"));
let bad = 0;
for (const e of log.runs.slice(0, Number(process.env.LIMIT || 50))) {
  const res = await fetch(e.files.result);
  const got = createHash("sha256").update(Buffer.from(await res.arrayBuffer())).digest("hex");
  const ok = res.ok && got === e.result_sha256;
  if (!ok) bad++;
  console.log((ok ? "✓ " : "✗ ") + e.run_id + " " + e.overall + (e.tx_hash ? " https://basescan.org/tx/" + e.tx_hash : ""));
}
process.exitCode = chain.ok && !bad ? 0 : 1;

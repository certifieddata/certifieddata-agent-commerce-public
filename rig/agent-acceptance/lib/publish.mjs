import { existsSync, mkdirSync, readFileSync, writeFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { FRAMING, RESULTS_BASE_URL, PUBLIC_REPO } from "./config.mjs";
import { sha256Hex, stableStringify } from "./util.mjs";

export const LOG_SCHEMA = "certifieddata.agent-acceptance-rig.log.v1";
export const RESULT_SCHEMA = "certifieddata.agent-acceptance-rig.result.v1";
export const KEEP_VIDEOS = 30;
// How the run paid. Runs before the Stripe leg (Dec 13, 2026) have no rail field and were all x402 on Base.
export const RAIL_X402 = "x402_base";
export const RAIL_STRIPE = "stripe_mpp";

export const CSV_COLUMNS = ["date", "mode", "overall", "product", "product_url", "dataset", "amount_usd", "tx_hash", "basescan_url", "receipt_id", "cdr_record_id", "verification", "replay", "result_url", "rail", "buyer_receipt_id", "funding"];

export const fundingOf = (e) => e?.funding ?? (e?.mode === "paid" ? "funded" : "unfunded");

export function summarizeRuns(runs) {
  let funded = 0, unfunded = 0, paid = 0, dry_run = 0, test_mode = 0;
  let latestFunded = null, latestUnfunded = null;
  for (const e of runs) {
    const f = fundingOf(e);
    if (f === "funded") {
      funded++;
      if (!latestFunded) latestFunded = e;
    } else {
      unfunded++;
      if (!latestUnfunded) latestUnfunded = e;
    }
    if (e.mode === "paid") paid++;
    else if (e.mode === "test_mode") test_mode++;
    else dry_run++;
  }
  return {
    counts: { total: runs.length, funded, unfunded, by_mode: { paid, dry_run, test_mode } },
    latestFunded,
    latestUnfunded,
  };
}

const csvCell = (v) => {
  const s = v === null || v === undefined ? "" : String(v);
  // Leading = + - @ would be read as a formula by spreadsheet apps.
  const safe = /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
  return /[",\n\r]/.test(safe) ? '"' + safe.replace(/"/g, '""') + '"' : safe;
};

export function toCsv(entries) {
  const rows = entries.map((e) => [e.finished_at, e.mode, e.overall, e.product?.title ?? "", e.product?.url ?? "", e.dataset ? e.dataset.name + " " + e.dataset.version : "", e.amount_usd, e.tx_hash, e.basescan_url, e.receipt_id, e.cdr_record_id, e.verification, e.replay, e.files?.result, e.rail ?? RAIL_X402, e.buyer_receipt_id ?? null, fundingOf(e)]);
  return [CSV_COLUMNS, ...rows].map((r) => r.map(csvCell).join(",")).join("\n") + "\n";
}

export function readLog(dir) {
  const p = join(dir, "log.json");
  if (!existsSync(p)) return { schema: LOG_SCHEMA, framing: FRAMING, runs: [] };
  return JSON.parse(readFileSync(p, "utf8"));
}

/** sha256 of the entry without its own entry_sha256. Each entry names the one before it, newest first. */
export const entryHash = (e) => sha256Hex(stableStringify({ ...e, entry_sha256: undefined }));

export function verifyChain(runs) {
  for (let i = 0; i < runs.length; i++) {
    const e = runs[i];
    if (entryHash(e) !== e.entry_sha256) return { ok: false, at: i, why: "entry hash" };
    const prev = runs[i + 1];
    if ((prev ? prev.entry_sha256 : null) !== e.prev_entry_sha256) return { ok: false, at: i, why: "chain link" };
  }
  return { ok: true };
}

/**
 * Write one run into the results folder: runs/<id>/result.json (+ receipt, media), then prepend a
 * hash-chained entry to log.json and rebuild log.csv. Funded and unfunded runs are tracked and
 * reported separately (counts, latest-funded.json, latest-unfunded.json, and funding column).
 */
export function publishRun(dir, result, artifacts = {}) {
  const runDir = join(dir, "runs", result.run_id);
  mkdirSync(runDir, { recursive: true });
  const resultBytes = JSON.stringify(result, null, 2) + "\n";
  writeFileSync(join(runDir, "result.json"), resultBytes);
  const url = (name) => RESULTS_BASE_URL + "runs/" + result.run_id + "/" + name;
  const filesOut = { result: url("result.json") };
  for (const [key, { name, bytes }] of Object.entries(artifacts)) {
    if (!bytes) continue;
    writeFileSync(join(runDir, name), bytes);
    filesOut[key] = url(name);
  }
  const log = readLog(dir);
  const prev = log.runs[0] ?? null;
  const s = result.summary;
  const funding = result.funding ?? s.funding ?? (result.mode === "paid" ? "funded" : "unfunded");
  const entry = {
    run_id: result.run_id,
    rail: s.rail ?? result.rail ?? RAIL_X402,
    started_at: result.started_at,
    finished_at: result.finished_at,
    mode: result.mode,
    funding,
    overall: s.overall,
    product: s.product ?? null,
    dataset: s.dataset,
    amount_usd: s.amount_usd,
    network: s.network,
    tx_hash: s.tx_hash,
    basescan_url: s.tx_hash ? "https://basescan.org/tx/" + s.tx_hash : null,
    receipt_id: s.receipt_id,
    buyer_receipt_id: s.buyer_receipt_id ?? null,
    cdr_record_id: s.cdr_record_id,
    cdr_record_sha256: s.cdr_record_sha256,
    verification: s.verification,
    replay: s.replay,
    checks: { passed: s.passed, failed: s.failed, skipped: s.skipped },
    files: filesOut,
    result_sha256: sha256Hex(resultBytes),
    workflow_run_url: result.workflow_run_url ?? null,
    prev_entry_sha256: prev ? prev.entry_sha256 : null,
  };
  entry.entry_sha256 = entryHash(entry);
  const runs = [entry, ...log.runs];
  const { counts, latestFunded, latestUnfunded } = summarizeRuns(runs);
  const out = {
    schema: LOG_SCHEMA,
    framing: FRAMING,
    generated_at: result.finished_at,
    source_repo: "https://github.com/" + PUBLIC_REPO,
    verify_signature: "gh attestation verify runs/<run_id>/result.json --repo " + PUBLIC_REPO,
    counts,
    latest_funded_run_id: latestFunded?.run_id ?? null,
    latest_unfunded_run_id: latestUnfunded?.run_id ?? null,
    runs,
  };
  writeFileSync(join(dir, "log.json"), JSON.stringify(out, null, 2) + "\n");
  writeFileSync(join(dir, "log.csv"), toCsv(runs));
  writeFileSync(join(dir, "latest.json"), JSON.stringify(entry, null, 2) + "\n");
  if (latestFunded) writeFileSync(join(dir, "latest-funded.json"), JSON.stringify(latestFunded, null, 2) + "\n");
  if (latestUnfunded) writeFileSync(join(dir, "latest-unfunded.json"), JSON.stringify(latestUnfunded, null, 2) + "\n");
  pruneMedia(dir, runs);
  return entry;
}

/** Keep the JSON forever; keep videos only for the newest KEEP_VIDEOS runs so the branch stays small. */
export function pruneMedia(dir, runs) {
  for (const e of runs.slice(KEEP_VIDEOS)) {
    const runDir = join(dir, "runs", e.run_id);
    if (!existsSync(runDir)) continue;
    for (const f of readdirSync(runDir)) if (/\.(mp4|gif|webm)$/.test(f)) rmSync(join(runDir, f));
    for (const k of ["video_mp4", "video_gif"]) if (e.files?.[k]) e.files[k + "_pruned"] = true;
  }
}

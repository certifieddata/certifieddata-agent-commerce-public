import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FRAMING } from "./config.mjs";

const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const mark = { pass: "✓", fail: "✗", skip: "–" };

/** A plain one-page report of a run. The video is a recording of this page revealing each check in order. */
export function reportHtml(result) {
  const rows = result.checks.map((c, i) =>
    '<tr class="' + c.status + '" style="animation-delay:' + (0.6 + i * 0.45).toFixed(2) + 's"><td>' + mark[c.status] + "</td><td>" + esc(c.name) + "</td><td>" + esc(c.detail) + "</td></tr>").join("");
  const s = result.summary;
  return '<!doctype html><html><head><meta charset="utf-8"><title>Acceptance rig run ' + esc(result.run_id) + "</title><style>" +
    "body{font:15px/1.45 system-ui,sans-serif;margin:28px;color:#1b1f24;background:#fbfbf8}h1{font-size:22px;margin:0 0 4px}" +
    ".sub{color:#555;margin:0 0 14px}.note{background:#fff7e0;border:1px solid #e8d38f;padding:8px 12px;border-radius:8px;font-size:13px}" +
    "table{border-collapse:collapse;width:100%;margin-top:14px}td{padding:5px 8px;border-bottom:1px solid #e5e5e0;vertical-align:top;font-size:13px}" +
    "tr{opacity:0;animation:in .35s forwards}tr.pass td:first-child{color:#1a7f37;font-weight:700}tr.fail td:first-child{color:#c62828;font-weight:700}tr.skip td:first-child{color:#888}" +
    "@keyframes in{to{opacity:1}}.big{font-size:18px;margin-top:14px;opacity:0;animation:in .4s forwards;animation-delay:" + (0.8 + result.checks.length * 0.45).toFixed(2) + "s}" +
    "</style></head><body><h1>CertifiedData agent acceptance rig</h1>" +
    '<p class="sub">Run ' + esc(result.run_id) + " · " + esc(result.rail === "stripe_mpp" ? (result.mode === "test_mode" ? "Stripe leg, test mode, no real money" : "Stripe leg, dry run, nothing paid") : result.mode === "paid" ? "paid run, $0.05 USDC on Base" : "dry run, nothing signed or paid") + " · " + esc(result.finished_at) + "</p>" +
    '<p class="note">' + esc(FRAMING) + "</p><table>" + rows + "</table>" +
    '<p class="big"><strong>' + esc(s.overall.replace(/_/g, " ").toUpperCase()) + "</strong> · " + s.passed + " passed, " + s.failed + " failed, " + s.skipped + " skipped" +
    (s.tx_hash ? " · tx " + esc(s.tx_hash.slice(0, 18)) + "…" : "") + "</p></body></html>";
}

/** asciicast v2 of the run's terminal output (play with asciinema, or the web player). */
export function asciicast(lines, title) {
  const head = { version: 2, width: 110, height: 34, timestamp: Math.floor(Date.now() / 1000), title, env: { TERM: "xterm-256color" } };
  return [JSON.stringify(head), ...lines.map(([t, l]) => JSON.stringify([t, "o", l + "\r\n"]))].join("\n") + "\n";
}

/**
 * Record the report page with Playwright and convert it with ffmpeg. Returns { mp4, gif } buffers, or
 * nulls with a reason when the browser or ffmpeg is not available (the run itself still counts).
 */
export async function recordVideo(result) {
  let chromium;
  try { ({ chromium } = await import("playwright")); } catch { return { mp4: null, gif: null, reason: "playwright not installed" }; }
  const dir = mkdtempSync(join(tmpdir(), "rig-video-"));
  try {
    writeFileSync(join(dir, "report.html"), reportHtml(result));
    const browser = await chromium.launch();
    const context = await browser.newContext({ viewport: { width: 1000, height: 760 }, recordVideo: { dir, size: { width: 1000, height: 760 } } });
    const page = await context.newPage();
    await page.goto("file://" + join(dir, "report.html"));
    const total = 1800 + result.checks.length * 450;
    const steps = Math.ceil(total / 400);
    for (let i = 0; i < steps; i++) {
      await page.waitForTimeout(400);
      await page.evaluate((f) => window.scrollTo(0, document.body.scrollHeight * f), Math.min(1, i / steps));
    }
    await page.waitForTimeout(1500);
    await context.close();
    await browser.close();
    const webm = readdirSync(dir).find((f) => f.endsWith(".webm"));
    if (!webm) return { mp4: null, gif: null, reason: "no recording" };
    const src = join(dir, webm);
    const mp4 = spawnSync("ffmpeg", ["-y", "-loglevel", "error", "-i", src, "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "30", "-movflags", "+faststart", join(dir, "run.mp4")]);
    const gif = spawnSync("ffmpeg", ["-y", "-loglevel", "error", "-i", src, "-vf", "fps=4,scale=600:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=32[p];[b][p]paletteuse", join(dir, "run.gif")]);
    return {
      mp4: mp4.status === 0 ? readFileSync(join(dir, "run.mp4")) : null,
      gif: gif.status === 0 ? readFileSync(join(dir, "run.gif")) : null,
      reason: mp4.status === 0 ? null : "ffmpeg failed",
    };
  } catch (e) {
    return { mp4: null, gif: null, reason: e.message };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

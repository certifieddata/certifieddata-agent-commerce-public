// Three small synthetic datasets, generated from a fixed seed by our own code. No external data,
// no paid APIs, no real people, businesses, phone numbers or IP addresses. They are free samples
// for the rig's determinism check and for anyone who wants test data. Not certified, not for sale.
import { createHash } from "node:crypto";

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = (r, xs) => xs[Math.floor(r() * xs.length)];
const csv = (header, rows) => [header.join(","), ...rows.map((x) => x.join(","))].join("\n") + "\n";
const iso = (base, r, spanMin) => new Date(base + Math.floor(r() * spanMin) * 60000).toISOString().replace(".000", "");
const BASE = Date.UTC(2026, 0, 1);

export const DATASETS = {
  "synthetic-call-leads": {
    title: "Synthetic marketing call leads (CallWorth-style test data)",
    describe: "Made-up inbound call leads for testing call-tracking and lead-scoring tools.",
    build(r) {
      const rows = [];
      for (let i = 1; i <= 200; i++) {
        const dur = Math.floor(r() * 600);
        const intent = Math.round((0.2 * r() + Math.min(dur / 600, 1) * 0.8) * 100) / 100;
        rows.push(["L" + String(i).padStart(4, "0"), iso(BASE, r, 60 * 24 * 90), pick(r, ["search", "maps", "social", "referral", "direct"]),
          pick(r, ["home services", "legal", "dental", "auto repair", "insurance"]), dur, intent,
          intent > 0.7 ? "booked" : intent > 0.4 ? "follow_up" : "not_qualified"]);
      }
      return csv(["lead_id", "called_at", "channel", "vertical", "duration_s", "intent_score", "outcome"], rows);
    },
  },
  "synthetic-sports-predictions": {
    title: "Synthetic sports prediction records (V8 Predicts-style test data)",
    describe: "Made-up games, model probabilities and outcomes for testing prediction receipts. V8 Predicts is CertifiedData's internal evidence test bed.",
    build(r) {
      const rows = [];
      for (let i = 1; i <= 200; i++) {
        const p = Math.round((0.35 + r() * 0.4) * 1000) / 1000;
        const line = Math.round((p + (r() - 0.5) * 0.08) * 1000) / 1000;
        rows.push(["G" + String(i).padStart(4, "0"), pick(r, ["NFL", "NBA", "MLB", "NHL", "CFB", "EPL"]), iso(BASE, r, 60 * 24 * 180),
          "Team " + String.fromCharCode(65 + Math.floor(r() * 26)), p, line, r() < p ? "win" : "loss"]);
      }
      return csv(["game_id", "league", "starts_at", "side", "model_prob", "closing_implied_prob", "result"], rows);
    },
  },
  "synthetic-security-events": {
    title: "Synthetic login and fraud-signal events",
    describe: "Made-up authentication events for testing fraud and abuse detection. IPs come only from the documentation ranges (RFC 5737).",
    build(r) {
      const nets = ["192.0.2.", "198.51.100.", "203.0.113."];
      const rows = [];
      for (let i = 1; i <= 300; i++) {
        const fails = Math.floor(r() * r() * 12);
        const newDevice = r() < 0.15;
        const risk = Math.min(1, Math.round((fails / 12 + (newDevice ? 0.3 : 0) + r() * 0.1) * 100) / 100);
        rows.push(["E" + String(i).padStart(5, "0"), iso(BASE, r, 60 * 24 * 30), "user" + Math.floor(r() * 60),
          nets[Math.floor(r() * 3)] + (1 + Math.floor(r() * 254)), pick(r, ["password", "passkey", "sso", "otp"]),
          fails, newDevice, risk, risk > 0.6 ? "challenge" : "allow"]);
      }
      return csv(["event_id", "at", "account", "src_ip", "method", "recent_failures", "new_device", "risk_score", "decision"], rows);
    },
  },
};

export const SEED = 20261213;

export function generateAll(seed = SEED) {
  return Object.entries(DATASETS).map(([slug, d], i) => {
    const content = d.build(mulberry32(seed + i));
    return { slug, title: d.title, describe: d.describe, file: slug + ".csv", content,
      sha256: createHash("sha256").update(content).digest("hex"), rows: content.trim().split("\n").length - 1 };
  });
}

if (import.meta.url === "file://" + process.argv[1]) {
  for (const d of generateAll()) console.log(d.slug, d.rows, d.sha256);
}

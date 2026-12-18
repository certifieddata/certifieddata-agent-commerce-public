// Pinned public reference verifier from https://certifieddata.io/spec/evidence/v1/verify.mjs; SHA-256 b4279f9fb07586d8c019b0cba43c69ea803181f1e2a53a4fdbdebb974b65f1ed.
// This process receives only JSON data on stdin; no inherited environment.
import { verifyPassport } from "./vendor/evidence-v1-verify.mjs";
import { readFileSync } from "node:fs";
try {
  if (Object.keys(process.env).length !== 0) throw new Error("verifier environment must be empty");
  const bytes = readFileSync(0);
  if (bytes.length > 350000) throw new Error("verification input too large");
  const { evidence, keys, digest } = JSON.parse(bytes.toString("utf8"));
  process.stdout.write(JSON.stringify(verifyPassport(evidence, keys, digest)));
} catch {
  // Do not publish attacker-controlled error strings.
  process.stdout.write(JSON.stringify({ verified: false }));
  process.exitCode = 1;
}

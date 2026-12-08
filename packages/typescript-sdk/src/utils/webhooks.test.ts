import * as assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";

import { verifyWebhookSignature } from "./webhooks.js";

const SECRET = "whsec_test";
const PAYLOAD = '{"id":"evt_1","type":"payment_intent.succeeded"}';

function sign(payload: string, timestamp: string, secret: string = SECRET): string {
  const mac = createHmac("sha256", secret).update(`${timestamp}.${payload}`).digest("hex");
  return `t=${timestamp},v1=${mac}`;
}

function nowSeconds(): string {
  return String(Math.floor(Date.now() / 1000));
}

test("accepts a current valid webhook signature", async () => {
  const timestamp = nowSeconds();
  const result = await verifyWebhookSignature({
    payload: PAYLOAD,
    signature: sign(PAYLOAD, timestamp),
    timestamp,
    secret: SECRET,
  });
  assert.equal(result.valid, true);
});

test("rejects a tampered body", async () => {
  const timestamp = nowSeconds();
  const result = await verifyWebhookSignature({
    payload: PAYLOAD + " ",
    signature: sign(PAYLOAD, timestamp),
    timestamp,
    secret: SECRET,
  });
  assert.equal(result.valid, false);
  assert.equal(result.reason, "Signature mismatch");
});

test("rejects a stale timestamp", async () => {
  const timestamp = String(Math.floor(Date.now() / 1000) - 3600);
  const result = await verifyWebhookSignature({
    payload: PAYLOAD,
    signature: sign(PAYLOAD, timestamp),
    timestamp,
    secret: SECRET,
  });
  assert.equal(result.valid, false);
  assert.equal(result.reason, "Timestamp outside tolerance window");
});

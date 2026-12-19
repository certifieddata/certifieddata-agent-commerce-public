import { test } from "node:test";
import { strict as assert } from "node:assert";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { configFromEnv, createServer, type ServerConfig } from "./server.js";

interface Call { url: string; method: string; headers: Record<string, string>; body: unknown }

function mockFetch(handler: (c: Call) => { status?: number; json: unknown }) {
  const calls: Call[] = [];
  const impl = (async (url: string | URL, init?: RequestInit) => {
    const call: Call = {
      url: String(url),
      method: init?.method ?? "GET",
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    };
    calls.push(call);
    const r = handler(call);
    return new Response(JSON.stringify(r.json), { status: r.status ?? 200 });
  }) as unknown as typeof fetch;
  return { calls, impl };
}

async function connect(cfg: ServerConfig, impl: typeof fetch) {
  const server = createServer(cfg, impl);
  const client = new Client({ name: "test", version: "0.0.0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), client.connect(b)]);
  return client;
}

const KEYED: ServerConfig = { apiKey: "cdp_test_abc", baseUrl: "https://example.test", env: "sandbox" };
const KEYLESS: ServerConfig = { apiKey: "", baseUrl: "https://example.test", env: "sandbox" };
const text = (r: any) => String(r.content?.[0]?.text ?? "");

test("configFromEnv prefers CERTIFIEDDATA_* and falls back to CDAC_*", () => {
  assert.equal(configFromEnv({ CERTIFIEDDATA_API_KEY: "cdp_live_x", CDAC_API_KEY: "cdp_test_y" }).apiKey, "cdp_live_x");
  assert.equal(configFromEnv({ CDAC_API_KEY: "cdp_test_y" }).apiKey, "cdp_test_y");
  assert.equal(configFromEnv({ CERTIFIEDDATA_API_KEY: "cdp_live_x" }).env, "live");
  assert.equal(configFromEnv({ CERTIFIEDDATA_API_KEY: "cdp_test_x" }).env, "sandbox");
  assert.equal(configFromEnv({}).baseUrl, "https://certifieddata.io");
  assert.equal(configFromEnv({ CERTIFIEDDATA_BASE_URL: "https://x.test/" }).baseUrl, "https://x.test");
});

test("exposes the documented tools", async () => {
  const { impl } = mockFetch(() => ({ json: {} }));
  const client = await connect(KEYED, impl);
  const names = (await client.listTools()).tools.map((t) => t.name);
  for (const n of [
    "browse_marketplace", "check_spend_policy", "check_remaining_budget", "authorize_purchase",
    "execute_purchase", "verify_receipt", "verify_certificate", "certify_manifest",
    "get_agent_identity", "commerce_propose_action", "commerce_execute_action",
  ]) assert.ok(names.includes(n), `missing tool ${n}`);
});

test("verify_certificate works without a key and sends no Authorization header", async () => {
  const { calls, impl } = mockFetch(() => ({
    json: { verified: true, status: "ISSUED", checks: { signature_valid: true, schema_valid: true, not_revoked: true }, signing_key_id: "k1" },
  }));
  const client = await connect(KEYLESS, impl);
  const r = await client.callTool({ name: "verify_certificate", arguments: { certificate_id: "abc-123" } });
  assert.match(text(r), /Verified:\s+true/);
  assert.equal(calls[0]!.url, "https://example.test/api/verify/abc-123");
  assert.equal(calls[0]!.headers["Authorization"], undefined);
});

test("browse_marketplace and verify_receipt are public", async () => {
  const { calls, impl } = mockFetch((c) =>
    c.url.endsWith("/api/vendor/datasets")
      ? { json: { count: 0, items: [] } }
      : { json: { valid: true, signatureValid: true, hashValid: true, receipt: { id: "r1" } } },
  );
  const client = await connect(KEYLESS, impl);
  await client.callTool({ name: "browse_marketplace", arguments: {} });
  await client.callTool({ name: "verify_receipt", arguments: { receipt_id: "r1" } });
  assert.ok(calls.every((c) => c.headers["Authorization"] === undefined));
});

test("authenticated tools fail clearly with no key and never call the API", async () => {
  const { calls, impl } = mockFetch(() => ({ json: {} }));
  const client = await connect(KEYLESS, impl);
  for (const [name, args] of [
    ["certify_manifest", { manifest: { artifacts: [] } }],
    ["check_spend_policy", {}],
    ["execute_purchase", { authorization_id: "auth_1" }],
  ] as const) {
    let failed = false;
    try {
      const r = await client.callTool({ name, arguments: args as Record<string, unknown> });
      failed = Boolean((r as any).isError) || /CERTIFIEDDATA_API_KEY/.test(text(r));
      assert.match(text(r), /CERTIFIEDDATA_API_KEY/);
    } catch (e) {
      failed = /CERTIFIEDDATA_API_KEY/.test(String(e));
    }
    assert.ok(failed, `${name} should fail without a key`);
  }
  assert.equal(calls.length, 0);
});

test("certify_manifest sends the caller's Bearer key and surfaces quota/payment errors (no bypass)", async () => {
  const { calls, impl } = mockFetch(() => ({ status: 402, json: { error: "free_certificates_exhausted" } }));
  const client = await connect(KEYED, impl);
  const r = await client.callTool({ name: "certify_manifest", arguments: { manifest: { artifacts: [{ artifact_type: "dataset", content_hash: "00" }] } } });
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.url, "https://example.test/api/manifest/certify");
  assert.equal(calls[0]!.method, "POST");
  assert.equal(calls[0]!.headers["Authorization"], "Bearer cdp_test_abc");
  assert.equal((r as any).isError, true);
  assert.match(text(r), /402/);
});

test("authorize_purchase resolves the agent, builds the contract body and uses the key", async () => {
  const { calls, impl } = mockFetch((c) =>
    c.url.endsWith("/api/payments/agents")
      ? { json: { agents: [{ id: "agt_1", status: "active" }] } }
      : { json: { authorizationId: "auth_9", status: "authorized", policyDecision: "approved" } },
  );
  const client = await connect(KEYED, impl);
  const r = await client.callTool({
    name: "authorize_purchase",
    arguments: { dataset_slug: "fraud-detection-verification-sample", amount_cents: 4900, buyer_email: "a@b.co" },
  });
  assert.match(text(r), /auth_9/);
  assert.ok(calls.every((c) => c.headers["Authorization"] === "Bearer cdp_test_abc"));
  const body = calls[1]!.body as Record<string, any>;
  assert.equal(calls[1]!.url, "https://example.test/api/payments/authorize");
  assert.equal(body["agentId"], "agt_1");
  assert.equal(body["amount"], 4900);
  assert.match(String(body["idempotencyKey"]), /^mcp-[0-9a-f-]{36}$/);
  assert.equal(body["metadata"].environment, "sandbox");
});

test("keySafeBase allows https and localhost http only", async () => {
  const { keySafeBase } = await import("./server.js");
  assert.equal(keySafeBase("https://certifieddata.io"), true);
  assert.equal(keySafeBase("http://localhost:5000"), true);
  assert.equal(keySafeBase("http://127.0.0.1:5000"), true);
  assert.equal(keySafeBase("http://certifieddata.io"), false);
  assert.equal(keySafeBase("not a url"), false);
});

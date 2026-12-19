/**
 * CertifiedData MCP server (stdio).
 *
 * Every authenticated tool calls the public CertifiedData API with the caller's
 * own API key (cdp_test_... sandbox or cdp_live_... live), so authorization,
 * spend policy, free allowances and quotas are enforced server-side exactly as
 * for any other client. Nothing here bypasses them.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  buildAuthorizeBody,
  buildCommerceLifecycleEventBody,
  buildCommerceProposeBody,
  buildExecuteBody,
} from "./contract.js";

export const SERVER_NAME = "certifieddata-mcp-server";
export const SERVER_VERSION = "0.1.1";

export interface ServerConfig {
  /** CDP API key. Empty means public tools only. */
  apiKey: string;
  baseUrl: string;
  env: "sandbox" | "live";
}

/** Read config from the environment. CERTIFIEDDATA_API_KEY wins; CDAC_* are legacy aliases. */
export function configFromEnv(e: NodeJS.ProcessEnv = process.env): ServerConfig {
  const apiKey = (e["CERTIFIEDDATA_API_KEY"] ?? e["CDAC_API_KEY"] ?? "").trim();
  const baseUrl = (e["CERTIFIEDDATA_BASE_URL"] ?? e["CDAC_BASE_URL"] ?? "https://certifieddata.io").replace(/\/$/, "");
  const raw = e["CERTIFIEDDATA_ENV"] ?? e["CDAC_ENV"];
  const env = raw === "live" || raw === "sandbox" ? raw : apiKey.startsWith("cdp_live_") ? "live" : "sandbox";
  return { apiKey, baseUrl, env };
}

/** True when the API key may be sent to this base URL: https, or http to localhost only. */
export function keySafeBase(baseUrl: string): boolean {
  try {
    const u = new URL(baseUrl);
    if (u.protocol === "https:") return true;
    const host = u.hostname.replace(/^\[|\]$/g, "");
    return u.protocol === "http:" && (host === "localhost" || host === "127.0.0.1" || host === "::1");
  } catch {
    return false;
  }
}

export function createServer(cfg: ServerConfig, fetchImpl: typeof fetch = fetch): McpServer {
  const API_KEY = cfg.apiKey;
  const BASE_URL = cfg.baseUrl;
  const ENV = cfg.env;
  const UA = `CertifiedData-MCP/${SERVER_VERSION}`;

  async function parse(res: Response, method: string, path: string): Promise<unknown> {
    const text = await res.text();
    let json: unknown;
    try { json = JSON.parse(text); } catch { json = { raw: text }; }
    if (!res.ok) {
      const err = (json as Record<string, unknown>)?.["error"] ?? text;
      throw new Error(`CertifiedData API ${method} ${path} → ${res.status}: ${typeof err === "string" ? err : JSON.stringify(err)}`);
    }
    return json;
  }

  /** Authenticated call. Requires CERTIFIEDDATA_API_KEY. */
  async function cdpFetch(path: string, options: { method?: string; body?: unknown } = {}): Promise<unknown> {
    if (!API_KEY) {
      throw new Error(
        "CERTIFIEDDATA_API_KEY is not set. Create a key at https://certifieddata.io/dashboard/cdp/api-keys " +
        "(cdp_test_ for sandbox, cdp_live_ for live) and add it to this server's env block."
      );
    }
    if (!keySafeBase(BASE_URL)) {
      throw new Error(
        "CERTIFIEDDATA_BASE_URL must use https:// (plain http is only allowed for localhost), " +
        "so the API key is never sent unencrypted."
      );
    }
    const { method = "GET", body } = options;
    const res = await fetchImpl(`${BASE_URL}${path}`, {
      method,
      headers: { Authorization: `Bearer ${API_KEY}`, "Content-Type": "application/json", "User-Agent": UA },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return parse(res, method, path);
  }

  /** Public, unauthenticated read. */
  async function publicJson(path: string): Promise<unknown> {
    const res = await fetchImpl(`${BASE_URL}${path}`, { headers: { "User-Agent": UA } });
    return parse(res, "GET", path);
  }
  // Kept for the receipt tool, which tolerates non-JSON bodies.
  async function publicFetch(path: string): Promise<unknown> {
    const res = await fetchImpl(`${BASE_URL}${path}`, { headers: { "User-Agent": UA } });
    const text = await res.text();
    try { return JSON.parse(text); } catch { return { raw: text }; }
  }

  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });

// ── Tool: browse_marketplace ──────────────────────────────────────────────────

server.tool(
  "browse_marketplace",
  "List all certified synthetic datasets available for purchase on CertifiedData.io, " +
  "including prices, row counts, schemas, and certification details.",
  {},
  async () => {
    const data = await publicJson("/api/vendor/datasets") as {
      items: Array<{
        slug: string; name: string; description: string;
        rows: number; columns: number; format: string; algorithm: string;
        amountCents: number; amountDisplay: string; fields: string[];
        certifiedBy: string; signatureAlg: string;
      }>;
      count: number;
    };

    const formatted = data.items.map((d) =>
      `📦 ${d.name}\n` +
      `   Slug:      ${d.slug}\n` +
      `   Price:     ${d.amountDisplay}\n` +
      `   Size:      ${d.rows.toLocaleString()} rows × ${d.columns} columns (${d.format})\n` +
      `   Algorithm: ${d.algorithm} | Certified by: ${d.certifiedBy} (${d.signatureAlg})\n` +
      `   Fields:    ${d.fields.join(", ")}\n` +
      `   About:     ${d.description}`
    ).join("\n\n");

    return {
      content: [{
        type: "text",
        text: `CertifiedData Marketplace — ${data.count} datasets available\n\n${formatted}`,
      }],
    };
  }
);

// ── Tool: check_spend_policy ──────────────────────────────────────────────────

server.tool(
  "check_spend_policy",
  "Fetch the active payment policy for this agent account, including allowed payment rails, " +
  "per-transaction limit, daily limit, and any merchant restrictions.",
  {},
  async () => {
    try {
      // /api/payments/policy is the API-key-authenticated policy read added
      // for exactly this tool. The previous target (/api/cdp/policies) sits
      // behind browser-session auth, so every call from here 401'd.
      const data = await cdpFetch("/api/payments/policy") as {
        policy?: {
          id: string; name?: string; version?: string; status?: string;
          railAllowlist?: string[]; currencyAllowlist?: string[];
          merchantAllowlist?: string[];
          maxAmountCents?: number | null;
          dailyLimitCents?: number | null;
          monthlyLimitCents?: number | null;
          requireHumanReviewOverCents?: number | null;
          allowedPurposeTags?: string[];
          policyHash?: string;
        } | null;
        userCaps?: { agentPurchasesEnabled?: boolean };
      };

      const p = data.policy;
      if (!p) {
        return { content: [{ type: "text", text: "No active policy found. Contact your account admin." }] };
      }

      const usd = (c: number | null | undefined) =>
        typeof c === "number" ? `$${(c / 100).toFixed(2)}` : "unlimited";
      const list = (xs: string[] | undefined, empty: string) =>
        xs?.length ? xs.join(", ") : empty;

      return {
        content: [{
          type: "text",
          text:
            `Active Payment Policy (${p.name ?? p.id})\n` +
            `  Environment:        ${ENV}\n` +
            `  Rails allowed:      ${list(p.railAllowlist, "all rails")}\n` +
            `  Currencies:         ${list(p.currencyAllowlist, "all").toUpperCase()}\n` +
            `  Max per-tx:         ${usd(p.maxAmountCents)}\n` +
            `  Daily limit:        ${usd(p.dailyLimitCents)}\n` +
            `  Monthly limit:      ${usd(p.monthlyLimitCents)}\n` +
            `  Human review over:  ${usd(p.requireHumanReviewOverCents)}\n` +
            `  Allowed merchants:  ${list(p.merchantAllowlist, "all")}\n` +
            `  Purpose tags:       ${list(p.allowedPurposeTags, "any")}\n` +
            `  Policy ID:          ${p.id}\n` +
            `  Policy hash:        ${p.policyHash ?? "—"}`,
        }],
      };
    } catch (err) {
      return { content: [{ type: "text", text: `Policy check failed: ${(err as Error).message}` }] };
    }
  }
);

// ── Tool: check_remaining_budget ──────────────────────────────────────────────

server.tool(
  "check_remaining_budget",
  "Check how much of today's daily spend budget has been used and how much remains.",
  {},
  async () => {
    try {
      // Server-computed budget from /api/payments/policy — the same rolling
      // 24h/30d windows and counted statuses the execute-time caps enforce.
      // The old implementation re-derived "today" client-side from a 100-row
      // transaction page behind browser-session auth: wrong auth (always
      // 401), wrong window (calendar day vs rolling 24h), wrong data
      // (truncated at 100 rows).
      const data = await cdpFetch("/api/payments/policy") as {
        budget?: {
          spent24hCents: number;
          spent30dCents: number;
          dailyLimitCents: number | null;
          monthlyLimitCents: number | null;
          remaining24hCents: number | null;
          remaining30dCents: number | null;
        };
      };

      const b = data.budget;
      if (!b) {
        return { content: [{ type: "text", text: "Budget unavailable: policy endpoint returned no budget block." }] };
      }

      const usd = (c: number | null) =>
        typeof c === "number" ? `$${(c / 100).toFixed(2)}` : "unlimited";

      return {
        content: [{
          type: "text",
          text:
            `Budget Status (rolling windows, server-computed)\n` +
            `  Spent last 24h:   ${usd(b.spent24hCents)}\n` +
            `  Daily limit:      ${usd(b.dailyLimitCents)}\n` +
            `  Remaining (24h):  ${usd(b.remaining24hCents)}\n` +
            `  Spent last 30d:   ${usd(b.spent30dCents)}\n` +
            `  Monthly limit:    ${usd(b.monthlyLimitCents)}\n` +
            `  Remaining (30d):  ${usd(b.remaining30dCents)}`,
        }],
      };
    } catch (err) {
      return { content: [{ type: "text", text: `Budget check failed: ${(err as Error).message}` }] };
    }
  }
);

// ── Tool: authorize_purchase ──────────────────────────────────────────────────

server.tool(
  "authorize_purchase",
  "Create a policy-gated payment authorization for purchasing a dataset from the " +
  "CertifiedData marketplace. Returns an authorization ID that must be passed to " +
  "execute_purchase to complete the transaction.",
  {
    dataset_slug: z.string().describe(
      "The dataset slug from browse_marketplace (e.g. 'fraud-detection-verification-sample')"
    ),
    amount_cents: z.number().int().positive().describe(
      "Amount in cents (e.g. 4900 for $49.00)"
    ),
    buyer_email: z.string().email().describe(
      "Email address to receive the delivery confirmation and download link"
    ),
    note: z.string().optional().describe(
      "Optional note for the audit log (e.g. 'Training data for support classifier v2')"
    ),
    agent_id: z.string().optional().describe(
      "Agent account to authorize under. Omit to use your account's first active agent."
    ),
  },
  async ({ dataset_slug, amount_cents, buyer_email, note, agent_id }) => {
    // The API requires an agentId the requester owns. If the caller didn't
    // name one, discover it — GET /api/payments/agents is requester-scoped
    // and API-key-authenticated for exactly this.
    let resolvedAgentId = agent_id;
    if (!resolvedAgentId) {
      const agentsResp = await cdpFetch("/api/payments/agents") as {
        agents?: Array<{ id: string; name?: string; status?: string }>;
      };
      const active = (agentsResp.agents ?? []).find((a) => a.status === "active")
        ?? agentsResp.agents?.[0];
      if (!active) {
        throw new Error(
          "No agent account found for this API key. Create one in the CDP dashboard, " +
          "or pass agent_id explicitly."
        );
      }
      resolvedAgentId = active.id;
    }

    // Body shape is contract-tested against the API's authorizeSchema —
    // see mcp-contract.ts for why this is not built inline.
    const body = buildAuthorizeBody({
      dataset_slug,
      amount_cents,
      buyer_email,
      agent_id: resolvedAgentId,
      note,
      environment: ENV,
    });

    const data = await cdpFetch("/api/payments/authorize", { method: "POST", body }) as {
      authorizationId?: string; id?: string;
      status?: string; amountCents?: number;
      policyDecision?: string; message?: string;
    };

    const authId = data.authorizationId ?? data.id;
    if (!authId) {
      throw new Error(`Authorization failed: ${data.message ?? JSON.stringify(data)}`);
    }

    return {
      content: [{
        type: "text",
        text:
          `✅ Authorization created\n` +
          `  Authorization ID: ${authId}\n` +
          `  Dataset:          ${dataset_slug}\n` +
          `  Amount:           $${(amount_cents / 100).toFixed(2)}\n` +
          `  Buyer email:      ${buyer_email}\n` +
          `  Status:           ${data.status ?? "authorized"}\n` +
          `  Policy decision:  ${data.policyDecision ?? "approved"}\n\n` +
          `Next: call execute_purchase with authorization_id="${authId}" to complete the transaction.`,
      }],
    };
  }
);

// ── Tool: execute_purchase ────────────────────────────────────────────────────

server.tool(
  "execute_purchase",
  "Execute a payment authorization, completing the purchase. On success, the vendor " +
  "delivers the dataset download URL, certificate, SHA-256 hash, and license key. " +
  "A delivery email is sent immediately to the buyer. Returns the full fulfillment bundle.",
  {
    authorization_id: z.string().describe(
      "The authorization ID returned by authorize_purchase"
    ),
    buyer_email: z.string().email().optional().describe(
      "Buyer email (pass through from authorize_purchase for fulfillment)"
    ),
    dataset_slug: z.string().optional().describe(
      "Dataset slug (pass through from authorize_purchase for fulfillment)"
    ),
  },
  async ({ authorization_id, buyer_email, dataset_slug }) => {
    // Contract-tested against the API's executeSchema — see mcp-contract.ts.
    const body = buildExecuteBody({ authorization_id, dataset_slug, buyer_email });

    const data = await cdpFetch("/api/payments/execute", { method: "POST", body }) as {
      transactionId?: string;
      status?: string;
      receiptId?: string;
      receipt?: Record<string, unknown>;
      fulfillment?: {
        licenseKey:      string;
        downloadUrl:     string;
        certificateUrl:  string;
        verifyUrl:       string;
        datasetName:     string;
        datasetHash:     string;
        certificationId: string;
        rows:            number;
        columns:         number;
        format:          string;
        algorithm:       string;
        environment:     string;
        expiresAt:       string;
      };
      failureReason?: string;
    };

    const f = data.fulfillment;
    const receiptId = data.receiptId;

    let text =
      `🎯 Purchase executed — ${data.status?.toUpperCase() ?? "SUCCEEDED"}\n\n` +
      `  Transaction ID:  ${data.transactionId ?? "—"}\n` +
      `  Receipt ID:      ${receiptId ?? "—"}\n` +
      `  Status:          ${data.status ?? "—"}\n` +
      `  Environment:     ${ENV}\n`;

    if (f) {
      text +=
        `\n📦 Vendor Delivery\n` +
        `  Dataset:         ${f.datasetName}\n` +
        `  License key:     ${f.licenseKey}\n` +
        `  Format:          ${f.format} | ${f.rows.toLocaleString()} rows × ${f.columns} columns\n` +
        `  Algorithm:       ${f.algorithm}\n` +
        `  Download URL:    ${f.downloadUrl}\n` +
        `  Certificate:     ${f.certificateUrl}\n` +
        `  Expires at:      ${f.expiresAt}\n` +
        `\n🔐 Cryptographic Proof\n` +
        `  SHA-256 hash:    ${f.datasetHash}\n` +
        `  Certification:   ${f.certificationId}\n` +
        `  Signature:       Ed25519 ✓\n` +
        `  Verify URL:      ${f.verifyUrl}\n` +
        `\n✉️  Delivery email sent to buyer with download link, certificate, and hash.\n` +
        `\nThe verify URL is permanently public — paste it in a browser or share with\n` +
        `auditors to independently confirm this transaction occurred:\n` +
        `  ${f.verifyUrl}`;
    } else if (receiptId) {
      const verifyUrl = `${BASE_URL}/api/payments/verify/${encodeURIComponent(String(receiptId))}`;
      text += `\n  Verify URL: ${verifyUrl}`;
    }

    if (data.failureReason) {
      text += `\n\n⚠️  Failure reason: ${data.failureReason}`;
    }

    return { content: [{ type: "text", text }] };
  }
);

// ── Tool: verify_receipt ──────────────────────────────────────────────────────

server.tool(
  "verify_receipt",
  "Verify a payment receipt's Ed25519 signature and SHA-256 hash. This endpoint is " +
  "publicly accessible — no authentication required. Returns validity, signing key ID, " +
  "hash comparison, and full receipt metadata.",
  {
    receipt_id: z.string().describe(
      "The receipt ID to verify (UUID format, e.g. from execute_purchase output)"
    ),
  },
  async ({ receipt_id }) => {
    const data = await publicFetch(`/api/payments/verify/${encodeURIComponent(receipt_id)}`) as {
      valid?: boolean;
      hashValid?: boolean;
      signatureValid?: boolean;
      signingKeyId?: string;
      storedReceiptHash?: string;
      recomputedReceiptHash?: string;
      receipt?: {
        id: string;
        status?: string;
        amountCents?: number;
        currency?: string;
        merchantName?: string;
        createdAt?: string;
        environment?: string;
        metadata?: Record<string, unknown>;
      };
      error?: string;
    };

    if (data.error && !data.valid) {
      return { content: [{ type: "text", text: `Receipt verification failed: ${data.error}` }] };
    }

    const r = data.receipt;
    const hashMatch = data.storedReceiptHash === data.recomputedReceiptHash;

    const text =
      `🔐 Receipt Verification — ${receipt_id}\n\n` +
      `  Valid:              ${data.valid         ? "✅ YES" : "❌ NO"}\n` +
      `  Hash valid:         ${data.hashValid     ? "✅ YES" : "❌ NO"}\n` +
      `  Signature valid:    ${data.signatureValid ? "✅ YES" : "❌ NO"}\n` +
      `  Hash match:         ${hashMatch           ? "✅ YES" : "❌ NO"}\n` +
      `  Signing key:        ${data.signingKeyId ?? "—"}\n` +
      (data.storedReceiptHash    ? `  Stored hash:        ${data.storedReceiptHash.slice(0, 20)}…\n` : "") +
      (data.recomputedReceiptHash ? `  Recomputed hash:    ${data.recomputedReceiptHash.slice(0, 20)}…\n` : "") +
      (r ? (
        `\n  Receipt details:\n` +
        `    Amount:           $${((r.amountCents ?? 0) / 100).toFixed(2)} ${(r.currency ?? "usd").toUpperCase()}\n` +
        `    Merchant:         ${r.merchantName ?? "—"}\n` +
        `    Status:           ${r.status ?? "—"}\n` +
        `    Environment:      ${r.environment ?? ENV}\n` +
        `    Created:          ${r.createdAt ?? "—"}\n` +
        (r.metadata?.dataset_slug ? `    Dataset:          ${r.metadata.dataset_slug}\n` : "")
      ) : "") +
      `\nPublic verify URL:\n  ${BASE_URL}/api/payments/verify/${encodeURIComponent(receipt_id)}`;

    return { content: [{ type: "text", text }] };
  }
);

// ── Tool: get_agent_identity ──────────────────────────────────────────────────

server.tool(
  "get_agent_identity",
  "Fetch the registered identity (DID + public keys + verified attestations) for an agent account.",
  { agent_id: z.string().describe("Agent account id") },
  async ({ agent_id }) => {
    const data = await cdpFetch(`/api/agents/${encodeURIComponent(agent_id)}/identity`) as {
      item?: {
        did?: string;
        display_name?: string | null;
        status?: string;
        keys?: Array<{
          keyId: string;
          alg: string;
          revoked: boolean;
          createdAt: string;
        }>;
        attestations?: Array<{
          id: string;
          attestationType: string;
          verified: boolean;
          verifiedAt: string | null;
        }>;
      };
    };

    const item = data.item;
    if (!item) {
      return {
        content: [
          { type: "text", text: `No identity registered for agent ${agent_id}.` },
        ],
      };
    }

    const keyLines = (item.keys ?? [])
      .map(
        (k) =>
          `    ${k.keyId} (${k.alg})${k.revoked ? " — revoked" : ""}`,
      )
      .join("\n") || "    (none)";
    const attLines = (item.attestations ?? [])
      .filter((a) => a.verified)
      .map(
        (a) =>
          `    ${a.attestationType} ✓ ${a.verifiedAt ?? ""}`,
      )
      .join("\n") || "    (none)";

    const text =
      `🪪 Agent Identity — ${agent_id}\n\n` +
      `  DID:           ${item.did ?? "—"}\n` +
      `  Display name:  ${item.display_name ?? "—"}\n` +
      `  Status:        ${item.status ?? "—"}\n\n` +
      `  Keys:\n${keyLines}\n\n` +
      `  Verified attestations:\n${attLines}`;

    return { content: [{ type: "text", text }] };
  },
);

// ── Tool: verify_agent_attestation ────────────────────────────────────────────

server.tool(
  "verify_agent_attestation",
  "Issue a one-time challenge nonce for an agent identity. The caller signs the nonce " +
  "offline with the agent's private key and submits the signature via the /attest endpoint.",
  {
    agent_id: z.string().describe("Agent account id"),
    purpose: z.string().optional().describe("Attestation purpose (ownership | receipt_signing | policy_ack)"),
    key_id:  z.string().optional().describe("Expected key id for signing"),
  },
  async ({ agent_id, purpose, key_id }) => {
    const data = await cdpFetch(
      `/api/agents/${encodeURIComponent(agent_id)}/challenge`,
      { method: "POST", body: { purpose, keyId: key_id } },
    ) as { challenge: string; attestation_id: string; expires_at: string };

    const text =
      `🔑 Agent attestation challenge — ${agent_id}\n\n` +
      `  Challenge:      ${data.challenge}\n` +
      `  Attestation id: ${data.attestation_id}\n` +
      `  Expires at:     ${data.expires_at}\n\n` +
      `Sign the challenge string with the agent's private key and POST\n` +
      `{challenge, signature, keyId} to /api/agents/${agent_id}/attest.`;

    return { content: [{ type: "text", text }] };
  },
);

// ── Tool: get_license ─────────────────────────────────────────────────────────

server.tool(
  "get_license",
  "Fetch a dataset license issued to the calling CDP account (buyer surface).",
  { license_id: z.string().describe("Dataset license id") },
  async ({ license_id }) => {
    const data = await cdpFetch(
      `/api/licenses/${encodeURIComponent(license_id)}`,
    ) as {
      item?: {
        id: string;
        dataset_slug: string;
        certificate_id: string | null;
        license_spdx: string;
        usage_rights: string[];
        redistribution_allowed: boolean;
        commercial_use_allowed: boolean;
        seat_count: number | null;
        status: string;
        issued_at: string;
        expires_at: string | null;
        verify_url: string | null;
      };
    };

    const item = data.item;
    if (!item) {
      return {
        content: [
          { type: "text", text: `License ${license_id} not found.` },
        ],
      };
    }
    const text =
      `📄 Dataset license — ${item.id}\n\n` +
      `  Dataset:           ${item.dataset_slug}\n` +
      `  Certificate:       ${item.certificate_id ?? "—"}\n` +
      `  SPDX:              ${item.license_spdx}\n` +
      `  Usage rights:      ${item.usage_rights.join(", ") || "—"}\n` +
      `  Commercial use:    ${item.commercial_use_allowed ? "allowed" : "denied"}\n` +
      `  Redistribution:    ${item.redistribution_allowed ? "allowed" : "denied"}\n` +
      `  Seats:             ${item.seat_count ?? "unlimited"}\n` +
      `  Status:            ${item.status}\n` +
      `  Issued at:         ${item.issued_at}\n` +
      `  Expires at:        ${item.expires_at ?? "no expiry"}\n` +
      `  Verify URL:        ${item.verify_url ?? "—"}`;

    return { content: [{ type: "text", text }] };
  },
);

// ── Tool: rotate_license_token ────────────────────────────────────────────────

server.tool(
  "rotate_license_token",
  "Mint a fresh 48-hour download URL for an active dataset license.",
  {
    license_id: z.string().describe("Dataset license id"),
    reason: z.string().optional().describe("Optional rotation reason"),
  },
  async ({ license_id, reason }) => {
    const data = await cdpFetch(
      `/api/licenses/${encodeURIComponent(license_id)}/rotate-token`,
      { method: "POST", body: { reason } },
    ) as { download_url: string; expires_at: string };

    const text =
      `🔁 Token rotated for license ${license_id}\n\n` +
      `  New download URL:  ${data.download_url}\n` +
      `  Expires at:        ${data.expires_at}`;

    return { content: [{ type: "text", text }] };
  },
);

// ── Certified Commerce Gateway tools ─────────────────────────────────────────
//
// These tools EXPOSE the gateway; they never bypass it. Every proposal goes
// through policy evaluation; approval_required actions wait for a human in
// the CertifiedData dashboard (an API key cannot approve); execution happens
// once under the gateway's lock; evidence is Ed25519-signed by the server.

const COMMERCE_APPROVAL_NOTE =
  "Actions whose policy outcome is approval_required must be approved by the " +
  "controlling principal in the CertifiedData dashboard before execute succeeds. " +
  "This tool cannot approve anything.";

function describeCommerceAction(a: Record<string, any>): string {
  const exec = a.execution
    ? `\n  Execution:   ${a.execution.status} via ${a.execution.executor}` +
      (a.execution.reference ? ` (ref ${a.execution.reference})` : "") +
      (a.execution.failure_code ? ` — ${a.execution.failure_code}` : "")
    : "";
  const evidence = a.evidence ? `\n  Evidence:    ${a.evidence.hash} (key ${a.evidence.signing_key_id})` : "";
  return (
    `Action ${a.action_id}\n` +
    `  Status:      ${a.status}\n` +
    `  Environment: ${a.environment}\n` +
    `  Type:        ${a.action?.type} on ${a.action?.resource?.type}/${a.action?.resource?.id}\n` +
    `  Policy:      ${a.policy?.outcome} [${(a.policy?.reason_codes ?? []).join(", ")}]\n` +
    `  Attempts:    ${a.attempt_count ?? 0}` +
    exec +
    evidence
  );
}

server.tool(
  "commerce_propose_action",
  "Propose a governed commerce action through the Certified Commerce Gateway. " +
  "The gateway evaluates your agent's commerce policy deterministically and returns " +
  "allowed, denied, or approval_required. " + COMMERCE_APPROVAL_NOTE,
  {
    agent_id: z.string().describe("Your CertifiedData agent id"),
    merchant_id: z.string().optional().describe("Target merchant id (as configured by the operator)"),
    action_type: z.string().describe("Lowercase dotted action type, e.g. merchant.price.update"),
    resource_type: z.string().describe("Resource type, e.g. product"),
    resource_id: z.string().describe("Resource id, e.g. sku_123"),
    parameters: z.record(z.string(), z.unknown()).optional().describe("Bounded JSON parameters (depth ≤ 3, ≤ 32 keys)"),
    trace_id: z.string().optional().describe("Correlation id"),
    idempotency_key: z.string().optional().describe("Stable key so a retried call replays the same action"),
  },
  async (args) => {
    const data = (await cdpFetch("/api/commerce/actions", { method: "POST", body: buildCommerceProposeBody(args) })) as {
      action: Record<string, any>;
      idempotent: boolean;
    };
    return {
      content: [{ type: "text", text: `${data.idempotent ? "♻️ Replayed existing action" : "📝 Proposed"}\n${describeCommerceAction(data.action)}` }],
    };
  },
);

server.tool(
  "commerce_get_action",
  "Read a Certified Commerce Gateway action you proposed (status, policy outcome, execution, evidence hash).",
  { action_id: z.string().describe("Action id (cact_…)") },
  async ({ action_id }) => {
    const data = (await cdpFetch(`/api/commerce/actions/${encodeURIComponent(action_id)}`)) as { action: Record<string, any> };
    return { content: [{ type: "text", text: describeCommerceAction(data.action) }] };
  },
);

server.tool(
  "commerce_execute_action",
  "Execute an allowed or approved Certified Commerce Gateway action. Execution is " +
  "serialized: one attempt at a time against a committed target. Replays of an " +
  "already-executed action are idempotent. An indeterminate outcome means no " +
  "authoritative result was received — call commerce_reconcile_action, not execute, " +
  "which re-drives the same target with the same idempotency key. Denied actions cannot " +
  "be executed; approval_required actions need a human approval first. " + COMMERCE_APPROVAL_NOTE,
  { action_id: z.string().describe("Action id (cact_…)") },
  async ({ action_id }) => {
    const data = (await cdpFetch(`/api/commerce/actions/${encodeURIComponent(action_id)}/execute`, { method: "POST", body: {} })) as {
      action: Record<string, any>;
      idempotent: boolean;
    };
    return {
      content: [{ type: "text", text: `${data.idempotent ? "♻️ Already executed" : "▶️ Executed"}\n${describeCommerceAction(data.action)}` }],
    };
  },
);

server.tool(
  "commerce_reconcile_action",
  "Re-drive an indeterminate Certified Commerce Gateway action with the same idempotency key so the merchant's replay resolves it to executed or failed.",
  { action_id: z.string().describe("Action id (cact_…) in status indeterminate") },
  async ({ action_id }) => {
    const data = (await cdpFetch(`/api/commerce/actions/${encodeURIComponent(action_id)}/reconcile`, { method: "POST", body: {} })) as {
      action: Record<string, any>;
    };
    return { content: [{ type: "text", text: `🔁 Reconciled\n${describeCommerceAction(data.action)}` }] };
  },
);

server.tool(
  "commerce_append_lifecycle_event",
  "Append a refund, dispute, reversal or correction event to an executed commerce action. The signed evidence is never rewritten; the event references it.",
  {
    action_id: z.string().describe("Action id (cact_…)"),
    event_type: z.enum(["refund", "dispute", "reversal", "correction"]),
    payload: z.record(z.string(), z.unknown()).optional().describe("Bounded JSON payload"),
  },
  async ({ action_id, event_type, payload }) => {
    const data = (await cdpFetch(`/api/commerce/actions/${encodeURIComponent(action_id)}/events`, {
      method: "POST",
      body: buildCommerceLifecycleEventBody({ event_type, payload }),
    })) as { event: { id: string; eventType: string } };
    return { content: [{ type: "text", text: `➕ Appended ${data.event.eventType} (${data.event.id}) to ${action_id}` }] };
  },
);

server.tool(
  "commerce_get_evidence",
  "Fetch the Ed25519-signed evidence and lifecycle events for a commerce action. Verify by re-hashing the JCS-canonical payload and checking the signature against CertifiedData's published key.",
  { action_id: z.string().describe("Action id (cact_…)") },
  async ({ action_id }) => {
    const data = (await cdpFetch(`/api/commerce/actions/${encodeURIComponent(action_id)}/evidence`)) as {
      status: string;
      evidence: { hash: string; signature: string; signing_key_id: string; payload: unknown } | null;
      events: Array<{ eventType: string; createdAt: string }>;
    };
    const events = data.events.map((e) => `  - ${e.createdAt} ${e.eventType}`).join("\n");
    const text = data.evidence
      ? `Evidence for ${action_id} (status ${data.status})\n  Hash:      ${data.evidence.hash}\n  Key:       ${data.evidence.signing_key_id}\n  Signature: ${data.evidence.signature}\n  Payload:   ${JSON.stringify(data.evidence.payload)}\nEvents:\n${events}`
      : `No signed evidence yet for ${action_id} (status ${data.status}).\nEvents:\n${events}`;
    return { content: [{ type: "text", text }] };
  },
);


// ── Tool: verify_certificate ──────────────────────────────────────────────────

server.tool(
  "verify_certificate",
  "Verify a CertifiedData certificate by ID. Public, no API key required. Returns whether " +
  "the Ed25519 signature, schema and revocation checks pass, plus the signing key ID and " +
  "the public verification URL. Evidence only: this is not a compliance or legal opinion.",
  {
    certificate_id: z.string().min(1).describe("Certificate ID (UUID) to verify"),
  },
  async ({ certificate_id }) => {
    const data = (await publicJson(`/api/verify/${encodeURIComponent(certificate_id)}`)) as Record<string, any>;
    const c = (data["checks"] ?? {}) as Record<string, unknown>;
    const text =
      `Certificate ${certificate_id}\n` +
      `  Verified:         ${String(data["verified"])}\n` +
      `  Status:           ${String(data["status"] ?? "—")}\n` +
      `  Signature valid:  ${String(c["signature_valid"] ?? "—")}\n` +
      `  Schema valid:     ${String(c["schema_valid"] ?? "—")}\n` +
      `  Not revoked:      ${String(c["not_revoked"] ?? "—")}\n` +
      `  Signing key:      ${String(data["signing_key_id"] ?? "—")}\n` +
      `  Issued at:        ${String(data["issued_at"] ?? "—")}\n` +
      `  Verify URL:       ${String(data["verification_url"] ?? `${BASE_URL}/verify/${encodeURIComponent(certificate_id)}`)}`;
    return { content: [{ type: "text", text }] };
  }
);

// ── Tool: certify_manifest ────────────────────────────────────────────────────

server.tool(
  "certify_manifest",
  "Submit a provenance manifest to CertifiedData and receive signed certificates (one per " +
  "artifact). Requires CERTIFIEDDATA_API_KEY. Issuance goes through the same API key checks, " +
  "free allowance and quotas as every other client: the first certificate and 3 free " +
  "certificates per verified account are free, then $99 per certificate. This tool has no " +
  "bypass. Hash artifacts locally (SHA-256) and send hashes, never raw data.",
  {
    manifest: z.record(z.string(), z.unknown()).describe(
      "Manifest JSON: { artifacts: [{ artifact_type, content_hash, ... }], ... }. See https://github.com/certifieddata/certifieddata-manifest-examples"
    ),
  },
  async ({ manifest }) => {
    const data = await cdpFetch("/api/manifest/certify", { method: "POST", body: manifest });
    return { content: [{ type: "text", text: `Manifest certified.\n${JSON.stringify(data, null, 2)}` }] };
  }
);

  return server;
}

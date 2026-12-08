/**
 * MCP → payments API request contract.
 *
 * The MCP server's authorize_purchase tool shipped with a body that never
 * matched the API's authorizeSchema: it sent `amountCents`/`description`,
 * the schema requires `amount`/`purpose`, and it omitted two REQUIRED
 * fields (`agentId`, `idempotencyKey`). Every authorize call 400'd —
 * discovered live on 20 Aug 2026 when the demo loop was first actually run.
 *
 * These builders are the single place MCP request bodies are constructed,
 * extracted from mcp-server.ts so they can be contract-tested against the
 * API's real zod schemas (mcp-server.ts itself is untestable at import time:
 * it exits without CDAC_API_KEY and connects a stdio transport).
 *
 * tests/…/mcp-payments-contract.test.ts parses each builder's output with
 * the schema payments.ts actually enforces — the drift that shipped this
 * bug cannot recur silently.
 */
import { randomUUID } from "node:crypto";

export interface AuthorizePurchaseArgs {
  dataset_slug: string;
  amount_cents: number;
  buyer_email: string;
  agent_id: string;
  note?: string;
  environment: string;
}

/** Body for POST /api/payments/authorize — must satisfy authorizeSchema. */
export function buildAuthorizeBody(args: AuthorizePurchaseArgs): Record<string, unknown> {
  return {
    agentId: args.agent_id,
    rail: "stripe",
    currency: "usd",
    amount: args.amount_cents,
    purpose: `Dataset purchase: ${args.dataset_slug}${args.note ? ` — ${args.note}` : ""}`,
    // Idempotency key is REQUIRED by the schema. One per tool invocation:
    // an MCP retry of the same conversation step creates a new invocation,
    // and duplicate-suppression across retries belongs to the caller.
    idempotencyKey: `mcp-${randomUUID()}`,
    metadata: {
      vendor: "certifieddata_marketplace",
      dataset_slug: args.dataset_slug,
      buyer_email: args.buyer_email,
      note: args.note ?? null,
      environment: args.environment,
    },
  };
}

/** Body for POST /api/payments/execute — must satisfy executeSchema. */
export function buildExecuteBody(args: {
  authorization_id: string;
  dataset_slug?: string;
  buyer_email?: string;
}): Record<string, unknown> {
  return {
    authorizationId: args.authorization_id,
    expand: "receipt",
    _authMeta: {
      dataset_slug: args.dataset_slug ?? "",
      buyer_email: args.buyer_email ?? "",
    },
  };
}

// ── Certified Commerce Gateway (#354) ────────────────────────────────────────
//
// MCP exposes the gateway; it never bypasses it. These bodies are parsed with
// the gateway's own zod schemas in tests/api/mcp-commerce-contract.test.ts.

export interface ProposeCommerceActionArgs {
  agent_id: string;
  merchant_id?: string | null;
  action_type: string;
  resource_type: string;
  resource_id: string;
  parameters?: Record<string, unknown>;
  trace_id?: string;
  /** Caller-supplied so a retried tool call replays the same action. */
  idempotency_key?: string;
}

/** Body for POST /api/commerce/actions — must satisfy commerceActionProposalSchema. */
export function buildCommerceProposeBody(args: ProposeCommerceActionArgs): Record<string, unknown> {
  return {
    agent_id: args.agent_id,
    merchant_id: args.merchant_id ?? null,
    action_type: args.action_type,
    resource: { type: args.resource_type, id: args.resource_id },
    parameters: args.parameters ?? {},
    ...(args.trace_id ? { trace_id: args.trace_id } : {}),
    idempotency_key: args.idempotency_key ?? `mcp-${randomUUID()}`,
  };
}

/** Body for POST /api/commerce/actions/:id/events — must satisfy commerceLifecycleEventSchema. */
export function buildCommerceLifecycleEventBody(args: {
  event_type: "refund" | "dispute" | "reversal" | "correction";
  payload?: Record<string, unknown>;
}): Record<string, unknown> {
  return { event_type: args.event_type, payload: args.payload ?? {} };
}

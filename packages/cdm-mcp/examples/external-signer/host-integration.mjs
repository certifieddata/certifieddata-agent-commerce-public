// Turnkey host-side integration example for @certifieddata/cdm-mcp.
//
// Shows how a buyer's local agent host wires createServer() to its own local external signer
// daemon and private file-backed spend ledger, with no private keys inside the MCP server,
// model context, or MCP tool parameters, for both direct x402 and Stripe stablecoin rails.
//
// Start examples/external-signer/reference-signer.mjs first, then run this file with the
// CDM_* settings documented in examples/external-signer/README.md.
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "../../src/server.mjs";
import { configureExternalSignerFromEnv } from "../../src/external-signer.mjs";

const configured = await configureExternalSignerFromEnv({ ...process.env, CDM_ENABLE_EXTERNAL_SIGNER: "1" });
if (!configured) throw Error("external_signer_configuration_required");
const server = createServer({ pins: configured.pins, keys: configured.keys, authorizeAndSign: configured.authorizeAndSign });
await server.connect(new StdioServerTransport());
console.error("[cdm-mcp-host] running with buyer-owned external signer and durable spend ledger");

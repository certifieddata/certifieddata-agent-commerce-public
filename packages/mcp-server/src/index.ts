#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { configFromEnv, createServer, SERVER_VERSION } from "./server.js";

async function main() {
  const arg = process.argv[2];
  if (arg === "--version" || arg === "-v") {
    console.log(SERVER_VERSION);
    return;
  }
  const cfg = configFromEnv();
  const server = createServer(cfg);
  await server.connect(new StdioServerTransport());
  // stdout is the MCP channel; log to stderr only, and never print the key.
  const keyKind = !cfg.apiKey ? "none (public tools only)" : cfg.apiKey.startsWith("cdp_live_") ? "live" : cfg.apiKey.startsWith("cdp_test_") ? "test" : "unrecognized";
  console.error(`[certifieddata-mcp] started env=${cfg.env} base=${cfg.baseUrl} key=${keyKind}`);
}

main().catch((err) => {
  console.error("[certifieddata-mcp] fatal:", err);
  process.exit(1);
});

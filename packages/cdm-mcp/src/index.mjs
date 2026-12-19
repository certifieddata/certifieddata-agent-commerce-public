#!/usr/bin/env node
import { openSync, fstatSync, readFileSync, closeSync } from "node:fs";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server.mjs";
import { configureExternalSignerFromEnv } from "./external-signer.mjs";

function loadTrustedSnapshot(path) {
  if(!path)return undefined;
  const fd=openSync(path,"r");
  try {
    const stat=fstatSync(fd);
    if(!stat.isFile() || stat.size>262144) throw Error("invalid_key_snapshot");
    const bytes=readFileSync(fd);
    if(bytes.length>262144)throw Error("invalid_key_snapshot");
    return JSON.parse(bytes.toString("utf8"));
  }finally{closeSync(fd);}
}

try{
  // Default: prepare and verify only. Payment execution is enabled only by the explicit
  // operator opt-in CDM_ENABLE_EXTERNAL_SIGNER=1 with a complete, safe configuration.
  const external=await configureExternalSignerFromEnv(process.env);
  const server=external
    ? createServer({pins:external.pins,keys:external.keys,authorizeAndSign:external.authorizeAndSign})
    : createServer({
        pins:{direct:process.env.CDM_DIRECT_PAYTO,stripe:process.env.CDM_STRIPE_PAYTO},
        keys:loadTrustedSnapshot(process.env.CDM_TRUSTED_KEYS_FILE),
      });
  await server.connect(new StdioServerTransport());
  console.error(external
    ? "[cdm-mcp-v2] started (external signer opt-in: cdm_issue_evidence enabled; signing stays in the buyer's local signer; persistent spend ledger enforced)"
    : "[cdm-mcp-v2] started (prepare and verify only; no wallet execution in stock CLI)");
}catch{
  console.error("[cdm-mcp-v2] startup failed; review trusted key snapshot and recipient configuration, and external signer opt-in settings if enabled.");
  process.exitCode=1;
}

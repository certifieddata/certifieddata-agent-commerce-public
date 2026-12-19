#!/usr/bin/env node
import { openSync, fstatSync, readFileSync, closeSync } from "node:fs";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createServer } from "./server.mjs";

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
  const server=createServer({
    pins:{direct:process.env.CDM_DIRECT_PAYTO,stripe:process.env.CDM_STRIPE_PAYTO},
    keys:loadTrustedSnapshot(process.env.CDM_TRUSTED_KEYS_FILE),
  });
  await server.connect(new StdioServerTransport());
  console.error("[cdm-mcp-v2] started (prepare and verify only; no wallet execution in stock CLI)");
}catch{
  console.error("[cdm-mcp-v2] startup failed; review trusted key snapshot and recipient configuration.");
  process.exitCode=1;
}

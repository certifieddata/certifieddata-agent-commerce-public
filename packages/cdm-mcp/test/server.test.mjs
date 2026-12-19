import { test } from "node:test";
import assert from "node:assert/strict";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { readFileSync } from "node:fs";
import { createServer } from "../src/server.mjs";
async function withClient(config,run) {
  const server=createServer(config),client=new Client({name:"local-test",version:"1.0.0"}),[a,b]=InMemoryTransport.createLinkedPair();
  try {await Promise.all([server.connect(a),client.connect(b)]);await run(client);}
  finally {await client.close();await server.close();}
}
test("stock MCP is independent, does not expose a paid execution tool or secret input",async()=>{
  await withClient({},async client=>{
    const tools=(await client.listTools()).tools;
    assert.deepEqual(tools.map(t=>t.name).sort(),["cdm_discover","cdm_prepare_evidence","cdm_verify_evidence","cdm_verify_custody","cdm_workflow_guide"].sort());
    assert(!JSON.stringify(tools.map(t=>t.inputSchema)).includes("payment_signature"));
    const response=await client.callTool({name:"cdm_workflow_guide",arguments:{}});
    assert.equal(JSON.parse(response.content[0].text).custody_price_usd,"0.00");
  });
});
test("only an independently injected wallet adapter enables explicit side-effecting issue tool",async()=>{
  await withClient({authorizeAndSign:async()=>({approved:false})},async client=>{
    const t=(await client.listTools()).tools.find(t=>t.name==="cdm_issue_evidence");
    assert(t);assert.equal(t.annotations.readOnlyHint,false);assert.equal(t.annotations.destructiveHint,true);assert.equal(t.annotations.idempotentHint,false);
    assert.deepEqual(Object.keys(t.inputSchema.properties),["intent_id"]);
    const response=await client.callTool({name:"cdm_issue_evidence",arguments:{intent_id:"a".repeat(32)}});
    assert.equal(response.isError,true);
  });
});
test("cdm_verify_custody accepts optional schema-validated trusted_agent_key_ids",async()=>{
  await withClient({},async client=>{
    const tool=(await client.listTools()).tools.find(t=>t.name==="cdm_verify_custody");
    assert(tool.inputSchema.properties.trusted_agent_key_ids);
    assert(!(tool.inputSchema.required??[]).includes("trusted_agent_key_ids"));
    const bad=await client.callTool({name:"cdm_verify_custody",arguments:{chain:{},current_sha256:"a".repeat(64),trusted_agent_key_ids:["not-hex"]}});
    assert.equal(bad.isError,true);
    const missingKeys=await client.callTool({name:"cdm_verify_custody",arguments:{chain:{},current_sha256:"a".repeat(64),trusted_agent_key_ids:["b".repeat(64)]}});
    assert.equal(missingKeys.isError,true);
    assert.equal(JSON.parse(missingKeys.content[0].text).code,"trusted_key_snapshot_required");
  });
});
test("MCP serverInfo version matches package.json",async()=>{
  const pkg=JSON.parse(readFileSync(new URL("../package.json",import.meta.url),"utf8"));
  await withClient({},async client=>{
    assert.equal(client.getServerVersion().version,pkg.version);
    assert.equal(client.getServerVersion().name,"certifieddata-cdm-mcp-v2");
  });
});
test("discovery contract describes the published package",()=>{
  const d=JSON.parse(readFileSync(new URL("../discovery.json",import.meta.url),"utf8"));
  const pkg=JSON.parse(readFileSync(new URL("../package.json",import.meta.url),"utf8"));
  assert.equal(d.package_version,pkg.version);
  assert.equal(d.status,"published_on_npm");
  assert.equal(pkg.mcpName,"io.github.certifieddata/cdm-mcp");
});

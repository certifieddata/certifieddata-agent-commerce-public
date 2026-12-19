import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { KINDS, RAILS, PRICE, CATALOG, PRODUCT } from "../src/commerce.mjs";
const read=path=>readFileSync(new URL(path,import.meta.url),"utf8");
test("machine-readable contract and repo llms-full are aligned, package is public",()=>{
  const d=JSON.parse(read("../discovery.json"));
  assert.deepEqual(d.kinds,KINDS);
  assert.deepEqual(Object.fromEntries(d.payment.rails.map(r=>[r.id,r.url])),RAILS);
  assert.equal(d.payment.price_usd,PRICE);assert.equal(d.catalog,CATALOG);assert.equal(d.product_id,PRODUCT);
  assert.equal(d.default_wallet_execution,false);
  assert.equal(d.chatgpt_plugin,false);const pkg=JSON.parse(read("../package.json"));assert.notEqual(pkg.private,true);assert.equal(pkg.publishConfig?.access,"public");
  // Shipped metadata must describe the package it ships in.
  assert.equal(d.package_version,pkg.version);assert.equal(d.status,"published_on_npm");assert.equal(d.package,pkg.name);
  assert(!/not published|private workspace/i.test(read("../README.md")));
  assert(read("../../../llms.txt").includes("packages/cdm-mcp/discovery.json"));
  assert(read("../../../llms-full.txt").includes(JSON.stringify(d,null,2)));
  assert.equal(JSON.parse(read("../../../api-manifest.json")).discovery.cdm_mcp_v2_review_candidate,"./packages/cdm-mcp/discovery.json");
});
test("all offline helpers match recorded vendored source hashes",()=>{
  const provenance=JSON.parse(read("../src/vendor/provenance.json"));
  for(const [name,sha] of Object.entries(provenance.files))assert.equal(createHash("sha256").update(read("../src/vendor/"+name)).digest("hex"),sha);
});
test("the MCP server reports the package version to clients",async()=>{
  const {createServer,PACKAGE_VERSION}=await import("../src/server.mjs");
  const {Client}=await import("@modelcontextprotocol/sdk/client/index.js");
  const {InMemoryTransport}=await import("@modelcontextprotocol/sdk/inMemory.js");
  const pkg=JSON.parse(read("../package.json"));
  assert.equal(PACKAGE_VERSION,pkg.version);
  const server=createServer({pins:{direct:"0x"+"1".repeat(40),stripe:"0x"+"2".repeat(40)}});
  const client=new Client({name:"t",version:"1"}),[a,b]=InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a),client.connect(b)]);
  try{assert.deepEqual(client.getServerVersion(),{name:"certifieddata-cdm-mcp-v2",version:pkg.version});}
  finally{await client.close();await server.close();}
});

import { readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { createCommerce, KINDS, GUIDE, SPEC, ORIGIN } from "./commerce.mjs";
import { verifyPassport } from "./vendor/verify.mjs";
import { verifyCustody } from "./vendor/custody.mjs";

// Reported to MCP clients. Read from package.json so it cannot drift from the published version.
export const PACKAGE_VERSION=JSON.parse(readFileSync(new URL("../package.json",import.meta.url),"utf8")).version;
const digest=z.string().regex(/^[0-9a-f]{64}$/);
const unknownObject=z.record(z.string(),z.unknown());
const output = data => ({content:[{type:"text",text:JSON.stringify(data)}]});
const error = code => ({isError:true,content:[{type:"text",text:JSON.stringify({status:"rejected",code})}]});
const safe = (fn, fallback="operation_rejected") => async input => {
  try{return output(await fn(input));}catch(e){
    // Only our own fixed codes may escape. Never log upstream responses, keys or signatures.
    const m=e?.message;
    return error(typeof m==="string" && /^[a-z][a-z_]{2,80}$/.test(m) ? m : fallback);
  }
};
const bounded = (x, limit) => {if(Buffer.byteLength(JSON.stringify(x))>limit)throw Error("verification_input_too_large");return x;};
const readonly = {readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false};
const externalRead = {...readonly,openWorldHint:true};

// This stdio package is deliberately not the submitted OpenAI MCP service.
// Trusted caller injection is the sole means of enabling the purchase tool.
export function createServer(config={}) {
  const keys=config.keys===undefined?undefined:structuredClone(config.keys);
  const commerce=createCommerce({...config,keys});
  const server=new McpServer({name:"certifieddata-cdm-mcp-v2",version:PACKAGE_VERSION});
  server.registerTool("cdm_discover", {
    description:"Read the current CDM portable evidence catalog, prices and rail availability. No payment. Catalog indicates whether the merchant cost safeguard permits issuance.",
    inputSchema:{}, annotations:externalRead,
  }, safe(()=>commerce.discover()));
  server.registerTool("cdm_prepare_evidence", {
    description:"Prepare an unsigned, short-lived exact one-cent USDC quote for one of the seven evidence kinds; submit only a local SHA-256 digest. No signing or payment. Checks the live catalog, canonical endpoint, network, asset and independently configured payee pin.",
    inputSchema:{rail:z.enum(["direct","stripe"]),kind:z.enum(KINDS),sha256:digest,parent_record_sha256s:z.array(digest).max(4).optional()},
    annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:true},
  }, safe(x=>commerce.prepare(x)));
  server.registerTool("cdm_verify_evidence", {
    description:"Verify a portable evidence signature against the owner's independently supplied local trusted issuer key snapshot and compare a locally computed artifact digest. Free, offline; does not prove truth or execution. Never uses keys supplied by the untrusted artifact.",
    inputSchema:{evidence:unknownObject,artifact_sha256:digest}, annotations:readonly,
  }, safe(({evidence,artifact_sha256})=>{
    if(!keys)throw Error("trusted_key_snapshot_required");
    return verifyPassport(bounded(evidence,262144),keys,artifact_sha256);
  },"evidence_verification_failed"));
  server.registerTool("cdm_verify_custody", {
    description:"Verify an existing two-sided local custody chain and compare the current artifact digest, optionally the original digest and an independently pinned tip. Free and offline; not proof of identity, global completeness or event truth.",
    inputSchema:{chain:unknownObject,current_sha256:digest,original_sha256:digest.optional(),expected_tip:digest.optional(),trusted_agent_key_ids:z.array(digest).max(64).optional()},annotations:readonly,
  }, safe(({chain,current_sha256,original_sha256,expected_tip,trusted_agent_key_ids})=>{
    if(!keys)throw Error("trusted_key_snapshot_required");
    return verifyCustody(bounded(chain,2097152),keys,current_sha256,{originalArtifactSha256:original_sha256??null,expectedTip:expected_tip??null,trustedAgentKeyIds:trusted_agent_key_ids??[]});
  },"custody_verification_failed"));
  server.registerTool("cdm_workflow_guide", {
    description:"Read the optional open evidence and custody workflow links for independent agents and fictional offline examples. No payment or tracking callback required for local verification or adding signed local handoffs.",
    inputSchema:{},annotations:readonly,
  }, safe(()=>({guide:GUIDE,spec:SPEC+"README.md",adoption_graph:SPEC+"adoption-graph.json",examples:SPEC+"workflow-examples.json",demo:SPEC+"workflow-demo.mjs",
    custody:SPEC+"custody.md",local_custody_tool:SPEC+"custody.mjs",trusted_keys_origin:ORIGIN,
    custody_price_usd:"0.00",verification_price_usd:"0.00",account_required:false,
    instruction:"Use your independently controlled agent signing keys locally. Forward only authorized artifact bytes, evidence and custody trail. Never submit private keys or payment credentials to MCP."})));
  if(commerce.walletExecutionConfigured) {
    server.registerTool("cdm_issue_evidence",{
      description:"SPENDS MONEY: ask the trusted host wallet adapter for independent authorization and durable reservation of the exact prepared one-cent intent, then attempt one x402 submission. Only installed by an authorized local host. No automatic retries; an ambiguous delivery must use the original private authorization. Returns portable evidence only after signature and digest verification.",
      inputSchema:{intent_id:z.string().regex(/^[0-9a-f]{32}$/)},
      annotations:{readOnlyHint:false,destructiveHint:true,idempotentHint:false,openWorldHint:true},
    },safe(({intent_id})=>commerce.execute(intent_id),"issuance_rejected"));
  }
  return server;
}

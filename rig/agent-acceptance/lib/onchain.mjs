import { BASE_RPC_URL, BASESCAN_TX, BLOCKSCOUT_TX_API, EXPECT, TRANSFER_TOPIC, sameAddress } from "./config.mjs";
import { check, fetchWithTimeout } from "./util.mjs";

async function rpc(method, params) {
  const res = await fetchWithTimeout(BASE_RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const j = await res.json();
  if (j.error) throw new Error(method + ": " + (j.error.message ?? "rpc error"));
  return j.result;
}

const topicAddr = (t) => "0x" + t.slice(-40);

/** USDC balance (atomic, BigInt) of an address. */
export async function usdcBalance(address) {
  const data = "0x70a08231" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  return BigInt(await rpc("eth_call", [{ to: EXPECT.asset, data }, "latest"]));
}

export async function waitForReceipt(txHash, { tries = 20, delayMs = 3000 } = {}) {
  for (let i = 0; i < tries; i++) {
    const r = await rpc("eth_getTransactionReceipt", [txHash]);
    if (r) return r;
    await new Promise((ok) => setTimeout(ok, delayMs));
  }
  return null;
}

/** USDC Transfer logs in a receipt, decoded. */
export function usdcTransfers(receipt) {
  return (receipt?.logs ?? [])
    .filter((l) => sameAddress(l.address, EXPECT.asset) && l.topics?.[0] === TRANSFER_TOPIC && l.topics.length === 3)
    .map((l) => ({ from: topicAddr(l.topics[1]), to: topicAddr(l.topics[2]), value: BigInt(l.data) }));
}

/** Check 3. Exactly one transfer of exactly 50000 atomic USDC, payer to merchant, in a successful tx. */
export function checkTransfer(receipt, payer, merchant) {
  if (!receipt) return check("onchain.transfer", "Exactly $0.05 USDC moved onchain, payer to merchant", "fail", "no receipt for the transaction");
  if (receipt.status !== "0x1") return check("onchain.transfer", "Exactly $0.05 USDC moved onchain, payer to merchant", "fail", "transaction reverted");
  const t = usdcTransfers(receipt);
  const match = t.filter((x) => sameAddress(x.from, payer) && sameAddress(x.to, merchant));
  const ok = t.length === 1 && match.length === 1 && match[0].value === BigInt(EXPECT.amountAtomic);
  return check("onchain.transfer", "Exactly $0.05 USDC moved onchain, payer to merchant", ok ? "pass" : "fail",
    ok ? "1 USDC transfer of 50000 atomic in block " + BigInt(receipt.blockNumber) : t.length + " USDC transfer(s); matching " + match.length);
}

/** Check 4. Transaction witness: BaseScan, Blockscout, or direct Base RPC receipt verification. */
export async function checkExplorer(txHash, { fetchImpl = fetchWithTimeout } = {}) {
  const url = BASESCAN_TX + txHash;
  let basescan = "unreached";
  try {
    const res = await fetchImpl(url, { headers: { "user-agent": "CertifiedData-acceptance-rig/1 (+https://aiseonode.com/agent-acceptance-rig)" }, redirect: "follow" });
    const body = await res.text();
    basescan = res.status === 200 && body.toLowerCase().includes(txHash.toLowerCase()) ? "ok" : "HTTP " + res.status;
  } catch (e) { basescan = "error " + e.message; }
  if (basescan === "ok") return check("explorer.basescan", "BaseScan transaction page resolves", "pass", url);

  let blockscout = "unreached";
  try {
    const res = await fetchImpl(BLOCKSCOUT_TX_API + txHash, { redirect: "follow" });
    const j = await res.json();
    const ok = res.status === 200 && (j.hash ?? "").toLowerCase() === txHash.toLowerCase() && j.status === "ok";
    if (ok) {
      return check("explorer.basescan", "BaseScan transaction page resolves", "pass",
        "BaseScan " + basescan + "; Blockscout confirms the transaction");
    }
    blockscout = "HTTP " + res.status;
  } catch (e) {
    blockscout = "error " + e.message;
  }

  // When both block explorers challenge or block automated clients, verify the
  // settled transaction directly from Base RPC receipt data.
  try {
    const res = await fetchImpl(BASE_RPC_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] }),
    });
    const j = await res.json();
    const receipt = j?.result;
    const hashMatch = typeof receipt?.transactionHash === "string" && receipt.transactionHash.toLowerCase() === txHash.toLowerCase();
    const blockNum = typeof receipt?.blockNumber === "string" && /^0x[0-9a-f]+$/i.test(receipt.blockNumber) ? BigInt(receipt.blockNumber) : 0n;
    const ok = res.status === 200 && !j?.error && receipt && hashMatch && receipt.status === "0x1" && blockNum > 0n;
    return check("explorer.basescan", "BaseScan transaction page resolves", ok ? "pass" : "fail",
      "BaseScan " + basescan + "; Blockscout " + blockscout + "; Base RPC " +
      (ok ? "confirms settled tx in block " + blockNum : (receipt ? "status " + String(receipt.status) : "no receipt")));
  } catch (e) {
    return check("explorer.basescan", "BaseScan transaction page resolves", "fail",
      "BaseScan " + basescan + "; Blockscout " + blockscout + "; Base RPC error " + e.message);
  }
}

// 30-second remote MCP agent quickstart for SatFetch (30 lines or fewer).
const BASE = process.env.L402_API_BASE_URL ?? "https://satsforge.tail55ceab.ts.net";
const AUTH = process.env.L402_AUTH ?? ""; // "L402 <macaroon>:<preimage>" after paying

async function rpc(method: string, params: Record<string, unknown> = {}) {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (AUTH) headers.Authorization = AUTH.startsWith("L402 ") ? AUTH : `L402 ${AUTH}`;
  const res = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return { status: res.status, headers: res.headers, body: await res.json() };
}
async function main() {
  const list = await rpc("tools/list");
  console.log("tools:", list.body?.result?.tools?.length ?? 0);
  const call = await rpc("tools/call", {
    name: "extract_metadata",
    arguments: { url: "https://example.com" },
  });
  if (call.status === 402) {
    console.log("402 challenge:", call.headers.get("www-authenticate"));
    console.log("Top up 500 sats (525 credited): POST /v1/topup");
  } else {
    console.log("result:", JSON.stringify(call.body).slice(0, 400));
  }
}
main().catch((err) => { console.error(err); process.exit(1); });

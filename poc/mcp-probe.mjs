// Minimal MCP client used by the OpenShell POC probes. Runs inside the sandbox
// via node. Usage: node --input-type=module -e "<contents>" [allowed|denied]
const url = process.env.MCP_URL || "https://host.openshell.internal:18888/mcp";
const revision = "2025-11-25";
// With `node -e`, the first extra argument is process.argv[1].
const mode = process.argv[1] || "allowed";
let id = 0;

async function rpc(method, params, { notification = false, rawStatus = false } = {}) {
  const body = { jsonrpc: "2.0", method };
  if (params !== undefined) body.params = params;
  if (!notification) body.id = ++id;
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  if (method !== "initialize") headers["MCP-Protocol-Version"] = revision;
  // With an attached OpenShell provider this is the opaque placeholder; the
  // proxy substitutes the real bearer token only for the allowed endpoint.
  if (process.env.BROKER_TOKEN) headers["authorization"] = `Bearer ${process.env.BROKER_TOKEN}`;
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  const text = await res.text();
  if (rawStatus) return { status: res.status, text };
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${text}`);
  return text ? JSON.parse(text) : null;
}

const init = await rpc("initialize", {
  protocolVersion: revision,
  capabilities: {},
  clientInfo: { name: "openshell-poc-probe", version: "0.0.0" },
});
console.log("init:", JSON.stringify(init));
await rpc("notifications/initialized", undefined, { notification: true });

if (mode === "denied") {
  const r = await rpc("tools/call", { name: "delete_everything", arguments: {} }, { rawStatus: true });
  console.log("denied_tool_call:", JSON.stringify(r));
} else {
  const r = await rpc("tools/call", { name: "broker_status", arguments: {} });
  console.log("broker_status:", JSON.stringify(r));
}

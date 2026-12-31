// MCP probe for the real homelab broker through the OpenShell pilot policy.
// Runs inside the sandbox with the provider placeholder in BROKER_TOKEN and the
// OpenShell-injected CA env. Supports both JSON and SSE (text/event-stream)
// Streamable HTTP replies used by the real broker.
const url = process.env.MCP_URL || "https://host.openshell.internal:18788/mcp";
const revision = "2025-11-25";
const mode = process.argv[1] || "allowed";
let id = 0;
let sessionId = null;

function parseSse(text) {
  // Return the last JSON-RPC message carried in SSE data lines.
  const events = text.split(/\r?\n\r?\n/);
  let last = null;
  for (const event of events) {
    const data = event
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).trimStart())
      .join("\n");
    if (!data) continue;
    try { last = JSON.parse(data); } catch { /* ignore non-JSON keepalives */ }
  }
  return last;
}

async function rpc(method, params, { notification = false, rawStatus = false } = {}) {
  const body = { jsonrpc: "2.0", method };
  if (params !== undefined) body.params = params;
  if (!notification) body.id = ++id;
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  if (method !== "initialize") headers["MCP-Protocol-Version"] = revision;
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;
  const token = (process.env.BROKER_TOKEN || "").trim();
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  const sid = res.headers.get("mcp-session-id");
  if (sid) sessionId = sid;
  const text = await res.text();
  if (rawStatus) return { status: res.status, text };
  if (res.status === 202 || res.status === 204) return null;
  const contentType = (res.headers.get("content-type") || "").split(";")[0].trim();
  if (res.ok && contentType === "text/event-stream") return parseSse(text);
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${text}`);
  return text ? JSON.parse(text) : null;
}

const init = await rpc("initialize", {
  protocolVersion: revision,
  capabilities: { roots: {} },
  clientInfo: { name: "openshell-poc-probe", version: "0.0.0" },
});
console.log("initialize:", JSON.stringify(init));
await rpc("notifications/initialized", undefined, { notification: true });

if (mode === "denied") {
  const r = await rpc("tools/call", { name: "bunkerweb_ping", arguments: {} }, { rawStatus: true });
  console.log("denied_tool_call:", JSON.stringify(r));
} else {
  for (const name of ["broker_status", "opnsense_list_routes"]) {
    const r = await rpc("tools/call", { name, arguments: {} });
    console.log(`${name}:`, JSON.stringify(r));
  }
}

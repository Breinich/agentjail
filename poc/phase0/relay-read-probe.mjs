// Real relay read verb (status) through the OpenShell pilot policy/front.
// The provider placeholder is substituted by OpenShell; no token is read from a
// file. Uses the current worker's dispatch id only as a read-only target.
const dispatch = process.argv[2];
const token = (process.env.ORCA_RELAY_TOKEN || "").trim();
if (!token) { console.error("ORCA_RELAY_TOKEN is not set"); process.exit(2); }
const res = await fetch("https://host.openshell.internal:18789/relay", {
  method: "POST",
  headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
  body: JSON.stringify({ verb: "status", dispatch }),
});
console.log("http_status=" + res.status);
console.log(await res.text());

#!/usr/bin/env python3
"""Loopback-only HTTPS bridge for the OpenShell relay shims.

The live relay container (`relay-tls`) is only on the agentjail `orca-stack`
network and is not reachable from the host. This process terminates OpenShell
upstream TLS on a loopback-published port 127.0.0.1:18789 with a certificate
valid for host.openshell.internal (trusted by OpenShell via
additional_ca_bundle) and speaks the real relay JSON protocol over TLS to the
live `relay-tls:8789` from a sidecar attached to `orca-stack` (single relay:
live tokens, policy, audit, rate limits and Codeberg token). It can also point
at a local relay backend with --backend-host/--backend-server-name.

The OpenShell shims send HTTPS POST /relay with `Authorization: Bearer
<provider-placeholder>` and a JSON body. OpenShell substitutes the real per-bot
token in that header; this bridge moves the token into the relay's JSON `token`
field and forwards the request over TLS to relay.py. It never logs the token or
request body.
"""
import argparse
import json
import signal
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("relay-front: " + fmt % args + "\n")
        sys.stderr.flush()

    def _json(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _relay(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self._json(413, {"ok": False, "error": "request_too_large"})
            return
        raw = self.rfile.read(length) if length else b""
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._json(401, {"ok": False, "error": "not_authenticated"})
            return
        token = auth[len("Bearer "):].strip()
        if not token:
            self._json(401, {"ok": False, "error": "not_authenticated"})
            return
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"ok": False, "error": "bad_json"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"ok": False, "error": "bad_json"})
            return
        verb = payload.get("verb")
        payload.pop("token", None)
        payload["token"] = token
        line = (json.dumps(payload, separators=(",", ":")) + "\n").encode()

        ctx = ssl.create_default_context(cafile=self.server.ca_file)
        try:
            raw_sock = socket.create_connection(
                (self.server.backend_host, self.server.backend_port), timeout=120
            )
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=self.server.backend_server_name)
            with tls_sock:
                tls_sock.settimeout(120)
                tls_sock.sendall(line)
                chunks = []
                while True:
                    chunk = tls_sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if b"\n" in chunk:
                        break
        except Exception as exc:
            sys.stderr.write(f"relay-front: backend error type={type(exc).__name__} verb={verb!r}\n")
            sys.stderr.flush()
            self._json(502, {"ok": False, "error": "relay_front_backend_error", "message": "cannot reach relay backend"})
            return
        reply = b"".join(chunks).split(b"\n", 1)[0]
        try:
            parsed = json.loads(reply.decode("utf-8"))
        except Exception:
            self._json(502, {"ok": False, "error": "relay_front_bad_reply", "message": "unreadable relay reply"})
            return
        self._json(200, parsed)
        sys.stderr.write(f"relay-front: POST /relay verb={verb!r} ok={bool(parsed.get('ok'))}\n")
        sys.stderr.flush()

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/relay":
            self._json(404, {"ok": False, "error": "not_found"})
            return
        self._relay()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18789)
    ap.add_argument("--backend-host", default="127.0.0.1")
    ap.add_argument("--backend-port", type=int, default=18790)
    ap.add_argument("--backend-server-name", default="host.openshell.internal")
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--ca", required=True)
    args = ap.parse_args()

    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    httpd.backend_host = args.backend_host
    httpd.backend_port = args.backend_port
    httpd.backend_server_name = args.backend_server_name
    httpd.ca_file = args.ca
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    def _terminate(_signum, _frame):
        # PID 1 in the sidecar ignores the default SIGTERM action; exit cleanly.
        sys.exit(0)

    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGINT, _terminate)
    sys.stderr.write(
        f"relay-front: listening https://{args.bind}:{args.port}/relay -> "
        f"{args.backend_host}:{args.backend_port} (sni {args.backend_server_name})\n"
    )
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()

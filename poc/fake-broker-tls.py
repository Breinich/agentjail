#!/usr/bin/env python3
"""Minimal TLS MCP stand-in for the OpenShell evaluation spike.

This is NOT the real homelab broker. It exists to prove that an OpenShell
sandbox can reach a policy-approved TLS MCP endpoint and call one read-only
tool through OpenShell's L7 MCP inspection. It never touches the live broker,
its volumes, or its tokens.
"""
import argparse
import hashlib
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("fake-broker: " + fmt % args + "\n")
        sys.stderr.flush()

    def log_auth(self):
        if not self.server.log_auth:
            return
        auth = self.headers.get("Authorization")
        digest = hashlib.sha256(auth.encode()).hexdigest() if auth else "none"
        sys.stderr.write(f"fake-broker: auth_header_sha256={digest}\n")
        sys.stderr.flush()

    def _send(self, status, payload=None):
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"ok": True, "service": "fake-broker-tls"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/mcp":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid json"})
            return

        self.log_auth()
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}
        if method == "initialize":
            self._send(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "openshell-poc-fake-broker", "version": "0.0.0"},
                    },
                },
            )
        elif method == "notifications/initialized":
            self._send(202)
        elif method == "tools/list":
            self._send(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "broker_status", "description": "POC read-only status"},
                            {"name": "opnsense_list_routes", "description": "POC read-only routes"},
                        ]
                    },
                },
            )
        elif method == "tools/call":
            name = params.get("name")
            if name not in ("broker_status", "opnsense_list_routes"):
                self._send(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": f"unknown tool: {name}"}],
                        },
                    },
                )
                return
            result = {"poc": True, "tool": name, "read_only": True}
            self._send(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": False,
                        "content": [{"type": "text", "text": json.dumps(result)}],
                    },
                },
            )
        else:
            self._send(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"method not found: {method}"},
                },
            )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18888)
    ap.add_argument("--log-auth", action="store_true")
    args = ap.parse_args()

    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    httpd.log_auth = args.log_auth
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    sys.stderr.write(f"fake-broker: listening on https://{args.bind}:{args.port}/mcp\n")
    sys.stderr.flush()
    httpd.serve_forever()


if __name__ == "__main__":
    main()

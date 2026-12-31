#!/usr/bin/env python3
"""Additive loopback-only TLS front for the real homelab MCP broker.

Listens 127.0.0.1:18788 with a certificate for host.openshell.internal (trusted
by the OpenShell gateway via additional_ca_bundle), terminates TLS, and forwards
the HTTP request unchanged (including Authorization) to the real broker's
existing host-published endpoint 127.0.0.1:8787. It does not touch the broker or
agentjail containers/networks, and it never logs headers/bodies.
"""
import argparse
import http.client
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailers", "transfer-encoding", "upgrade"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("broker-front: " + fmt % args + "\n")
        sys.stderr.flush()

    def _forward(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else None
        # Normalise header names: incoming HTTP headers may be lower-case; never
        # pass a second Host/Connection/Content-Length header to upstream.
        headers = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in HOP and k.lower() not in ("host", "connection", "content-length")
        }
        headers["Host"] = f"127.0.0.1:{self.server.upstream_port}"
        headers["Connection"] = "close"
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self.server.upstream_port, timeout=60)
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = [(k, v) for k, v in resp.getheaders() if k.lower() not in HOP]
            status = resp.status
            conn.close()
        except Exception as exc:  # fail closed, no request details in the log
            sys.stderr.write(f"broker-front: upstream error type={type(exc).__name__}\n")
            sys.stderr.flush()
            self.send_response(502)
            payload = b'{"error":"broker_front_upstream_error"}'
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(status)
        for key, value in resp_headers:
            if key.lower() in ("content-length", "server", "date"):
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)
        sys.stderr.write(f"broker-front: {self.command} {self.path} -> {status} bytes={len(data)}\n")
        sys.stderr.flush()

    do_GET = _forward
    do_POST = _forward
    do_DELETE = _forward
    do_PUT = _forward
    do_PATCH = _forward
    do_HEAD = _forward
    do_OPTIONS = _forward


class BrokerFrontServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ssl.SSLError, OSError)):
            return
        super().handle_error(request, client_address)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18788)
    ap.add_argument("--upstream-port", type=int, default=8787)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    args = ap.parse_args()

    httpd = BrokerFrontServer((args.bind, args.port), Handler)
    httpd.upstream_port = args.upstream_port
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    sys.stderr.write(f"broker-front: listening https://{args.bind}:{args.port} -> http://127.0.0.1:{args.upstream_port}\n")
    sys.stderr.flush()
    httpd.serve_forever()


if __name__ == "__main__":
    main()

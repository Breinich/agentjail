#!/usr/bin/env python3
"""Drive pi's JSONL RPC mode over plain pipes (no tty), like Orca does.

Sends get_state and one bash tool call, waits for both responses, prints the
records, and exits 0 only if both succeeded. Usage:
  pi-rpc-probe.py -- <command...>
"""
import json
import subprocess
import sys
import threading
import time

if "--" not in sys.argv:
    sys.exit(__doc__)
argv = sys.argv[sys.argv.index("--") + 1:]
probes = [
    {"id": "h1", "type": "get_state"},
    {"id": "b1", "type": "bash", "command": "id; echo host=$(hostname); echo pi=$(command -v pi)"},
]
timeout = float(sys.argv[sys.argv.index("--timeout") + 1]) if "--timeout" in sys.argv else 60.0

child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
responses = {}
done = threading.Event()


def reader():
    for raw in child.stdout:
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            print(f"non-json: {line[:200]}", file=sys.stderr)
            continue
        print(json.dumps(rec)[:1000])
        if rec.get("type") == "response":
            responses[rec.get("id")] = rec
            if all(p["id"] in responses for p in probes):
                done.set()


threading.Thread(target=reader, daemon=True).start()
for probe in probes:
    child.stdin.write((json.dumps(probe) + "\n").encode())
    child.stdin.flush()
done.wait(timeout)
try:
    child.stdin.close()
except BrokenPipeError:
    pass
try:
    rc = child.wait(timeout=20)
except subprocess.TimeoutExpired:
    child.kill()
    rc = "killed"

ok = rc == 0 and all(responses.get(p["id"], {}).get("success") is True for p in probes)
print(f"pi-rpc: ok={ok} exit={rc}", file=sys.stderr)
sys.exit(0 if ok else 1)

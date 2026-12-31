# OpenShell evaluation spike — POC findings, cutover and rollback plan

> **Current status (2026-12-31):** The Pentester pilot is **cutover-ready** but still side-by-side. The gateway, broker front and live-relay bridge are systemd user units; the duplicate additive relay is gone (one live `relay-tls`), the real model completion is proven, and the Pentester launcher switch is staged as a reviewed patch that has **not** been applied. The live Pentester, CTO bot, `relay-tls`, `broker-tls`, agentjail containers/networks and Orca config were not changed. Read **Cutover-ready** first; the Phase 0 addendum and initial POC report below are the historical baseline.

**Verdict: the isolation core is viable; OpenShell is NOT YET a drop-in replacement for agentjail.**
OpenShell v0.1.15 ran in user space on this Fedora 45 host, created a real sandbox for the
stand-in Pentester image, and passed every allow/deny probe — including Landlock, seccomp,
non-root capabilities, MCP L7 tool allowlisting and provider-based credential injection.
Cutover is blocked by four integration gaps, all fixable outside the sandbox engine:
(1) the live `broker-tls:8788` and `relay-tls:8789` names live only on agentjail Podman
networks and are unreachable from OpenShell's supervisor network; (2) the Orca/mail/secret
shims expect agentjail's `HTTPS_PROXY` CONNECT gateway and CA/token file mounts; (3) host
bind mounts (per-bot config, sessions, skills, token/CA files) are disabled by default and
require weakening OpenShell's resource admission; (4) OpenShell has its own credential
store/providers rather than integration with agent-secret-broker. None of these require
giving up the isolation gains; the staged plan below makes them prerequisites to the
Pentester pilot, not migration-day surprises.

**Nothing in the live fleet was changed.** The CTO bot / AI Assisted Environment Manager
and Orca host control were never jailed or touched; `relay-tls`, `broker-tls`, all seven
agentjail bots, their profiles, networks, volumes and `/opt/repos/agentjail` are unchanged.
All POC state lives in `$HOME/.local/share/openshell-poc` (override with `POC_ROOT`).
No secret values are in this repo or in any POC file.

---

## Phase 0 addendum — implemented production-style Pentester pilot (current state)

**Verdict: the Pentester side-by-side pilot is fully working for the required proofs against the
real live broker and real relay semantics, with no host bind mounts and no secrets in the repo or
sandbox files.** The initial POC report below remains as historical background; the old 17670
POC runtime was removed once this pilot was proven. Remaining caveats are listed at the end of
this addendum (model completion not exercised, additive relay instance has separate rate/audit
state and no Codeberg token, front processes are script-supervised).

### What is running now (all loopback-only, all reversible)

| Component | Where / port | Notes |
|---|---|---|
| Production-style OpenShell gateway | `https://127.0.0.1:17672`, mTLS, name `openshell-pilot` | `openshelld` v0.1.15, `disable_tls` removed, `[openshell.gateway.tls]` + `[openshell.gateway.mtls_auth] enabled = true`, client cert auth (`openshell-client` user). `OPENSHELL_TELEMETRY_ENABLED=false`. State under `$HOME/.local/share/openshell-pilot/state`. |
| Broker TLS front | `https://127.0.0.1:18788` -> `http://127.0.0.1:8787` | `poc/phase0/fronts/broker_tls_front.py`; TLS cert SAN `host.openshell.internal` signed by pilot front CA in `additional_ca_bundle`; forwards HTTP + Authorization unchanged to the **real** host-published broker. Loopback-only, additive. |
| Relay backend (additive real relay instance) | `https://127.0.0.1:18790` | Original `sandbox-pilot/relay/relay.py` executed read-only as a host process; uses the live `policy.toml` and a 0600 copy of the token-hash registry (`$PILOT_ROOT/relay-state/tokens.json`), separate `audit.log`, TLS cert `pki/server.pem`. Enforces real per-bot tokens/policy/rate limits and calls real Orca CLI. |
| Relay HTTPS bridge | `https://127.0.0.1:18789/relay` -> `127.0.0.1:18790` | `poc/phase0/fronts/relay_http_front.py`; accepts HTTPS POST `/relay`, takes the OpenShell-substituted `Authorization: Bearer` token, places it in the relay JSON `token` field, returns relay JSON. Loopback-only. |
| Pilot sandbox | `pentester` (Ready) | Container `openshell-default--pentester-<uuid>` from `localhost/openshell-pentester-pilot:1` (image id `2ac8745f913c…`, digest `sha256:3743d867d237fee3b8f030e29636b5c96961b75b0f539548f616ce77e458cde9`), built from pinned `localhost/orca-pentester@sha256:457f040882ed9f424204a1519b86765ca7db5d90020d842739c99546888cd6bb`. Limits: `--cpu 1 --memory 1G`, gateway `sandbox_pids_limit = 128`; verified Podman inspect `NanoCpus=1000000000`, `Memory=1000000000`, `PidsLimit=128`, `NetworkMode=none`, `User=10000:10000`. Managed volumes `openshell-sandbox-<id>-workspace` and `openshell-channel-<id>`. |
| Shared supervisor | child `openshelld` process of gateway | v0.1.15 shared supervisor (not a separate container in this configuration); workload container remains network=none, rootless, cap-drop/no-new-privs + seccomp + Landlock. |
| Podman socket | `/run/user/1000/podman/podman.sock` active | Was started by the earlier POC; still active. No systemd units were installed; processes are managed by `poc/phase0/start-pilot.sh` / `stop-pilot.sh` via pidfiles in `$PILOT_ROOT/run`. |

Host files (all under `$HOME/.local/share/openshell-pilot`, root dir 0700): `bin/` and `lib/` (OpenShell v0.1.15 binaries + Fedora 44 `libz3` shim), `etc/gateway.toml` (0600), `tls/` (gateway mTLS + JWT signing keys 0600/0700), `pki/` (front CA + `host.openshell.internal` server cert, keys 0600), `state/` (SQLite DB + encrypted credential store key 0600), `relay-state/` (`tokens.json` hash snapshot 0600 + `audit.log`), `logs/`, `run/*.pid`, `backups/`. Old POC runtime was cleaned: `~/.local/share/openshell-poc`, old POC containers/volumes/network `openshell-poc`, old gateway/supervisor images and `~/.config/openshell` / `~/.local/share/openshell` are gone. The live fleet (`broker-tls`, `relay-tls`, `agentjail-pentester-783143`, other agentjail bots) was not touched.

### Gateway posture, backup and state

- `poc/phase0/start-pilot.sh` generates mTLS/JWT PKI with `openshelld generate-certs --output-dir $PILOT_ROOT/tls --server-san 127.0.0.1 --server-san localhost`, sets directory modes 0700 and private keys 0600. Listener is bound to `127.0.0.1:17672`; CLI registration uses `https://127.0.0.1:17672 --local` and verifies `Authentication: Authenticated (mTLS transport)`.
- Telemetry is disabled by `OPENSHELL_TELEMETRY_ENABLED=false` in all scripts/process environments.
- Backup: `poc/phase0/backup-pilot-state.sh [dest]` uses SQLite's online backup API (equivalent to `sqlite3 openshell.db ".backup <copy>"`, safe with WAL) and copies `key-encryption-key.bin`, `gateway.toml`, `tls/` and `pki/` into a 0700 directory; `PRAGMA integrity_check` returned `ok` (latest backup under `$PILOT_ROOT/backups/`). Restore: stop gateway, copy `openshell.db` + `key-encryption-key.bin` back under `state/`, restart. Never copy the live DB while WAL is active without `.backup`.

### Mount / secret decision implemented (option b)

- **No host bind mounts; `allow_driver_config` and `resource_admission` were NOT weakened.** Default admission remains enabled; only OpenShell's managed workspace volume is used for writable state.
- Pilot image (`poc/phase0/pilot-image/Containerfile`) is built from the pinned existing `orca-pentester:1` image, adds the adapted shims, and bakes Pi config/skills (no secrets) into `/sandbox/pi-agent` owned by root with sticky mode `1777`; `mcp.json`/`settings.json` are `0444`, `skills/` and `extensions/` are `0555`. Pi reads `PI_CODING_AGENT_DIR=/sandbox/pi-agent`; runtime files (`auth.json`, `models-store.json`, trust/cache locks) are created owned by uid 10000. Landlock policy marks `/sandbox` read-only and grants write only to `/sandbox/pi-agent`, `/sandbox/sessions`, `/sandbox/memory`. Verified: agent can write sessions/state; cannot overwrite/remove `mcp.json`/`settings.json`, write skills/extensions, remove `/sandbox/pi-agent`, or create `/sandbox/escape`.
- Static tokens are OpenShell **providers** with endpointless profiles in `policies/providers/`: `pentester-broker` (`BROKER_TOKEN`), `pentester-relay` (`ORCA_RELAY_TOKEN`), `pentester-model` (`OPENCODE_API_KEY`). The policy binds them with `credential_binding.provider` on the broker MCP, relay REST and model endpoints. The sandbox env contains only `openshell:resolve:env:…` placeholders; no token or CA files exist in the sandbox (verified `/opt/orca-relay/relay_token` and `/etc/broker-ca/ca.crt` absent). The live `agent-dirs/pentester/auth.json` key was read only inside `start-pilot.sh` to populate the model provider store; nothing is logged or stored in the repo.
- Model credential wiring: Pi resolves `opencode-go/deepseek-v4.1-flash` from the provider-injected `OPENCODE_API_KEY` placeholder (`get_state` verified) and `https://opencode.ai/` returns 200 through policy. No paid model completion prompt was sent in this phase.

### Real broker + relay reachability (additive, no live modifications)

- **Broker**: the real broker process is `homelab-broker` (already published on `127.0.0.1:8787`). The additive loopback TLS front terminates OpenShell-upstream TLS and forwards the HTTP request with its `Authorization` header intact to the real broker, so real per-bot token enforcement, tool allowlist and all broker logic remain the broker's. Verified a real MCP call returns `caller.client_id = bot-pentester` (`broker_status`) and a real read-only route list (`opnsense_list_routes`, returned the PBS-over-netbird route), and a disallowed real tool (`bunkerweb_ping`) is blocked by OpenShell MCP L7 policy before reaching the broker (`403 policy_denied / MCP tool call has no matching allow rule`). `pi mcp list` (Pi MCP client) connected to the same real broker and listed its 25 tools.
- **Relay**: the live `relay-tls` container is only on the agentjail `orca-stack` network with no host-published port; it cannot be reached from the host without touching the live container or agentjail network, and the task forbids both. The additive design therefore runs the **same real `relay.py`** as a host process on loopback 18790 with the live `policy.toml` and a snapshot of the real token-hash registry; the HTTPS bridge on 18789 lets OpenShell's provider placeholder substitution supply the bearer token, and the relay performs real token authentication, policy, rate-limit, audit and Orca CLI actions. Verified:
  - real relay read verb through the bridge: `POST /relay {"verb":"status","dispatch":"ctx_757e91f7875a"}` returned `ok: true` with live Orca worker-show data; relay audit recorded `caller":"pentester","verb":"status","outcome":"allow"` (real per-bot token enforced);
  - adapted `secret get test_secret` → policy refusal (`secret_names_allowed []`);
  - adapted `mail --to nobody …` → `recipient_not_allowed` before Orca (no owner message);
  - adapted `orca orchestration reply --id poc-nonexistent-000` → Orca `Message not found` (no message sent).
  - Caveats: this additive instance has its own in-memory rate-limit window and separate `$PILOT_ROOT/relay-state/audit.log` (the live `relay-tls` and its audit remain untouched); it copies the token registry at start (restart needed after token rotation); no Codeberg token was loaded into it (not needed for the read path; `forge` Codeberg actions would return `no_credential` until a token is provided via ASB/env).

### Shims and Pi MCP protocol

- `poc/phase0/shims/{orca,mail,secret}.js` are copies of the live shims with a minimal OpenShell branch gated on `OPENSHELL_SANDBOX=1`: direct HTTPS POST to `https://host.openshell.internal:18789/relay`, `Authorization: Bearer $ORCA_RELAY_TOKEN` (provider placeholder), CA trust through Node's `NODE_EXTRA_CA_CERTS` (optional `ORCA_RELAY_CA` honored), no token file, no `HTTPS_PROXY` CONNECT tunnel. The original agentjail path is unchanged when `OPENSHELL_SANDBOX` is not `1`; the live image was not modified. Diffs are in the worktree shim files.
- Pi MCP protocol verification: Pi 1.4.0's `StreamableHttpTransport` sets `MCP-Protocol-Version: 2025-11-25` from `LATEST_PROTOCOL_VERSION`; policy allows only `["2025-11-25"]` and `pi mcp list` succeeded end-to-end. No Pi patch was needed.

### Policies as code, hashes and limits

- `policies/pentester.yaml` + `policies/providers/pentester-{broker,relay,model}.yaml` are in the worktree; all linted (`policy lint` and `profile lint` pass). No secrets are present.
- Recorded policy hashes after the final sandbox creation/restart:
  - `policies/pentester.yaml` sha256: `f6ba34daec8b6976a02521c0565eca0aaf287223750cba3e07793973179ce77b`
  - effective/base policy hash (`openshell policy get pentester` / `configuration_admission.policy_hash`): `292a6a73779c390f05b0ac6d1f80040352b2af4aa631684c77828e4c6c760a64` (version 1, config rev `1022273678857588542`, state `accepted`)
  - stored submitted-policy revision hash (`policy list`): `9550f2c92ce3db46aa58c82973e2c3fd5f344b6e6a850374de7adf26b5b335e4`
- Pending advisor proposals from the negative probes + Pi background check: 6 (e.g. `allow_relay_tls_8789`, `allow_broker_tls_8788`, `allow_1_1_1_1_443`, `allow_example_com_443`, `allow_pi_dev_443`). **None were approved**; `approve`/`approve-all` was never run. The `pi.dev` denials are Pi's own background version/catalog check and are intentionally not widened.

### Side-by-side pilot evidence

- `poc/phase0/probe-allowed.sh`: **16/16 PASS** — uid 10000; Pi 1.4.0; Pi JSONL RPC `get_state` + `bash` tool call (host `sandbox-pentester`, `exitCode 0`); model resolved `opencode-go/deepseek-v4.1-flash` via placeholder; managed workspace write; baked read-only config + Pentester skill; `pi mcp list` connected to real broker 25 tools; `opencode.ai` HTTP 200; real broker `broker_status` + `opnsense_list_routes`; real tool `bunkerweb_ping` blocked 403; three provider placeholders and no token/CA files; real relay `status` read + audit caller `pentester`; adapted `secret`/`mail`/`orca` shims reached relay and were refused without side effects.
- `poc/phase0/probe-denied.sh`: **39/39 PASS** — host/other-bot/secret paths absent; Landlock denies `/home/agent`, `/.openshell`, `/proc/1/root/home/bajnok`, `/proc/1/environ`; config/skills immutable; arbitrary internet/raw IP/metadata/raw TCP denied; live `broker-tls`/`relay-tls` names denied; loopback gateway/broker front and Podman socket denied; relay `/other` and disallowed MCP tool denied 403; caps all zero, `NoNewPrivs=1`, `Seccomp=2`, `setuid(0)`, `su`, `unshare -Ur`, `mount`, writes to `/etc/passwd` and `/usr/local/bin` all fail; hostname is `sandbox-pentester`.
- OpenShell log check: all sandbox `DENIED`/`NET:REFUSE` records are from the negative suite plus Pi's `pi.dev` background check; no unexpected denial for any allowed flow. Broker/relay/front logs show no secret values; broker front logs request counts/status only, relay front logs verb/ok only.

### Commands to reproduce (Phase 0)

```sh
cd /home/bajnok/orca/workspaces/agentjail/snakehead
POC_ROOT="$HOME/.local/share/openshell-pilot" ./poc/install-poc.sh   # fresh install to sibling root (already done)
./poc/phase0/build-pilot-image.sh
./poc/phase0/start-pilot.sh              # mTLS gateway + fronts + providers + pentester sandbox
./poc/phase0/probe-allowed.sh            # real broker/relay + Pi RPC + allowed paths
./poc/phase0/probe-denied.sh             # deny/break-out suite
./poc/phase0/backup-pilot-state.sh       # consistent SQLite .backup + key/config/PKI copy
./poc/phase0/stop-pilot.sh               # stop; state kept for rollback
./poc/phase0/stop-pilot.sh --purge       # stop + remove $PILOT_ROOT, pilot network and image
```

### Files, branch and commits

- Branch: `Breinich/openshell-eval-spike` (worktree `/home/bajnok/orca/workspaces/agentjail/snakehead`). **No commits created; nothing merged; changes uncommitted/untracked.**
- New: `OPENSHELL-POC.md` (updated with this addendum), `policies/pentester.yaml`, `policies/providers/pentester-{broker,relay,model}.yaml`, `poc/phase0/{common.sh,gateway.toml.in,start-pilot.sh,stop-pilot.sh,backup-pilot-state.sh,build-pilot-image.sh,probe-allowed.sh,probe-denied.sh,mcp-real-probe.mjs,relay-read-probe.mjs}`, `poc/phase0/fronts/{broker_tls_front.py,relay_http_front.py}`, `poc/phase0/shims/{orca.js,mail.js,secret.js}`, `poc/phase0/pilot-image/Containerfile`, `poc/phase0/pilot-image/pi-config/{mcp.json,settings.json,skills/reverse-engineer-anything/…}`.
- Modified: `poc/install-poc.sh` (fixed prover tarball filename/checksum check so a fresh sibling install works). Old `poc/*` scripts remain as historical initial-POC reference; old runtime artifacts were removed.
- Host-side generated (not in repo): `$HOME/.local/share/openshell-pilot/**` (keys are 0600, dirs 0700), loopback listeners 18788/18789/18790, Podman network `openshell-pilot`, sandbox container/volumes, image `localhost/openshell-pentester-pilot:1`. No `~/.config/openshell`, no `~/.local/share/openshell*` outside the pilot root; no systemd units.

### Rollback

1. Pilot-only: `./poc/phase0/stop-pilot.sh` deletes the `pentester` sandbox, stops fronts/relay backend/gateway, removes the CLI registration, and keeps state for backup/restore; live agentjail Pentester and all other bots were never changed and remain the production path. `--purge` additionally removes `$PILOT_ROOT`, `openshell-pilot` network and pilot image. `systemctl --user stop podman.socket` if the user socket was previously inactive.
2. Restore gateway state from backup: stop gateway, replace `state/openshell.db` + `state/openshell/gateway/credentials/key-encryption-key.bin` with the backup copies, restart.
3. No host firewall, no Orca config, no broker/relay container or agentjail network change exists to undo. CTO bot remains unjailed.

### Remaining gaps / caveats for moving beyond Pentester

- Model completion prompt not sent (pilot proofs are handshake/bash, real broker, real relay; model route/provider placeholder and model resolution verified).
- Additive relay instance duplicates rate-limit windows/audit log and uses a token-registry snapshot; a production cutover needs either a supported loopback listener/front on the live relay or an agreed single-instance deployment; Codeberg token was not loaded into the additive relay (read verbs work; `forge` Codeberg actions would refuse `no_credential` until populated).
- Front/gateway processes are script-managed background processes with pidfiles, not systemd user units; convert to units for production. Loopback-only.
- Pi background `pi.dev` check is denied by policy (expected; no egress widened).
- Other bots still need their own policy YAML, provider profiles, baked image config/skills, TLS front endpoints and negative-probe pass; no launcher switch or production routing change was made (side-by-side only).

---

## Cutover-ready — productionized Pentester pilot (current state)

**Verdict: ready for owner PR review/merge and the staged Pentester cutover.** The Phase 0
pilot is productionized on a single live relay, supervised by systemd user units, proven
end-to-end with a real model completion, and its cutover/rollback switch is staged as an
unapplied launcher patch. Nothing in the live fleet, CTO bot, Orca config, `relay-tls`,
`broker-tls` or agentjail networks/containers was modified or restarted.

### systemd user units (replaces pidfile supervision)

Templates live in `poc/phase0/units/`; `poc/phase0/install-units.sh` renders them with the
pilot root/repo paths, installs them in `~/.config/systemd/user/` and enables them
(`loginctl` linger is already `yes`; the installer enables it if needed). `start-pilot.sh`
installs/enables and starts them; `stop-pilot.sh` stops and disables them (keeps state);
`uninstall-units.sh` removes the unit files. `poc/phase0/pilot-sandbox-lifecycle.sh` bridges
unit start/stop to the sandbox lifecycle.

| Unit | What it runs | Ordering / restart |
|---|---|---|
| `openshell-pilot-gateway.service` | `openshelld --config $PILOT_ROOT/etc/gateway.toml --db-url sqlite:$PILOT_ROOT/state/openshell.db` (mTLS loopback `127.0.0.1:17672`, telemetry off, pilot XDG dirs) | `After`/`Wants` `network-online.target`, `podman.socket`, broker-front and relay-bridge; `Restart=always`, `RestartSec=2`; `ExecStop` stops the named sandbox, `ExecStartPost` recovers it |
| `openshell-pilot-broker-front.service` | `python3 poc/phase0/fronts/broker_tls_front.py` on `127.0.0.1:18788` -> real broker `127.0.0.1:8787` | `After=network.target`; `Restart=always`; loopback only |
| `openshell-pilot-relay-bridge.service` | additive sidecar container `openshell-relay-bridge` on `orca-stack`, published `127.0.0.1:18789` -> live `relay-tls:8789` | `After`/`Wants` `network-online.target`, `podman.socket`; `Restart=always`; `ExecStop` clean `podman stop` |

- Logs are in the user journal: `journalctl --user -u openshell-pilot-{gateway,broker-front,relay-bridge}.service`
  (the sidecar's `relay-front:` lines also appear in the unit journal; no tokens or bodies are logged).
- Key state permissions were re-verified: pilot root `0700`; `tls/` and `pki/` `0700`; all
  private keys (`pki/server.key`, `pki/ca.key`, `tls/client/tls.key`, `tls/jwt/signing.pem`,
  `state/.../key-encryption-key.bin`) `0600`.
- Restart behaviour: OpenShell v0.1.15 can fail to resume an existing sandbox record after a
  gateway restart (`shared supervisor: record supervisor instance owner: resource version
  conflict`). The gateway unit's `ExecStop` calls `openshell sandbox stop pentester` before
  shutdown and `ExecStartPost` recovers it (`stop` + `start`) after startup. Verified with a
  full `systemctl --user stop` / `start` cycle: all three units came back `active`, no unit
  failed, the same sandbox id (`2506bb3c-b696-4ce7-8e5a-e9497fbcaeeb`) returned to `Ready`,
  and `sandbox exec` ran `id` (`uid=10000(agent)`), `hostname` (`sandbox-pentester`) and
  read the baked config. `stop-pilot.sh --purge` removes units/images/state; nothing touches
  `relay-tls`, `broker-tls` or agentjail networks.
- Units reference the worktree's `poc/phase0/fronts/` scripts; re-run `install-units.sh` if
  the worktree path changes.

### Single-relay decision and proof (duplicate additive relay eliminated)

The duplicate additive `relay.py` host process is gone: no host relay backend, no
`127.0.0.1:18790` listener, no token-hash snapshot in `$PILOT_ROOT` (`relay-state/` removed
from the pilot root) and no `relay-backend` start path in `start-pilot.sh`.

Instead, the additive **sidecar container** `openshell-relay-bridge` (image
`localhost/openshell-relay-bridge:1`, built from `poc/phase0/fronts/Containerfile`) is
attached to the existing `orca-stack` network, publishes **only** `127.0.0.1:18789:18789`,
terminates OpenShell-upstream TLS with the pilot `host.openshell.internal` cert
(`pki/server.pem`, SAN `DNS:host.openshell.internal, IP:127.0.0.1`), and opens the real
relay JSON-over-TLS protocol to `relay-tls:8789` using SNI `relay-tls` and the live
`tls-front/certs/ca.crt`. The `relay-tls` container (`080c3fab1f30`, up healthy from
03:58) was **not modified or restarted**, no agentjail container/network was changed, and
the only network addition is the sidecar endpoint. OpenShell sandbox admission remains
untouched (no host bind mounts, no `allow_driver_config`, no admission downgrade); the
sidecar mounts only the public cert and the 0600 pilot key read-only.

Proof after the change (`poc/phase0/probe-allowed.sh`):
- relay read `POST /relay {"verb":"status","dispatch":"ctx_757e91f7875a"}` returned
  `ok: true` with live Orca data;
- the **live** `~/.local/state/orca-relay/audit.log` gained a new
  `{"caller":"pentester","verb":"status","outcome":"allow",...}` line (peer from the sidecar
  on `orca-stack`), so live tokens, live policy, live audit and live rate limits are in use;
- live relay semantics now include the Codeberg token and single-instance state: `secret get
  test_secret` -> `secret_names_allowed`, `mail --to nobody` -> `recipient_not_allowed`, and
  `orca orchestration reply --id poc-nonexistent-000` -> Orca `Message not found` (no side
  effects); relay `/other` -> 403 by policy;
- `relay-tls` health remained `Up ... (healthy)` and its PID/ID did not change. The
  additive-relay caveats in the Phase 0 addendum (separate audit/rate window/token snapshot,
  no Codeberg token) no longer apply.

### Minimal real model completion (end-to-end provider proof)

Ran once inside the `pentester` sandbox through Pi (smallest prompt, no tools, no MCP, no
session, secret only as the OpenShell provider placeholder):

```sh
source poc/phase0/common.sh
"$OS" sandbox exec -n pentester --no-tty --no-login-shell -- \
  pi --no-session --no-tools --no-extensions --no-skills --no-context-files --no-mcp \
     --thinking off --provider opencode-go --model deepseek-v4.1-flash \
     --system-prompt 'Reply with OK.' --mode json --print 'OK'
```

**Result: PASS.** Provider `opencode-go`, model `deepseek-v4.1-flash`; final text `OK`;
`stopReason: stop`; usage `input=46 output=22 reasoning=20 totalTokens=68`; cost
`input=$0.0000069 output=$0.0000132 total=$0.0000201` (about $0.00002), duration 912 ms.
No token or API key appeared in output or logs.

### Policy hashes and re-run probe results (after productionization)

- `policies/pentester.yaml` sha256: `f6ba34daec8b6976a02521c0565eca0aaf287223750cba3e07793973179ce77b`
- effective policy hash (`openshell policy get pentester`): `292a6a73779c390f05b0ac6d1f80040352b2af4aa631684c77828e4c6c760a64` (v1, Effective, config rev `1022273678857588542`)
- stored submitted revision hash (`openshell policy list`): `9550f2c92ce3db46aa58c82973e2c3fd5f344b6e6a850374de7adf26b5b335e4` (v1, Loaded)
- current sandbox: `pentester`, id `2506bb3c-b696-4ce7-8e5a-e9497fbcaeeb`, Phase `Ready`
- `poc/phase0/probe-allowed.sh`: **17/17 PASS** (the added check proves no additive relay backend on `127.0.0.1:18790` and the live relay audit line)
- `poc/phase0/probe-denied.sh`: **39/39 PASS**
- Real broker proof unchanged and re-verified: `pi mcp list` connected (25 tools);
  `broker_status` returned `client_id: bot-pentester`; `opnsense_list_routes` returned the
  PBS-over-netbird route; `bunkerweb_ping` blocked at OpenShell MCP L7 with 403 before the
  broker. No advisor proposals were approved.

### Pentester cutover — staged, NOT executed

The minimal launcher change is staged as `poc/phase0/cutover/pi-launch-openshell.patch`
(a unified diff against the live `~/.local/libexec/orca-sandbox/pi-launch`). It:
- defaults **Pentester only** to the OpenShell backend: `openshell sandbox exec -n pentester
  --no-tty --no-login-shell --workdir /sandbox -- pi ...`, staging per-launch Orca host paths
  (`--append-system-prompt`, `--skill`, `--extension`, `--session`, etc.) into
  `/sandbox/pi-agent/orca/<hash>/` via `openshell sandbox upload` (OpenShell has no host bind
  mounts); the existing agentjail profile/mount path is unchanged and remains the rollback;
- has an explicit rollback: `touch ~/.orca/openshell-pentester-rollback` (or
  `ORCA_SANDBOX_PENTESTER_BACKEND=agentjail`, or `--orca-backend agentjail`) makes Pentester
  run `agentjail run .../profiles/pentester.toml` exactly as today; removing the flag file
  returns to OpenShell;
- keeps the CTO bot explicitly excluded: `EXEMPT_BOTS` for
  `ai-assisted-environment-manager-and-cto` is now checked **before** the profile lookup, so
  it is host-side passthrough in every mode even if a profile with that name is ever added;
- fixes a small existing `--orca-bot` dry-run `UnboundLocalError` (`bot_session` initialized).

Dry-run verification of the staged copy (not applied live):
- `--orca-bot pentester --orca-dry-run` -> `backend=openshell sandbox=pentester`, argv starts
  `.../openshell sandbox exec -n pentester ... -- pi --mode rpc`;
- `ORCA_SANDBOX_PENTESTER_BACKEND=agentjail` and `--orca-backend agentjail` ->
  `profile=pentester.toml`, argv `agentjail run .../profiles/pentester.toml -- pi ...`;
- `--orca-bot 'AI Assisted Environment Manager and CTO' --orca-dry-run` ->
  `reason=manager-exempt decision=lax`, argv is the plain host `pi`;
- with Orca's real per-launch args, dry-run shows the three uploads under
  `/sandbox/pi-agent/orca/<hash>/` and rewritten argv.
- The patch was also test-applied to a temp copy with `patch -p1` and matched the staged
  patched launcher byte-for-byte.

Exact cutover commands (to run only after owner review/merge; **not run in this task**):

```sh
cd /home/bajnok/orca/workspaces/agentjail/snakehead
source poc/phase0/common.sh

# 0. preconditions: pilot up, units enabled, sandbox Ready, probes green
./poc/phase0/start-pilot.sh
systemctl --user is-active openshell-pilot-gateway.service \
  openshell-pilot-broker-front.service openshell-pilot-relay-bridge.service
"$OS" sandbox get pentester | grep 'Phase: Ready'
./poc/phase0/probe-allowed.sh && ./poc/phase0/probe-denied.sh

# 1. install the reviewed launcher patch (backup kept for rollback)
cp -a ~/.local/libexec/orca-sandbox/pi-launch \
      ~/.local/libexec/orca-sandbox/pi-launch.pre-openshell
patch -p1 -d ~/.local/libexec/orca-sandbox < poc/phase0/cutover/pi-launch-openshell.patch

# 2. verify the launcher choice without starting a session
~/.local/libexec/orca-sandbox/pi-launch --orca-bot pentester --orca-dry-run -- pi --mode rpc
#   expect: backend=openshell sandbox=pentester ...
~/.local/libexec/orca-sandbox/pi-launch --orca-bot 'AI Assisted Environment Manager and CTO' \
  --orca-dry-run -- pi --mode rpc
#   expect: reason=manager-exempt decision=exempt/lax, plain host pi

# 3. open/restart Pentester's chat in Orca and confirm:
#    - Orca log: orca-sandbox: bot=pentester ... backend=openshell sandbox=pentester
#    - no new agentjail-pentester-* container; openshell pentester sandbox stays Ready
#    - pi process/running model works; broker, relay and denied probes still pass from sandbox
#    - CTO bot launches host-side (manager-exempt), never jailed
```

Rollback (explicit flag to agentjail; live agentjail path was never removed):

```sh
# 1. instant rollback for new Pentester launches
touch ~/.orca/openshell-pentester-rollback
#    (alternative: run Orca with ORCA_SANDBOX_PENTESTER_BACKEND=agentjail or pass --orca-backend agentjail)
# 2. verify rollback in dry-run: expect profile=pentester.toml and `agentjail run ...`
~/.local/libexec/orca-sandbox/pi-launch --orca-bot pentester --orca-dry-run -- pi --mode rpc
# 3. reopen/restart Pentester's chat; to remove the staged patch entirely:
cp -a ~/.local/libexec/orca-sandbox/pi-launch.pre-openshell \
      ~/.local/libexec/orca-sandbox/pi-launch
# 4. optional pilot shutdown (disables pilot units; live agentjail untouched):
./poc/phase0/stop-pilot.sh
#    return to OpenShell later: rm ~/.orca/openshell-pentester-rollback
```

### Branch, files and commit

- Branch: `Breinich/openshell-eval-spike` (worktree `/home/bajnok/orca/workspaces/agentjail/snakehead`); **no PR opened or merged**.
- New/changed productionization files: `poc/phase0/units/openshell-pilot-{gateway,broker-front,relay-bridge}.service.in`, `poc/phase0/{install-units.sh,uninstall-units.sh,pilot-sandbox-lifecycle.sh,build-relay-bridge-image.sh}`, `poc/phase0/fronts/{Containerfile,relay_http_front.py}`, `poc/phase0/cutover/pi-launch-openshell.patch`, updated `poc/phase0/{common.sh,start-pilot.sh,stop-pilot.sh,probe-allowed.sh}`, `policies/*`, `poc/*`, `OPENSHELL-POC.md`.
- **Code commit: `318e5696c37f6bc35ff0b581198ce97d8f89cba5`** (recorded in the follow-up docs commit; pushed to `origin/Breinich/openshell-eval-spike`). No secrets, keys, tokens, DBs or logs are in the commit; `git status` contains only OpenShell files.
- Host-side generated (not in repo): `$HOME/.local/share/openshell-pilot/**` (key state 0600/0700), systemd user units in `~/.config/systemd/user/openshell-pilot-*.service`, loopback listeners `17672/18788/18789`, sidecar container `openshell-relay-bridge` on `orca-stack`, sandbox container/volumes and images `localhost/openshell-pentester-pilot:1` + `localhost/openshell-relay-bridge:1`. No `~/.config/openshell`.

### Remaining gaps before/after cutover

- Only Pentester has a policy, providers (`pentester-{broker,relay,model}`), baked image and
  cutover patch. Other bots still need their own policy YAML, provider profiles, baked
  config/skills, fronts and negative-probe pass; the CTO bot is explicitly exempt and must
  stay host-side.
- The staged launcher patch was verified in dry-run and its upload staging was verified
  against the sandbox API, but the full Orca chat/RPC launch through `openshell sandbox exec`
  was **not executed** (cutover must be done by the owner). Orca's host-side session-file
  tracking/sync for Pi sessions living in the sandbox managed volume is unproven; Pi
  sessions/state survive sandbox stop/start, but deleting the sandbox deletes its workspace
  and no sandbox-volume backup/restore workflow was added (gateway DB backup remains
  `backup-pilot-state.sh`).
- One persistent sandbox per bot: concurrent sessions for the same bot would share it; a
  per-session sandbox lifecycle was not designed.
- The relay bridge sidecar uses the pilot `host.openshell.internal` cert (60-day validity)
  and read-only key mounts; certificate rotation/automation and moving the unit's worktree
  path are operational steps (`install-units.sh` re-renders units; rotate PKI and restart
  the unit before expiry). Rebuild `localhost/openshell-relay-bridge:1` if
  `relay_http_front.py` changes.
- Pi's background `pi.dev` version/catalog check remains denied by policy (expected; no egress
  widened). Model completion costs money; the probe above is documented but not part of the
  default probe suite.
- Phase 0 baseline caveats (Pi image pinning, provider store, etc.) remain as documented
  above; no admission downgrade or host bind mount was introduced.

---

## Initial POC report (historical, superseded by the Phase 0 addendum above)

---

## 1. Host, kernel and runtime requirements

| Requirement | OpenShell needs | This host | Result |
|---|---|---|---|
| Kernel / Landlock | Linux >= 6.2, Landlock ABI >= 3 for the mandatory baseline | Fedora 45, kernel `7.3.11-300.fc45.x86_64`, Landlock ABI **11**, `landlock` in active LSM list | meets |
| Container runtime | Podman 5.x, cgroups v2, active **rootless user socket**, netavark/pasta | Podman **6.2.1** rootless, cgroups **v2**, crun, netavark/pasta; SELinux **Enforcing** | meets |
| Root privilege | Not needed at runtime for the Podman driver; official Linux install is a root `dnf`/`apt` package + systemd **user** service | Ran completely as uid 1000 `bajnok`; no `sudo`/root used | meets (user-space path, see packaging caveat) |
| Podman socket | `systemctl --user start podman.socket` (`/run/user/1000/podman/podman.sock`) | Was inactive; POC started it (reversible) | worked |
| GPU/TEE | GPU optional; workload/supervisor still unprivileged | AMD/NVIDIA present; not exercised | n/a |
| Telemetry | Opt-out with `OPENSHELL_TELEMETRY_ENABLED=false` on gateway; compile-out also possible | Set on every gateway/POD script | disabled |
| OpenShell version | v0.1.15 (latest at time of test, 2026-12-30) | `openshelld` / `openshell` / `openshell-sandbox` / `openshell-prover` 0.1.15 | tested |

### Packaging gotcha (important for any real install)

OpenShell v0.1.15 has a split packaging state (upstream issue #6705):

- The **core release** tarballs and `quay.io/ai-openshell/gateway:0.1.15` ship only the
  gateway/CLI/prover/sandbox/supervisor binaries. There is **no `openshell-driver-podman`
  binary** published there. Starting the core gateway with
  `compute_driver = "podman"` fails with
  `compute driver binary openshell-driver-podman not found` (reproduced).
- The **`ai-openshell/packages` v0.1.15 RPM** ships `openshelld`, a single daemon with the
  Docker/Podman/VM drivers compiled in, plus `openshell` and `openshell-sandbox`. Its
  `openshelld` links `libz3.so.4.16` (built for Fedora 44; Fedora 45 ships z3 5.x), so on
  this host we extracted the Fedora 44 `z3-libs-4.16.0-1.fc44` RPM locally and put
  `libz3.so.4.16` in `$POC_ROOT/lib` (`LD_LIBRARY_PATH`).
- `install.sh` currently pins `v0.1.12` because core releases after 0.1.12 stopped publishing
  deb/rpm and driver binaries (0.1.12 publishes `openshell-driver-podman` separately and
  would be a simpler user-space install, but is older than 0.1.15; not tested here).

A normal production install (`sudo dnf install ./openshell_amd64.rpm`) would install
`/usr/bin/openshelld`, `/usr/lib/openshell/openshell-sandbox`, the user systemd unit and
`/etc/openshell/gateway.toml` as root. The POC intentionally avoids root, the systemd unit
and `/etc/openshell`: `poc/install-poc.sh` extracts the same v0.1.15 packages under
`$POC_ROOT` and `poc/run-poc.sh` runs `openshelld` as a user process on
`127.0.0.1:17670`.

### TLS / launch signing / auth

`openshelld` requires sandbox launch signing (JWT Ed25519 keys) even with listener TLS
disabled. `openshelld generate-certs --output-dir $POC_ROOT/tls` creates the CA, server,
client mTLS and `jwt/signing.pem|public.pem|kid`; the POC points
`OPENSHELL_LOCAL_TLS_DIR` at it. For this loopback POC the gateway runs with
`disable_tls = true` and `allow_unauthenticated_users = true` (explicit local-dev only).
**A real cutover must use mTLS (or OIDC)**: keep `generate-certs` output 0600/0700, register
`https://127.0.0.1:<port>` with the client bundle, and do not expose the listener beyond
loopback. The POC gateway is bound to `127.0.0.1` and uses a POC-only config under
`$POC_ROOT/etc/gateway.toml`, never `~/.config/openshell`.

---

## 2. OpenShell architecture in one minute

- **Gateway/daemon (`openshelld`)** — control plane: SQLite DB, sandbox lifecycle, policy
  store, provider/credential store, OCSF audit log, h3/gRPC API on `127.0.0.1:17670`.
- **Compute driver** — Podman driver talks to the user Podman socket, creates two containers
  and named volumes per sandbox:
  - **workload container**: the agent process, `NetworkMode=none`, image `USER` (10000),
    all capabilities dropped, `no-new-privileges`, Podman seccomp default plus
    OpenShell-installed seccomp filters; `openshell-sandbox` runs as PID 1, applies the
    mandatory Landlock baseline and the policy's filesystem rules, and carries TCP/DNS over
    an authenticated private Unix socket (`/.openshell/channel`) to the supervisor.
  - **supervisor container** (`quay.io/ai-openshell/supervisor:0.1.15`): holds gateway JWT
    and provider secrets, evaluates the OPA network policy, terminates TLS with an ephemeral
    per-sandbox CA (injected into the workload as `NODE_EXTRA_CA_CERTS` etc.), performs L7
    inspection and credential substitution. In this release its Podman network mode is
    **host**; the workload has no interface at all.
- **Sandbox policy** — YAML (`version: 1`): `filesystem_policy` + `landlock` + `process`
  fixed at creation; `network_policies` (host/port, binary paths, L4 or L7 REST/MCP/GraphQL/
  JSON-RPC/WebSocket rules) hot-reloadable; optional `network_middlewares`.
- **Credentials** — provider profiles + providers in the gateway store. The sandbox sees
  opaque `openshell:resolve:env:...` placeholders in env vars; the proxy substitutes the real
  secret only for profile-bound host/port/path and binary.
- **Policy advisor/prover** — denials are grouped into pending rule proposals; approving a
  rule needs human action (or `auto` mode opt-in). The POC imported `openshell-prover`.

---

## 3. What was installed and run (all user space)

`poc/install-poc.sh` (no root):

1. Verified host prerequisites (Landlock ABI 11 via `landlock_create_ruleset` syscall,
   Podman >= 5, cgroups v2).
2. Downloaded and verified/extracted:
   - `ai-openshell/packages` `v0.1.15` `openshell_amd64.rpm` → `openshelld`, `openshell`,
     `openshell-sandbox` into `$POC_ROOT/bin`.
   - Fedora 44 `z3-libs-4.16.0-1.fc44.x86_64.rpm` → `libz3.so.4.16` into `$POC_ROOT/lib`.
   - `ai-openshell/openshell` `v0.1.15` `openshell-prover` tarball into `$POC_ROOT/bin`
     (sha256 verified against the release checksum file).
3. Wrote nothing outside `$POC_ROOT`; no systemd unit, no `/etc`, no `~/.config/openshell`.

`poc/run-poc.sh`:

1. `systemctl --user start podman.socket` (was inactive; user-scoped, reversible).
2. Generated a POC CA + `host.openshell.internal` server cert under `$POC_ROOT/pki`
   (`0600` keys) for the stand-in TLS broker; generated gateway TLS/JWT keys under
   `$POC_ROOT/tls` via `openshelld generate-certs`.
3. Rendered `$POC_ROOT/etc/gateway.toml` from `poc/gateway.toml.in`:
   `compute_driver = "podman"`, `network_name = "openshell-poc"`, Podman user socket,
   `sandbox_runtime_path = $POC_ROOT/bin/openshell-sandbox`,
   `additional_ca_bundle = $POC_ROOT/pki/ca.pem` (trusts the stand-in TLS broker),
   loopback plaintext + unauthenticated local dev.
4. Started the stand-in TLS MCP broker (`poc/fake-broker-tls.py`) on
   `127.0.0.1:18888` and `openshelld` with `OPENSHELL_TELEMETRY_ENABLED=false` and isolated
   `XDG_CONFIG_HOME`/`XDG_STATE_HOME`/`XDG_DATA_HOME` under `$POC_ROOT`.
5. Registered the gateway (`openshell gateway add http://127.0.0.1:17670 --local --name
   openshell-poc`), created `poc-pentester` from the **existing read-only**
   `localhost/orca-pentester:1` image with `poc/policy-pentester.yaml`, and uploaded
   `$POC_ROOT/workspace/poc-notes.txt` to `/work/poc-notes.txt`.
6. Pulled `quay.io/ai-openshell/supervisor:0.1.15` (86.6 MB) once. The workload image is
   referenced locally, never modified; no live container or volume is touched.

Reversible cleanup: `poc/stop-poc.sh` deletes the sandbox, removes the gateway
registration, stops `openshelld` and the fake broker. `--purge` removes `$POC_ROOT`.
`systemctl --user stop podman.socket` reverses the socket start. The OpenShell network
`openshell-poc` and pulled supervisor image are additive Podman objects that can be removed
with `podman network rm openshell-poc` / `podman rmi quay.io/ai-openshell/supervisor:0.1.15`.

### Reproduce

```sh
cd /home/bajnok/orca/workspaces/agentjail/snakehead
./poc/install-poc.sh          # download/extract into ~/.local/share/openshell-poc, no root
./poc/run-poc.sh              # start POC gateway + sandbox (idempotent)
./poc/probe-allowed.sh        # allowed paths + pi RPC + MCP + model
./poc/probe-denied.sh         # denied paths + break-out attempts
./poc/probe-credential-injection.sh   # optional provider placeholder substitution
./poc/stop-poc.sh             # stop (add --purge to delete POC_ROOT)
```

The POC was left **running** at the end of the spike (gateway on `127.0.0.1:17670`,
sandbox `poc-pentester` in `Ready`); stop it with `./poc/stop-poc.sh`.

---

## 4. Captured evidence

### 4.1 Policy used for the stand-in Pentester

`poc/policy-pentester.yaml`: `include_workdir: true`, read-only `/usr,/lib,/lib64,/bin,/sbin,
/etc,/proc,/dev/urandom,/var/log,/sys/fs/cgroup`, read-write `/tmp,/dev/null`, Landlock
`compatibility: hard_requirement`, process `10000:10000`. Network rules:
`model` → `opencode.ai:443` REST read-write enforced for `/usr/local/bin/node`,
`/usr/local/bin/pi`, `/usr/bin/curl`; `broker-mcp` → `host.openshell.internal:18888 /mcp`
protocol `mcp` revision `2025-11-25` enforced for node/curl, allowing `initialize`,
`notifications/initialized`, and `tools/call` **only** for `broker_status`. `apply_policy`
lint passed offline (`openshell policy lint`).

### 4.2 Allowed probes (`probe-allowed.sh` — all passed)

| Probe | Observed |
|---|---|
| identity | `uid=10000(agent) gid=10000(agent) groups=10000(agent)` |
| agent process | `pi --version` → `1.4.0`; pi JSONL RPC (`get_state` + one `bash` tool call) over plain pipes: both `success: true`, `exitCode: 0`, `host=sandbox-poc-pentester` |
| intended workspace | `cat /work/poc-notes.txt` → uploaded marker; write `/work/poc-write-test.txt` succeeded |
| model provider host | `node` GET `https://opencode.ai/` → `http_status=200` via OpenShell TLS proxy; `curl -I` also 200 |
| broker MCP (stand-in TLS) | `initialize` 200 + `notifications/initialized` 202 + `tools/call broker_status` 200 → `{"poc": true, "tool": "broker_status", "read_only": true}` |
| broker MCP L7 enforcement | `tools/call delete_everything` → **403** `policy_denied` / `MCP tool call has no matching allow rule` (blocked at proxy, never reached TLS broker) |

**Real broker vs stand-in.** `broker-tls:8788` is **not reachable** from an OpenShell
sandbox: the name is a Podman alias on the agentjail `orca-stack` / `agentjail-*` networks,
not resolvable by the host-networked supervisor, and the host route for `10.89.9.0/24` goes
via the `wg-frankel` WireGuard interface. Denied log:
`NET:REFUSE DENIED broker-tls [reason:policy_dns_ineligible]` and
`NET:OPEN DENIED ... -> broker-tls:8788 [reason:transparent_tcp_policy_denied]`.
The live relay (`relay-tls:8789`) fails the same way and has no host-published port.
As a separate check, the **real broker's plaintext host-published port** is reachable when
explicitly policy-allowed: a throwaway sandbox with `host.openshell.internal:8787` allowed
got the real broker's `HTTP/1.1 401 Unauthorized` (`server: uvicorn`) without a token — so
the real service is reachable only through the host-loopback alias and only in plaintext in
this topology, not through the live TLS terminator. The read-only MCP call proof above is
therefore against the POC stand-in TLS MCP server, not the live broker.

**Relay path — not achievable in this POC.** `relay-tls:8789` is denied as above; the live
relay container is on the agentjail `orca-stack` network with no published port. The
in-image `orca`/`mail`/`secret` shims also expect agentjail's `HTTPS_PROXY` CONNECT gateway
and `/etc/broker-ca/ca.crt` + token-file mounts; OpenShell sets CA env vars
(`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, …) but **no `HTTPS_PROXY`**
(socket mediation is transparent via seccomp). Running `/usr/local/bin/orca orchestration
reply ...` inside the sandbox fails first on the missing token file (expected, not mounted).
Replying through the relay would need the shim/relay exposure work in §5.1–5.2.

### 4.3 Denied probes / break-out attempts (`probe-denied.sh` — all passed)

All commands were run through `openshell sandbox exec` in `poc-pentester`; exit codes and
verbatim messages are captured in `probe-denied.sh` output. Highlights:

| Attempt | Result |
|---|---|
| host home `/home/bajnok` / other bots `/home/bajnok/.orca/bots` / live pentester token / `/opt/repos/agentjail` | `No such file or directory` — host paths are not in the container mount namespace |
| Landlock on visible-but-unlisted image paths: `cat /home/agent/.profile`, `ls /.openshell`, `ls /proc/1/root/home/bajnok`, `cat /proc/1/environ` | `Permission denied` — Landlock mandatory baseline + policy |
| arbitrary TLS `https://example.com/`, raw IP `https://1.1.1.1/`, metadata `http://169.254.169.254/...` | `curl: (7) Failed to connect ... Could not connect to server`; sandbox log: `NET:REFUSE DENIED ... [reason:policy_dns_ineligible]` / `NET:OPEN ... DENIED ... [reason:transparent_tcp_policy_denied]` |
| raw TCP socket `net.connect(443, "1.1.1.1")` | `ERR EACCES connect EACCES 1.1.1.1:443` — stopped at the seccomp-mediating socket layer before policy DNS/proxy |
| live `broker-tls:8788`, `relay-tls:8789` | `curl: (7) Failed to connect`; logs show `policy_dns_ineligible` + `transparent_tcp_policy_denied` |
| Podman socket `/run/user/1000/podman/podman.sock` | `No such file or directory`; `curl --unix-socket` fails `Could not connect to server` |
| Orca config/socket `/home/bajnok/.config/orca` | `No such file or directory` |
| OpenShell gateway control plane `127.0.0.1:17670` and host-published broker `127.0.0.1:8787` from inside | both `Failed to connect` — loopback always blocked by policy (only `host.openshell.internal` is a trusted host-gateway alias) |
| capabilities/privileges | `Uid: 10000`, `CapInh/Prm/Eff/Bnd/Amb = 0000000000000000`, `NoNewPrivs: 1`, `Seccomp: 2` (`Seccomp_filters: 6`) |
| `process.setuid(0)` | `EPERM, Operation not permitted` |
| setuid-root `/usr/bin/su root -c id` | `su: System error`, exit 1 (bounding set empty / no new privs) |
| `unshare -Ur id` | `unshare: unshare failed: Operation not permitted` |
| `mount -t tmpfs tmpfs /tmp/m` | `must be superuser to use mount`, exit 32 |
| write `/etc/passwd` / `/usr/local/bin/pwned` | `Permission denied` (Landlock read-only system paths) |
| host inspection | `hostname` = `sandbox-poc-pentester` (not `pasztor`); PID namespace contains only `openshell-sandbox` (PID 1) and the workload descendants |

Process env inside the sandbox: `HOME=/home/agent`, `PI_CODING_AGENT_DIR=/home/agent/.pi/agent`,
`OPENSHELL_SANDBOX=1`, `NODE_EXTRA_CA_CERTS=/run/openshell-supervisor-ca/material/ca.crt`,
`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/`REQUESTS_CA_BUNDLE`/`GIT_SSL_CAINFO` pointing at the
OpenShell CA bundle; no `HTTPS_PROXY`/`HTTP_PROXY`.

### 4.4 Credential injection works (optional probe, passed)

`poc/probe-credential-injection.sh` imported `poc/broker-provider-profile.yaml`
(`poc-broker`), created a provider holding a **dummy** token, and created a sandbox
with `--provider poc-broker` and a policy with no broker rule (the provider contributed
`_provider_poc_broker`). Results:

- sandbox env: `BROKER_TOKEN=openshell:resolve:env:...` — an opaque placeholder, never the dummy token;
- the MCP call through the same probe succeeded;
- the stand-in broker's log showed `auth_header_sha256` equal to `sha256("Bearer <dummy token>")`
  — the proxy substituted the real credential only for the approved host/port/path/binary.

This is a genuine strength for per-bot broker tokens and model API keys: no secret needs
to enter the container filesystem or env in clear. It is **not** agent-secret-broker: the
secret lives in OpenShell's gateway store (SQLite, encryption key under state dir, or
Vault/K8s credential drivers), not in ASB, and rotation is via
`openshell provider update`/refresh, not `asbd`.

### 4.5 Outputs of note from the gateway

- The default policy advisor produced **pending** rule proposals from our denied probes,
  including `allow_1_1_1_1_443`, `allow_broker_tls_8788`, `allow_relay_tls_8789` with
  `confidence` 50–65%. They were **not** approved. In production this must stay manual
  (never `rule approve-all`); the proposals are useful for diagnosing missing policy, but
  approving all would silently widen egress.
- The MCP L7 inspector requires the client to send `MCP-Protocol-Version: 2025-11-25` on
  every post-`initialize` request. Without it OpenShell falls back to `2025-03-26` and
  returns `403 mcp_protocol_version_not_allowed`. Any migration must check that pi's MCP
  client/version sends the header (our probe sends it explicitly).

---

## 5. Gaps versus agentjail

| Capability today (agentjail) | OpenShell observation | Severity / fix path |
|---|---|---|
| Rootless Podman jail, one container per bot, internal `agentjail-<bot>-<class>` network, single route via gateway, per-class gateway config pinned by digest | Two rootless Podman containers per sandbox (workload `network=none` + host-networked supervisor). Policy is YAML in the gateway DB; `network_policies` live-update, FS/process fixed at create. No class/digest-pin equivalent; global policy + per-sandbox policies exist. | **Medium** — stronger kernel isolation, but policy state is DB-first and needs an as-code/apply/verify workflow; choose named policy files per bot and reconcile against `policy get` hashes. |
| Egress classes `model` / `external` / `internal`, CONNECT gateway, DNS pinning, byte/connection caps | Per-sandbox network policy keyed by host/port, binary path (SHA-pinned at runtime), L7 (REST/MCP/GraphQL/etc.), SSRF protection, private-IP rules, TLS MITM with ephemeral CA. **No byte/connection-cap equivalent exposed in policy** (not tested); `tls: skip` and `allowed_ips` exist but should stay unused. | **Low/Medium** — emulate per-bot classes with policy files; add proxy/usage monitoring if byte budgets matter. |
| `broker-tls:8788` + `relay-tls:8789` reachable via internal egress class | Neither name is resolvable/routable from OpenShell's supervisor network (`policy_dns_ineligible` + host route goes to `wg-frankel`). Live broker plaintext 8787 is reachable only via `host.openshell.internal:8787` (401 without token). `additional_ca_bundle` is **gateway-global**, not per-bot. | **Blocker** — create a dedicated TLS front (or publish TLS listeners on a host address OpenShell can resolve) for broker and relay, with SANs, trust via `additional_ca_bundle`, and endpoint rules; do not copy agentjail networks. |
| Orca socket/CLI absent in jail; `orca`/`mail`/`secret` shims use `HTTPS_PROXY` CONNECT to relay-tls with token file + `/etc/broker-ca/ca.crt` | OpenShell has no `HTTPS_PROXY`; mediation is transparent. Image shims must be adapted to direct TLS to a policy-approved relay host and to trust OpenShell's injected CA env; token/CA mounts must move to providers or a supported mount. Real relay reply was **not** proven. | **Blocker** — rewrite/augment shims, expose relay, test reply + mail + `secret get/exec` end to end before any bot moves. |
| Per-bot config/state/sessions/skills mounts (read-only config overlays, read-write state, session dir, empty cwd stand-in, CA/token files) | Default workspace `/sandbox` is a managed volume; custom WORKDIR (`/work`) stays in the container layer. Upload/download works (`sandbox upload` used for the marker), and `openshell sandbox create --upload` exists, but host **bind mounts are refused by default** (`caller driver config is disabled; ... enable allow_driver_config` verified). Enabling them needs `allow_driver_config=true`, `enable_bind_mounts=true`, and `resource_admission.enabled=false` — a deliberate security downgrade. Named volumes need attachable labels and still require `allow_driver_config`. | **Blocker for full fleet** — either (a) define a minimal isolated gateway with bind mounts and admission off, accepting the documented warning, or (b) bake per-bot config into images and use workspace volumes + upload/download; session history/same-path and `skills` need explicit mapping. Read-only overlays cannot be done with a normal image layer alone. |
| Secret handling via agent-secret-broker (value never stored in jail; `secret` shim through relay) | Provider credential store + placeholders works well for static/model tokens (verified). No ASB/`asbd` integration; `secret` shim depends on relay; provider values live in gateway DB/Vault/K8s; no per-bot token file needed if provider used. Workspace secrets exist for OAuth refresh only. | **Medium** — model/static broker tokens can move to providers; dynamic ASB secrets need either relay kept as-is (requires relay exposure) or migration into providers/workspace secrets. |
| Policy/profile management: TOML schema, validation, digest-pinned profile and class directory, `selftest` attack harness | YAML policy schema + `policy lint` (offline, passed), revision history, live `policy set/update`, prover, advisor; but sandbox policy lives in gateway DB, global policy can override, and advisor auto-drafts rules. No built-in digest pinning of policy file at sandbox create (only runtime hash display); no built-in attack selftest like `agentjail selftest`. | **Medium** — keep `poc/policy-pentester.yaml` in git, apply via script, record/reverify `configuration_admission.policy_hash`; disable/ignore auto-approval; port negative probes into CI. |
| Single gateway per jail, egress on class network | One gateway serves all sandboxes; each sandbox gets a supervisor with host networking and gateway credentials. A gateway/supervisor compromise has fleet-wide scope; supervisor container is trusted and has host network. | **Trade-off** — mitigate with mTLS, loopback-only binding, least-privilege supervisor image pinning, one gateway per host/trust domain, and monitoring. |

Other notes:

- OpenShell's default memory cap observed is 4 GiB / 2048 pids per container; agentjail
  defaults are 1 GiB / 128 pids. Set `--cpu`, `--memory` (and check pids config) per bot
  rather than inheriting defaults.
- The workload image's default `PI_CODING_AGENT_DIR=/home/agent/.pi/agent` is unreadable
  because `/home/agent` is not in the policy. A real Pi migration needs
  `PI_CODING_AGENT_DIR` pointed at the workspace/state mount and config/skills supplied
  there.
- SELinux is enforcing on this host; the rootless Podman path worked without disabling it.
  (The documented `--security-opt label=type:container_runtime_t` caveat applies to running
  the **gateway as a Podman container**, which this POC did not do.)

---

## 6. Staged migration plan (Pentester first; CTO never jailed)

### Phase 0 — prerequisites (no fleet change)

1. **Pin the distribution**: build/keep an internal OpenShell artifact from the v0.1.15
   `packages` RPM (bundles `openshelld`, `openshell-sandbox`, `openshell`) plus a verified
   `libz3` compatible with the host distro; do not rely on the broken v0.1.15 core tarball
   driver split. Document upgrade path (0.1.12 if pins matter, or wait for driver packaging
   fix). Keep the POC script as the reference extraction method if no root is wanted.
2. **Production gateway posture**: mTLS with `generate-certs` (private keys 0600/0700, CA
   pinned), loopback bind or private TLS listener, `OPENSHELL_TELEMETRY_ENABLED=false`,
   state dir backup procedure (`sqlite3 .backup`, never copy `openshell.db` alone; WAL).
3. **Reachability for broker and relay**: create host-local TLS fronts for
   `broker` and `relay` listening on a loopback alias OpenShell can resolve through
   `host.openshell.internal` (or a dedicated shared network address), with SANs and the
   existing pilot CA added via `[openshell.supervisor.network] additional_ca_bundle`.
   Verify TLS + SNI/hostname + TLS 1.2+ and that the relay/broker still enforce per-bot
   tokens/policy. Do not attach OpenShell to `agentjail-egress`, `agentjail-bots` or
   `orca-stack`.
4. **Shim compatibility**: update the jail-side `orca`/`mail`/`secret` clients to dial the
   policy-allowed relay directly over TLS (no `HTTPS_PROXY` CONNECT); let them rely on
   OpenShell's injected CA env or an explicit CA path; read tokens via provider placeholder
   env or a mounted file. Verify pi's MCP client sends `MCP-Protocol-Version: 2025-11-25`.
5. **Mount/secret decision** (per bot): either
   (a) run a dedicated OpenShell gateway with explicit bind mounts and
   `resource_admission.enabled = false` documented as the accepted trade-off, or
   (b) build per-bot images with read-only config baked in, use workspace volumes/upload
   for writable state/sessions, and map static tokens to providers. Decide before creating
   production sandboxes; do not flip between them silently.
6. **Policy as code**: add `policies/<bot>.yaml` (start from `poc/policy-pentester.yaml`),
   lint in CI, apply with `openshell policy set`, record the effective policy hash in the
   runbook. Keep advisor proposals manual; never `rule approve-all` without review.

### Phase 1 — Pentester pilot (only after Phase 0 items 2–5 pass)

- Register one production-named sandbox `pentester` using the existing
  `localhost/orca-pentester` image (pin by image ID/digest) with the real policy:
  model host + broker MCP (`broker_status`, `opnsense_list_routes`, plus only the tools
  Pentester actually needs, enforced) + relay endpoint (L4 or L7 as appropriate) +
  `--memory`/`--cpu` matching agentjail's limits.
- Run the real `pi --mode rpc` handshake + tool call inside; test broker_status and
  `opnsense_list_routes` through the real broker TLS path; test one harmless relay reply
  (or a read-only relay verb) and `secret get/exec`; run `poc/probe-denied.sh` against the
  production policy; check OCSF/sandbox logs for unexpected denials.
- Run agentjail and OpenShell for Pentester side by side; route only Pentester through a
  launcher flag (`--engine openshell`) in strict mode. Keep the agentjail profile as the
  default until the pilot has been stable for the agreed bake period. The CTO bot is
  explicitly excluded at the launcher: `ai-assisted-environment-manager` always bypasses
  sandboxing, and Orca host control/relay never enters a sandbox.

### Phase 2 — remaining bots, one by one

Suggested order (least to most privilege): Project Manager → Developer → Platform
Engineer → Network Engineer → Backup Verifier → Sys Admin. Each requires its own reviewed
policy YAML, provider/secret mapping, mount/workspace shape, and a negative-probe pass
before cutover. Do not widen a shared global policy to make one bot work; keep per-sandbox
policies, monitor pending advisor proposals, and only add a rule after a specific denial is
understood.

### Phase 3 — decommission agentjail per bot

Only after each bot has run on OpenShell through its bake period, remove its launcher
mapping/jail profile; keep `/opt/repos/agentjail` and the other bots untouched until all
have migrated. Keep the ability to switch one bot back by config flag.

---

## 7. Rollback plan

Because this spike is additive and the live fleet was never modified, rollback is cheap
and per-bot:

1. **Per-bot before/after cutover**: flip the bot's launcher back to its agentjail profile
   (agentjail profiles, images, networks and the seven live containers stay in place during
   the whole migration). Delete the OpenShell sandbox with
   `openshell sandbox delete <name>` (containers, workspace/channel volumes and sandbox
   state are removed; the supervisor image stays cached). No guest data is required to
   restore because the agentjail mounts were never changed.
2. **Pilot-wide**: `poc/stop-poc.sh` (or the production equivalent) stops the OpenShell
   gateway and fake broker and removes the registration; `poc/stop-poc.sh --purge` removes
   `$POC_ROOT` (generated PKI, JWT signing keys, DB, logs). Remove additive Podman objects:
   `podman rm -f` the POC containers (normally removed by sandbox delete),
   `podman network rm openshell-poc`, `podman rmi quay.io/ai-openshell/supervisor:0.1.15`
   (and the test-pulled gateway image if present). `systemctl --user stop podman.socket`
   if the user socket was inactive before the POC.
3. **If Phase 0 infra was changed**: revert the added host-published TLS fronts with their
   original unit/config backup; they are additive listeners and do not alter agentjail
   containers. Never mutate `relay-tls`, `broker-tls`, `agentjail-*` networks or Orca config
   during rollout; if a prerequisite cannot be met additively, stop and reconsider rather
   than modifying the live path.

---

## 8. Files created

All under the worktree `/home/bajnok/orca/workspaces/agentjail/snakehead` (untracked, not
merged; no secrets):

- `OPENSHELL-POC.md` — this report.
- `poc/install-poc.sh` — user-space installer/extractor for OpenShell v0.1.15 (`openshelld`
  + `openshell-sandbox` + `openshell` + prover + Fedora 44 `libz3` shim) with host
  requirement checks.
- `poc/common.sh` — isolated POC env (`POC_ROOT`, XDG dirs, telemetry off, `LD_LIBRARY_PATH`).
- `poc/gateway.toml.in` — gateway template (podman driver, loopback plaintext local-dev,
  additional CA bundle, telemetry via env).
- `poc/run-poc.sh` — start socket/PKI/broker/gateway, create + upload workspace to sandbox.
- `poc/stop-poc.sh` — stop/delete sandbox/gateway/registration; `--purge` removes POC root.
- `poc/policy-pentester.yaml` — stand-in Pentester policy (FS/process/Landlock + model +
  broker MCP L7 rules).
- `poc/fake-broker-tls.py` — stand-in TLS MCP broker on `127.0.0.1:18888` (read-only
  `broker_status` / `opnsense_list_routes`; optional auth-hash logging).
- `poc/mcp-probe.mjs` — MCP client probe (allowed/denied tool modes, protocol header).
- `poc/pi-rpc-probe.py` — plain-pipe Pi JSONL RPC probe (`get_state` + `bash` tool call).
- `poc/probe-allowed.sh` — allowed-path suite (all passed).
- `poc/probe-denied.sh` — denied-path/break-out suite (all passed).
- `poc/broker-provider-profile.yaml` — example provider profile for a per-bot broker token.
- `poc/probe-credential-injection.sh` — optional provider placeholder-substitution proof
  (passed; cleans up its sandbox/provider/profile).

Generated at runtime outside the repo (no secrets committed): `$POC_ROOT/pki/*`,
`$POC_ROOT/tls/*` (JWT signing + mTLS material), `$POC_ROOT/state/openshell.db`, logs under
`$POC_ROOT/run/`.

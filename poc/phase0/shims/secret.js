#!/usr/bin/env node
// secret — resolve one secret name through the relay and use it without storing it.
//
//   secret get NAME                     print the value (the leaky one; for scripting)
//   secret exec --env NAME[=VAR]        resolve NAME, put it in VAR (default NAME) in the
//               [--env …] -- cmd [args…]  child's environment, exec cmd
//
// The jail has no vault and no `asb`: the vault key lives with `asbd` on the host, and a
// jail cannot reach a host unix socket. The relay is the audited, per-bot path in, with
// a `secret_names_allowed` list on its side and a rate limit. It reaches the relay the
// same way `mail` does: HTTPS_PROXY is the class gateway, CONNECT tunnels to
// relay-tls:8789, TLS is verified against /etc/broker-ca/ca.crt.
//
// What this does NOT give you: a secret that cannot leak. `exec` puts the value in the
// child's environment — visible to that process and to anything it starts, and visible
// in the clear to a hostile agent holding this jail. `get` writes it to stdout, which is
// the whole point and also the reason to prefer `exec`. Nothing here writes the value to
// a file, an argument, or a log, and the relay's audit records the name only.
'use strict';
const fs = require('fs');
const net = require('net');
const tls = require('tls');
const https = require('https');
const { spawn } = require('child_process');

const CA_FILE = process.env.ORCA_RELAY_CA || '/etc/broker-ca/ca.crt';
const TOKEN_FILE = process.env.ORCA_RELAY_TOKEN_FILE || '/opt/orca-relay/relay_token';
const HOST = process.env.ORCA_RELAY_HOST || 'relay-tls';
const PORT = Number(process.env.ORCA_RELAY_PORT || 8789);
const NAME = /^[A-Za-z0-9_.:][A-Za-z0-9_.:-]*$/;

const USAGE =
    'usage: secret get NAME\n' +
    '       secret exec --env NAME[=VAR] [--env NAME[=VAR]]… -- <command> [args…]\n' +
    '\n' +
    '  get   prints the value on stdout: the leaky form, for scripting. It lands in\n' +
    '        your transcript and in any log that captures it.\n' +
    '  exec  resolves each NAME and puts it in VAR (or NAME) in the child environment,\n' +
    '        then execs the command. The value is not an argument and not printed here.\n';

class UsageError extends Error {}

function usage() {
  throw new UsageError('');
}

// --env NAME, --env NAME=VAR
function envAssignments(pairs) {
  const out = [];
  for (const pair of pairs) {
    const parts = pair.split('=');
    if (parts.length > 2) throw new Error(`--env takes NAME or NAME=VAR, not ${pair}`);
    const [name, target] = parts;
    if (!name || !NAME.test(name)) throw new Error(`bad secret name: ${pair}`);
    const variable = target || name;
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(variable)) {
      throw new Error(`bad environment variable name: ${variable}`);
    }
    out.push({ name, variable });
  }
  return out;
}

function parseArgs(argv) {
  if (argv[0] === 'get') {
    if (argv.length !== 2 || !NAME.test(argv[1])) usage();
    return { mode: 'get', name: argv[1] };
  }
  if (argv[0] === 'exec') {
    const pairs = [];
    let i = 1;
    for (; i < argv.length; i += 1) {
      if (argv[i] === '--env') {
        if (argv[i + 1] === undefined) usage();
        pairs.push(argv[i + 1]);
        i += 1;
        continue;
      }
      break;
    }
    if (argv[i] !== '--' || argv[i + 1] === undefined) usage();
    if (pairs.length === 0) usage();
    return { mode: 'exec', assignments: envAssignments(pairs), command: argv.slice(i + 1) };
  }
  usage();
}

// OpenShell mode: HTTPS POST to the policy-allowed relay front with the provider
// placeholder in Authorization; Node trusts the OpenShell CA via
// NODE_EXTRA_CA_CERTS. No token file, no CONNECT proxy.
function resolveViaRelayOpenShell(name) {
  return new Promise((resolve, reject) => {
    const token = (process.env.ORCA_RELAY_TOKEN || '').trim();
    if (!token) {
      reject(new Error('cannot read the relay token: ORCA_RELAY_TOKEN is not set'));
      return;
    }
    const url = new URL(process.env.ORCA_RELAY_URL || 'https://host.openshell.internal:18789/relay');
    if (url.protocol !== 'https:') {
      reject(new Error('ORCA_RELAY_URL must be https in OpenShell mode'));
      return;
    }
    const body = JSON.stringify({ verb: 'secret', name });
    const options = {
      protocol: 'https:',
      hostname: url.hostname,
      port: url.port || 443,
      path: url.pathname + url.search,
      method: 'POST',
      servername: url.hostname,
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        authorization: `Bearer ${token}`,
      },
      timeout: 60000,
    };
    if (process.env.ORCA_RELAY_CA) options.ca = fs.readFileSync(process.env.ORCA_RELAY_CA);
    const req = https.request(options, (res) => {
      let reply = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { reply += chunk; });
      res.on('end', () => {
        let parsed;
        try {
          parsed = JSON.parse(reply.trim());
        } catch (error) {
          reject(new Error(`unreadable reply from the relay: HTTP ${res.statusCode} ${reply.trim().slice(0, 200)}`));
          return;
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          reject(new Error(parsed.message || parsed.error || `relay HTTP ${res.statusCode}`));
          return;
        }
        if (!parsed.ok) {
          reject(new Error(parsed.message || parsed.error || 'refused'));
          return;
        }
        resolve(parsed.value);
      });
    });
    req.on('timeout', () => req.destroy(new Error('relay request timed out')));
    req.on('error', (error) => reject(new Error(`relay TLS to ${url.host} failed: ${error.message}`)));
    req.end(body);
  });
}

// One request over the agentjail gateway tunnel (or the OpenShell front);
// returns the parsed reply.
function resolveViaRelay(name) {
  if (process.env.OPENSHELL_SANDBOX === '1') return resolveViaRelayOpenShell(name);
  return new Promise((resolve, reject) => {
    let token;
    try {
      token = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
    } catch (error) {
      reject(new Error(`cannot read the relay token at ${TOKEN_FILE}: ${error.message}`));
      return;
    }
    const proxy = new URL(process.env.HTTPS_PROXY || process.env.https_proxy || 'http://127.0.0.1:3128');
    const raw = net.connect({ host: proxy.hostname, port: Number(proxy.port) || 3128 });
    let established = false;
    let head = Buffer.alloc(0);
    const request = `${JSON.stringify({ verb: 'secret', token, name })}\n`;

    raw.on('connect', () => {
      raw.write(`CONNECT ${HOST}:${PORT} HTTP/1.1\r\nHost: ${HOST}:${PORT}\r\n\r\n`);
    });
    raw.on('error', (error) => reject(new Error(`cannot reach the gateway at ${proxy.host}: ${error.message}`)));
    raw.on('data', function onHead(chunk) {
      if (established) return;
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf('\r\n\r\n');
      if (end === -1) return;
      raw.removeListener('data', onHead);
      const status = head.slice(0, end).toString('latin1').split('\r\n')[0];
      if (!/^HTTP\/1\.[01] 200/.test(status)) {
        reject(new Error(`the gateway refused the tunnel: ${status}`));
        return;
      }
      established = true;
      startTls(head.slice(end + 4));
    });

    function startTls(preloaded) {
      const secure = tls.connect({ socket: raw, servername: HOST, ca: fs.readFileSync(CA_FILE) }, () => {
        secure.write(request);
      });
      let reply = '';
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        let parsed;
        try {
          parsed = JSON.parse(reply.trim());
        } catch (error) {
          reject(new Error(`unreadable reply from the relay: ${reply.trim().slice(0, 200)}`));
          return;
        }
        if (!parsed.ok) {
          reject(new Error(parsed.message || parsed.error || 'refused'));
          return;
        }
        resolve(parsed.value);
      };
      if (preloaded && preloaded.length) reply += preloaded.toString('utf8');
      secure.on('data', (chunk) => { reply += chunk.toString('utf8'); });
      secure.on('end', finish);
      secure.on('close', finish);
      secure.on('error', (error) => reject(new Error(`TLS to ${HOST}:${PORT} failed: ${error.message}`)));
    }
  });
}

async function main(argv = process.argv.slice(2), deps = {}) {
  const resolve = deps.resolve || resolveViaRelay;
  const out = deps.stdout || process.stdout;
  const log = deps.stderr || process.stderr;
  let parsed;
  try {
    parsed = parseArgs(argv);
  } catch (error) {
    log.write(USAGE);
    if (error.message) log.write(`secret: ${error.message}\n`);
    return 2;
  }

  if (parsed.mode === 'get') {
    try {
      const value = await resolve(parsed.name);
      out.write(`${value}\n`);
      return 0;
    } catch (error) {
      log.write(`secret: ${parsed.name}: ${error.message}\n`);
      return 1;
    }
  }

  const env = { ...process.env };
  for (const { name, variable } of parsed.assignments) {
    try {
      env[variable] = await resolve(name);
    } catch (error) {
      // Never echo a partial set of secrets into a failure message.
      log.write(`secret: ${name} (as ${variable}): ${error.message}\n`);
      return 1;
    }
  }
  return new Promise((resolveExit) => {
    const child = (deps.spawn || spawn)(parsed.command[0], parsed.command.slice(1), {
      env,
      stdio: 'inherit',
    });
    child.on('error', (error) => {
      log.write(`secret: cannot run ${parsed.command[0]}: ${error.message}\n`);
      resolveExit(127);
    });
    child.on('close', (code, signal) => {
      if (signal) {
        log.write(`secret: ${parsed.command[0]} was killed by ${signal}\n`);
        resolveExit(128);
        return;
      }
      resolveExit(code === null ? 1 : code);
    });
  });
}

if (require.main === module) {
  main().then((code) => process.exit(code));
}

module.exports = { main, parseArgs, envAssignments, resolveViaRelay };

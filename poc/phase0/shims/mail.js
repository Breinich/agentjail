#!/usr/bin/env node
// mail — send one message to another bot, through the worker relay.
//
//   mail --to <bot> --subject "<text>" [--body "<text>"] [--type question|status]
//
// Why this exists: a jailed bot has no Orca CLI, so it cannot start a
// conversation with another bot. The relay is the narrow, audited channel for
// exactly that: one verb, a token that names the caller, a per-bot recipients
// allowlist and a rate limit on the other side. What the relay decides is not
// your business here — it either accepts the message or tells you which rule
// refused it, and either way the refusal is audited.
//
// The jail reaches the relay the same way it reaches the broker: HTTPS_PROXY is
// the class gateway, CONNECT opens a tunnel to relay-tls:8789, and TLS is
// verified against the CA mounted at /etc/broker-ca/ca.crt.
'use strict';
const fs = require('fs');
const net = require('net');
const tls = require('tls');
const https = require('https');

const CA_FILE = process.env.ORCA_RELAY_CA || '/etc/broker-ca/ca.crt';
const TOKEN_FILE = process.env.ORCA_RELAY_TOKEN_FILE || '/opt/orca-relay/relay_token';
const HOST = process.env.ORCA_RELAY_HOST || 'relay-tls';
const PORT = Number(process.env.ORCA_RELAY_PORT || 8789);

function usage(code) {
  process.stderr.write('usage: mail --to <bot> --subject "<text>" [--body "<text>"] [--type question|status]\n');
  process.exit(code);
}

function parseArgs(argv) {
  const out = { type: 'question' };
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    const value = argv[i + 1];
    if (!key.startsWith('--')) usage(2);
    if (value === undefined) usage(2);
    out[key.slice(2)] = value;
    i += 1;
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
if (!args.to || !args.subject) usage(2);

// No session is sent: the relay derives this bot's current Orca session from its own
// state, per request, and takes the caller's identity from the token. A stored
// session id would go stale the moment the bot started a new chat.
const payload = {
  verb: 'message',
  to: args.to,
  type: args.type,
  subject: args.subject,
  body: args.body || '',
};

function fail(message, code) {
  process.stderr.write(`mail: ${message}\n`);
  process.exit(code === undefined ? 1 : code);
}

// OpenShell mode: HTTPS POST to the policy-allowed relay front, provider
// placeholder in Authorization, CA trusted through NODE_EXTRA_CA_CERTS.
function requestViaRelayOpenShell(payload) {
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
    const body = JSON.stringify(payload);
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
        resolve(parsed);
      });
    });
    req.on('timeout', () => req.destroy(new Error('relay request timed out')));
    req.on('error', (error) => reject(new Error(`relay TLS to ${url.host} failed: ${error.message}`)));
    req.end(body);
  });
}

if (process.env.OPENSHELL_SANDBOX === '1') {
  requestViaRelayOpenShell(payload).then((parsed) => {
    process.stdout.write(`${JSON.stringify(parsed)}\n`);
    process.exit(parsed.ok ? 0 : 1);
  }).catch((error) => fail(error.message));
} else {
  let token;
  try {
    token = fs.readFileSync(TOKEN_FILE, 'utf8').trim();
  } catch (error) {
    process.stderr.write(`mail: cannot read the relay token at ${TOKEN_FILE}: ${error.message}\n`);
    process.exit(2);
  }

  const proxy = new URL(process.env.HTTPS_PROXY || process.env.https_proxy || 'http://127.0.0.1:3128');
  const request = JSON.stringify({ ...payload, token });
  const raw = net.connect({ host: proxy.hostname, port: Number(proxy.port) || 3128 });
  let established = false;
  let head = Buffer.alloc(0);

  raw.on('connect', () => {
    raw.write(`CONNECT ${HOST}:${PORT} HTTP/1.1\r\nHost: ${HOST}:${PORT}\r\n\r\n`);
  });

  raw.on('data', function onHead(chunk) {
    if (established) return;
    head = Buffer.concat([head, chunk]);
    const end = head.indexOf('\r\n\r\n');
    if (end === -1) return;
    raw.removeListener('data', onHead);
    const status = head.slice(0, end).toString('latin1').split('\r\n')[0];
    if (!/^HTTP\/1\.[01] 200/.test(status)) fail(`the gateway refused the tunnel: ${status}`);
    established = true;
    const rest = head.slice(end + 4);
    startTls(rest);
  });

  function startTls(preloaded) {
    const secure = tls.connect({
      socket: raw,
      servername: HOST,
      ca: fs.readFileSync(CA_FILE),
    }, () => {
      secure.write(`${request}\n`);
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
        fail(`unreadable reply from the relay: ${reply.trim().slice(0, 200)}`);
        return;
      }
      process.stdout.write(`${JSON.stringify(parsed)}\n`);
      process.exit(parsed.ok ? 0 : 1);
    };
    if (preloaded && preloaded.length) reply += preloaded.toString('utf8');
    secure.on('data', (chunk) => { reply += chunk.toString('utf8'); });
    secure.on('end', finish);
    secure.on('close', finish);
    secure.on('error', (error) => fail(`TLS to ${HOST}:${PORT} failed: ${error.message}`));
  }

  raw.on('error', (error) => fail(`cannot reach the gateway at ${proxy.host}: ${error.message}`));
}

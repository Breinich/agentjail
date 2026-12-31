#!/usr/bin/env node
// orca — the small part of the Orca CLI a jailed bot is told to use, mapped onto the relay.
//
//   orca orchestration reply --id <message-id> --body "<text>" [--from <ignored>]
//   orca orchestration send --to <bot> --subject "<text>" [--body "<text>"] [--type question|status|handoff]
//
// Why this exists: Orca's own instructions name `orca bot item show <n>`,
// `orca orchestration reply --id <msg> --body "..."` and `orca orchestration send`.
// A jail has no Orca daemon, no socket and no CLI, so a bot that follows those lines
// called a missing binary, retried a dozen times and ended its turn silently. This
// maps the two verbs the relay already carries and refuses everything else in one
// line that says what to do instead — a fast refusal is the point, not a nicety.
//
// The relay is reached exactly as `mail` and `secret` reach it: HTTPS_PROXY is the
// class gateway, CONNECT tunnels to relay-tls:8789, TLS is verified against
// /etc/broker-ca/ca.crt, and the caller is whoever the token file belongs to. The
// `--from` flag is accepted and ignored: it exists only because Orca's instruction
// line carries it, and a flag in the request proves nothing about identity.
//
// No retries, deliberately: a retry loop is what burned thirteen turns.
'use strict';
const fs = require('fs');
const net = require('net');
const tls = require('tls');
const https = require('https');

const CA_FILE = process.env.ORCA_RELAY_CA || '/etc/broker-ca/ca.crt';
const TOKEN_FILE = process.env.ORCA_RELAY_TOKEN_FILE || '/opt/orca-relay/relay_token';
const HOST = process.env.ORCA_RELAY_HOST || 'relay-tls';
const PORT = Number(process.env.ORCA_RELAY_PORT || 8789);
const MESSAGE_TYPES = ['question', 'status', 'handoff'];

const ITEM_REFUSAL =
  'orca: items are not available in the sandbox; answer with `mail` or in your final message\n';

const USAGE =
  'usage: orca orchestration reply --id <message-id> --body "<text>" [--from <anything>]\n' +
  '       orca orchestration send --to <bot> --subject "<text>" [--body "<text>"] ' +
  '[--type question|status|handoff]\n' +
  '\n' +
  '  reply  answer a message you were asked, by its id. Orca decides which messages\n' +
  '         are yours to answer; a refusal names the reason.\n' +
  '  send   mail one bot: the relay\'s per-bot recipients list decides who.\n' +
  '\n' +
  '  Not available in the sandbox: items (`orca bot item …`), workers, terminals,\n' +
  '  chats, Linear, Slack, GitHub. Answer in your final message, or use `mail`.\n';

class UsageError extends Error {}

// Only `--key value` pairs, only the keys a supported verb takes.
function flags(argv, allowed) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i];
    if (!key.startsWith('--') || argv[i + 1] === undefined) throw new UsageError(key);
    const name = key.slice(2);
    if (!allowed.includes(name)) throw new UsageError(key);
    out[name] = argv[i + 1];
  }
  return out;
}

function nonEmpty(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function plan(argv) {
  if (argv[0] === 'bot' && argv[1] === 'item') return { mode: 'items' };
  if (argv[0] === 'orchestration' && argv[1] === 'reply') {
    // --from is Orca's, not the relay's: identity is the token, so it is dropped here.
    const args = flags(argv.slice(2), ['id', 'body', 'from']);
    if (!nonEmpty(args.id) || !nonEmpty(args.body)) throw new UsageError('--id and --body');
    return { mode: 'request', request: { verb: 'reply', id: args.id, body: args.body } };
  }
  if (argv[0] === 'orchestration' && argv[1] === 'send') {
    const args = flags(argv.slice(2), ['to', 'subject', 'body', 'type']);
    const to = String(args.to || '').replace(/^bot:/, '');
    if (!nonEmpty(to) || !nonEmpty(args.subject)) throw new UsageError('--to and --subject');
    const type = args.type || 'question';
    if (!MESSAGE_TYPES.includes(type)) throw new UsageError('--type');
    return {
      mode: 'request',
      request: {
        verb: 'message',
        to,
        type,
        subject: args.subject,
        body: typeof args.body === 'string' ? args.body : '',
      },
    };
  }
  throw new UsageError('');
}

// OpenShell mode: dial the policy-allowed HTTPS relay front directly, let the
// OpenShell proxy substitute the provider placeholder in Authorization, and
// speak the same JSON protocol via the additive bridge. No token file, no CONNECT
// proxy. Node trusts the OpenShell CA through NODE_EXTRA_CA_CERTS.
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

// One request over the agentjail gateway tunnel (or the OpenShell front), one
// reply, no retry. Resolves with the relay's parsed reply; rejects with a
// message that is safe to print.
function requestViaRelay(payload) {
  if (process.env.OPENSHELL_SANDBOX === '1') return requestViaRelayOpenShell(payload);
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
    const request = `${JSON.stringify({ ...payload, token })}\n`;
    let established = false;
    let head = Buffer.alloc(0);

    raw.on('error', (error) => reject(new Error(`cannot reach the gateway at ${proxy.host}: ${error.message}`)));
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
        resolve(parsed);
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
  const send = deps.send || requestViaRelay;
  const out = deps.stdout || process.stdout;
  const log = deps.stderr || process.stderr;

  let step;
  try {
    step = plan(argv);
  } catch (error) {
    log.write(USAGE);
    if (error.message) log.write(`orca: unsupported arguments: ${error.message}\n`);
    return 2;
  }

  if (step.mode === 'items') {
    log.write(ITEM_REFUSAL);
    return 2;
  }

  let parsed;
  try {
    parsed = await send(step.request);
  } catch (error) {
    log.write(`orca: ${error.message}\n`);
    return 1;
  }
  // The relay's own words, never a guess at them.
  if (!parsed || !parsed.ok) {
    const reason = parsed ? parsed.message || parsed.error : 'no reply from the relay';
    log.write(`orca: refused: ${reason}\n`);
    return 1;
  }
  out.write(`${JSON.stringify(parsed)}\n`);
  return 0;
}

if (require.main === module) {
  main().then((code) => process.exit(code));
}

module.exports = { main, plan, requestViaRelay };

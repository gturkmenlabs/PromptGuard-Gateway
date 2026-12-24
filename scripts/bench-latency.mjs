#!/usr/bin/env node
/**
 * Measures how much time PromptGuard adds to a prompt, by message size.
 *
 *   npm run bench
 *
 * Runs offline with made-up data: the scan functions run in this process, and
 * the real daemon runs on spare ports with a temporary CA. The only upstream is
 * a local echo server, so no AI provider is contacted.
 */

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TARGET_MS = 5;
const SIZES = [1_000, 10_000, 50_000, 100_000, 500_000];
const CHARS_PER_VALUE = 500; // "sensitive" text holds one fake value per 500 characters
const MIN_SAMPLES = 20;
const MAX_SAMPLES = 500;
const TIME_BUDGET_MS = 800; // per table row, once MIN_SAMPLES is reached
const API_PORT = 19219;
const PROXY_PORT = 19220;

// --- Made-up prompts -------------------------------------------------------

function luhnCard(n) {
  const digits = `400000${String(n).padStart(9, '0')}`;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    const d = Number(digits[digits.length - 1 - i]) * (i % 2 === 0 ? 2 : 1);
    sum += d > 9 ? d - 9 : d;
  }
  return digits + ((10 - (sum % 10)) % 10);
}

const WORDS = ('please review the attached summary and suggest a clearer structure for our next ' +
  'planning meeting because several teams need shorter notes with fewer open questions').split(' ');

// Emails and cards are masked, not blocked, by every scanner, so each scan runs to the end.
function makePrompt(size, sensitive) {
  let text = '';
  let word = 0;
  let values = 0;
  while (text.length < size) {
    if (sensitive && text.length >= values * CHARS_PER_VALUE) {
      text += values % 2 ? `card ${luhnCard(values)} ` : `mail person${values}@example.com `;
      values++;
    }
    text += WORDS[(word * 7 + (word >> 4)) % WORDS.length] + (++word % 12 ? ' ' : '. ');
  }
  return text;
}

// --- Scanners that run inside a web page -----------------------------------

const read = file => fs.readFileSync(path.join(ROOT, file), 'utf8');

function loadExtension() {
  const self = {};
  new Function('self', read('extension/promptguard-core.js'))(self);
  return self.PromptGuardCore;
}

function loadSdk() {
  const window = {}; // no fetch, so the SDK has nothing to intercept
  const document = { readyState: 'loading', addEventListener() {}, getElementById: () => null };
  const console = { log() {} };
  new Function('window', 'document', 'console', read('public/promptguard-web.js'))(window, document, console);
  return window.PromptGuard;
}

// --- Daemon and local echo server ------------------------------------------

function post(port, requestPath, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path: requestPath, method: 'POST', agent: false,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), ...headers }
    }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString();
        if (res.statusCode === 200) resolve(text);
        else reject(new Error(`HTTP ${res.statusCode} from port ${port}`));
      });
      res.on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function startEcho() {
  const state = { lastBody: '' };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      state.lastBody = body;
      res.setHeader('content-type', 'application/json');
      res.end(body);
    });
  }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { server, state, port: server.address().port };
}

async function startDaemon(tmp, echoPort) {
  const child = spawn(process.execPath, [path.join(ROOT, 'daemon/server.mjs')], {
    stdio: 'ignore',
    env: {
      ...process.env,
      HOST: '127.0.0.1', PROXY_HOST: '127.0.0.1',
      PORT: String(API_PORT), PROXY_PORT: String(PROXY_PORT),
      PROMPTGUARD_CA_DIR: path.join(tmp, 'ca'),
      PROMPTGUARD_LOCAL_LLM_PORTS: String(echoPort)
    }
  });
  for (let i = 0; i < 120; i++) {
    if (child.exitCode !== null) break;
    try {
      const health = await (await fetch(`http://127.0.0.1:${API_PORT}/health`)).json();
      // Checking the port proves this is our daemon and not one already running here.
      if (health.caReady && health.protectedLocalPorts.includes(String(echoPort))) return child;
    } catch { /* not listening yet */ }
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  child.kill();
  throw new Error(`Daemon did not start. Are ports ${API_PORT} and ${PROXY_PORT} free? Did you run npm ci?`);
}

// --- Measuring -------------------------------------------------------------

function percentile(sorted, p) {
  return sorted[Math.max(0, Math.ceil(sorted.length * p) - 1)];
}

// `sample` returns one measurement in milliseconds.
async function measure(sample) {
  const warmupEnd = performance.now() + TIME_BUDGET_MS / 4;
  for (let i = 0; i < 3 || (i < 200 && performance.now() < warmupEnd); i++) await sample();

  const times = [];
  const end = performance.now() + TIME_BUDGET_MS;
  while (times.length < MIN_SAMPLES || (times.length < MAX_SAMPLES && performance.now() < end)) {
    times.push(await sample());
  }
  times.sort((a, b) => a - b);
  return { median: percentile(times, 0.5), p95: percentile(times, 0.95), n: times.length };
}

async function timed(run) {
  const start = performance.now();
  await run();
  return performance.now() - start;
}

function assertMasked(name, sensitive, masked, output) {
  if (sensitive !== masked || (sensitive && output.includes('@example.com'))) {
    throw new Error(`${name}: the scan did not mask the fake values as expected`);
  }
}

const format = ms => (ms < 10 ? ms.toFixed(2) : ms.toFixed(0));

async function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'promptguard-bench-'));
  let echo;
  let daemon;
  try {
    echo = await startEcho();
    daemon = await startDaemon(tmp, echo.port);
    const extension = loadExtension();
    const sdk = loadSdk();
    const echoUrl = `http://127.0.0.1:${echo.port}/`;
    const proxyHeaders = { host: `127.0.0.1:${echo.port}` };

    const surfaces = [
      {
        name: 'Extension scan',
        check(text, sensitive) {
          const result = extension.sanitize(text, new Map());
          assertMasked(this.name, sensitive, result.maskedCount > 0, result.sanitized);
        },
        sample(text) {
          const vault = new Map();
          const start = performance.now();
          extension.sanitize(text, vault);
          return performance.now() - start;
        }
      },
      {
        name: 'Web SDK scan',
        check(text, sensitive) {
          const result = sdk.scan(text);
          assertMasked(this.name, sensitive, result.findings.length > 0, result.sanitized);
        },
        sample(text) {
          sdk.resetVault();
          const start = performance.now();
          sdk.scan(text);
          return performance.now() - start;
        }
      },
      {
        name: 'Daemon /v1/scan round trip',
        async check(text, sensitive) {
          const result = JSON.parse(await post(API_PORT, '/v1/scan', JSON.stringify({ text })));
          assertMasked(this.name, sensitive, result.findings.length > 0, result.sanitized);
        },
        sample: text => timed(() => post(API_PORT, '/v1/scan', JSON.stringify({ text })))
      },
      {
        // Request and echoed response through the proxy, minus the same trip without it.
        name: 'Proxy added time (plain HTTP)',
        async check(text, sensitive) {
          const body = JSON.stringify({ prompt: text });
          const reply = await post(PROXY_PORT, echoUrl, body, proxyHeaders);
          const upstream = echo.state.lastBody.toString();
          assertMasked(this.name, sensitive, upstream !== body, upstream);
          if (reply !== body) throw new Error(`${this.name}: the response was not restored`);
        },
        async sample(text) {
          const body = JSON.stringify({ prompt: text });
          const direct = await timed(() => post(echo.port, '/', body));
          const proxied = await timed(() => post(PROXY_PORT, echoUrl, body, proxyHeaders));
          return proxied - direct;
        }
      }
    ];

    console.log(`Node ${process.version}, ${os.platform()} ${os.arch()}, ${os.cpus().length} x ${os.cpus()[0]?.model.trim()}`);
    console.log(`Times in ms. "Sensitive" text has one fake value per ${CHARS_PER_VALUE} characters.\n`);
    console.log(`| Path | Characters | Text | Median | p95 | p95 under ${TARGET_MS} ms | Samples |`);
    console.log('| :--- | ---: | :--- | ---: | ---: | :---: | ---: |');
    for (const surface of surfaces) {
      for (const size of SIZES) {
        for (const sensitive of [false, true]) {
          const text = makePrompt(size, sensitive);
          await surface.check(text, sensitive);
          const { median, p95, n } = await measure(() => surface.sample(text));
          console.log(`| ${surface.name} | ${size.toLocaleString('en-US')} | ${sensitive ? 'sensitive' : 'clean'} | ` +
            `${format(median)} | ${format(p95)} | ${p95 < TARGET_MS ? 'yes' : 'NO'} | ${n} |`);
        }
      }
    }
  } finally {
    if (daemon && daemon.exitCode === null) {
      daemon.kill();
      await once(daemon, 'exit');
    }
    echo?.server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

await main();

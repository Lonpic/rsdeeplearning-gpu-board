import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const temp = await mkdtemp(join(tmpdir(), 'gpu-board-signature-test-'));
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicPath = join(temp, 'public.pem');
await writeFile(publicPath, publicKey.export({ type: 'spki', format: 'pem' }));
const token = 't'.repeat(40);
const port = 20000 + Math.floor(Math.random() * 20000);
const base = `http://127.0.0.1:${port}`;
const server = spawn(process.execPath, [join(root, 'server.mjs')], {
  cwd: root,
  env: { ...process.env, PORT: String(port), INGEST_TOKEN: token, RTX4090_PUBLIC_KEY_PATH: publicPath },
  stdio: 'ignore',
});

function snapshot(host, count, timestamp = Date.now()) {
  return {
    host,
    captured_at: timestamp,
    received_at: timestamp,
    error: null,
    gpus: Array.from({ length: count }, (_, index) => ({ index, occupants: [] })),
  };
}
function signedHeaders(body) {
  return {
    'content-type': 'application/json',
    'x-board-signature': sign('sha256', Buffer.from(body), privateKey).toString('base64'),
  };
}
async function post(path, body, headers) {
  return fetch(base + path, { method: 'POST', body, headers });
}

try {
  let ready = false;
  for (let attempt = 0; attempt < 50; attempt++) {
    if (server.exitCode !== null) throw new Error('test server exited early');
    try {
      if ((await fetch(base + '/health')).status === 200) { ready = true; break; }
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(ready, 'test server did not start');

  const body = JSON.stringify({ hosts: [snapshot('rtx4090', 5)] });
  assert.equal((await post('/api/ingest/rtx4090', body, { 'content-type': 'application/json' })).status, 401);
  assert.equal((await post('/api/ingest/rtx4090', body, signedHeaders(body))).status, 200);
  const changed = JSON.parse(body);
  changed.hosts[0].received_at += 1;
  const tampered = JSON.stringify(changed);
  assert.equal((await post('/api/ingest/rtx4090', tampered, signedHeaders(body))).status, 401);

  const otherHost = JSON.stringify({ hosts: [snapshot('a100', 2)] });
  assert.equal((await post('/api/ingest/rtx4090', otherHost, signedHeaders(otherHost))).status, 400);
  const old = JSON.stringify({ hosts: [snapshot('rtx4090', 5, Date.now() - 400000)] });
  assert.equal((await post('/api/ingest/rtx4090', old, signedHeaders(old))).status, 400);

  const legacy = JSON.stringify({ hosts: [snapshot('a100', 2)] });
  assert.equal((await post('/api/ingest', legacy, {
    'content-type': 'application/json', authorization: `Bearer ${token}`,
  })).status, 200);
  const status = await (await fetch(base + '/api/status')).json();
  assert.deepEqual(status.hosts.map(host => host.host).sort(), ['a100', 'rtx4090']);
  console.log('Signed RTX4090 ingest and legacy token ingest passed');
} finally {
  server.kill();
  if (server.exitCode === null) await once(server, 'exit').catch(() => {});
  const resolved = resolve(temp);
  if (resolved.startsWith(resolve(tmpdir()) + sep) && resolved.includes('gpu-board-signature-test-')) {
    await rm(resolved, { recursive: true, force: true });
  }
}

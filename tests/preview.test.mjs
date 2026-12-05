import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { symlink, unlink } from 'node:fs/promises';
import { resolve } from 'node:path';

test('production preview serves the built app and rejects unsafe paths and methods', { timeout: 20000 }, async t => {
  const child = spawn(process.execPath, ['scripts/serve.mjs'], { env: { ...process.env, PORT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(async () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    await exited;
  });
  let startup = '';
  const url = await new Promise((resolveUrl, reject) => {
    child.stdout.on('data', chunk => { startup += chunk; const match = startup.match(/http:\/\/localhost:\d+/); if (match) resolveUrl(match[0]); });
    child.once('error', reject); child.once('exit', code => reject(new Error('Preview exited before startup: ' + code)));
  });
  const page = await fetch(url); assert.equal(page.status, 200); assert.match(await page.text(), /PQ Passkey Check/);
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  const js = await fetch(url + '/assets/app.js'); assert.equal(js.status, 200); assert.match(js.headers.get('content-type'), /javascript/);
  for (const path of ['/package.json', '/../package.json', '/%2e%2e%2fpackage.json', '/missing.js', '/%']) assert.equal((await fetch(url + path)).status, 404);
  assert.equal((await fetch(url, { method: 'POST', body: 'not accepted' })).status, 405);
  const head = await fetch(url, { method: 'HEAD' }); assert.equal(head.status, 200); assert.equal(await head.text(), '');
  if (process.platform !== 'win32') {
    const link = resolve('dist/escape-test.txt'); await symlink(resolve('package.json'), link);
    try { assert.equal((await fetch(url + '/escape-test.txt')).status, 404); } finally { await unlink(link); }
  }
});

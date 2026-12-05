import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, writeFile, rm, copyFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { makeFixture } from '../src/self-test.mjs';

const cli = resolve('skills/check-pq-passkeys/scripts/pq-check.mjs');
const run = (args, options = {}) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 20000, ...options });
test('standalone CLI works after copying into an unrelated directory without node_modules', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pq-portable-'));
  try {
    await copyFile(cli, join(dir, 'pq-check.mjs'));
    const result = spawnSync(process.execPath, [join(dir, 'pq-check.mjs'), 'self-test'], { cwd: dir, encoding: 'utf8', timeout: 20000 });
    assert.equal(result.status, 0, result.stderr); assert.equal(JSON.parse(result.stdout).deviceCompatibility, 'not-tested');
  } finally { await rm(dir, { recursive: true }); }
});
test('CLI help, version and algorithms work; extra arguments and unknown commands fail', () => {
  assert.match(run(['--help']).stdout, /Offline diagnostics/); assert.equal(run(['--version']).stdout.trim(), '0.1.0');
  assert.equal(JSON.parse(run(['algorithms']).stdout).algorithms.length, 4);
  for (const args of [['nope'], ['self-test', '--upload'], ['inspect'], ['--version', 'extra']]) assert.equal(run(args).status, 2);
});
test('CLI inspects JSON options without claiming runtime compatibility', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pq-config-')); const path = join(dir, 'options.json');
  try {
    await writeFile(path, JSON.stringify({ pubKeyCredParams: [{ type: 'public-key', alg: -49 }] }));
    const result = run(['inspect', path]); assert.equal(result.status, 0); assert.equal(JSON.parse(result.stdout).compatibility, 'unproven');
    await writeFile(path, '{'); assert.equal(run(['inspect', path]).status, 2);
    await writeFile(path, ' '.repeat(1024 * 1024 + 1)); assert.equal(run(['inspect', path]).status, 2);
    assert.equal(run(['inspect', dir]).status, 2); assert.equal(run(['inspect', join(dir, 'missing.json')]).status, 2);
  } finally { await rm(dir, { recursive: true }); }
});
test('CLI verifies full supplied ceremonies and rejects tampering and same-challenge captures', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pq-ceremony-')); const path = join(dir, 'ceremony.json');
  try {
    const fixture = await makeFixture(-49); await writeFile(path, JSON.stringify(fixture));
    const result = run(['verify', path]); assert.equal(result.status, 0, result.stderr); assert.equal(JSON.parse(result.stdout).checks.algorithm, 'ML-DSA-65');
    fixture.assertion.signature = 'AA'; await writeFile(path, JSON.stringify(fixture)); assert.equal(run(['verify', path]).status, 1);
    fixture.assertionExpected.challenge = fixture.expected.challenge; await writeFile(path, JSON.stringify(fixture)); assert.equal(run(['verify', path]).status, 2);
  } finally { await rm(dir, { recursive: true }); }
});

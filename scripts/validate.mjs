import { readFile, access, stat, readdir } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { parse } from 'yaml';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { build } from 'esbuild';

const pkg = JSON.parse(await readFile('package.json', 'utf8'));
const skillPath = 'skills/check-pq-passkeys';
const skill = await readFile(`${skillPath}/SKILL.md`, 'utf8');
const match = skill.match(/^---\n([\s\S]*?)\n---\n([\s\S]+)$/); assert(match, 'Skill needs YAML frontmatter and body.');
const meta = parse(match[1], { uniqueKeys: true });
assert.equal(meta.name, 'check-pq-passkeys'); assert(/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(meta.name)); assert(meta.name.length <= 64);
assert(typeof meta.description === 'string' && meta.description.length <= 1024 && meta.description.length > 0);
assert(typeof meta.compatibility === 'string' && meta.compatibility.length <= 500);
assert.equal(meta.license, 'Apache-2.0'); assert.equal(meta.metadata.version, pkg.version);
assert(Object.values(meta.metadata).every(v => typeof v === 'string'));
const ui = parse(await readFile(`${skillPath}/agents/openai.yaml`, 'utf8'), { uniqueKeys: true });
assert(ui.interface.default_prompt.includes('$' + meta.name)); assert(ui.interface.short_description.length >= 25 && ui.interface.short_description.length <= 64);
assert(!('policy' in ui), 'Keep normal automatic discovery available.');
for (const link of skill.matchAll(/\]\(([^)]+)\)/g)) if (!/^[a-z]+:/.test(link[1])) await access(resolve(skillPath, link[1]));
for (const path of ['.claude-plugin/plugin.json', '.codex-plugin/plugin.json']) {
  const manifest = JSON.parse(await readFile(path, 'utf8'));
  assert.equal(manifest.name, pkg.name); assert.equal(manifest.version, pkg.version); assert.equal(manifest.license, pkg.license);
  for (const entry of Array.isArray(manifest.skills) ? manifest.skills : [manifest.skills]) await access(resolve(entry));
}
for (const path of ['.claude-plugin/marketplace.json', '.agents/plugins/marketplace.json']) {
  const marketplace = JSON.parse(await readFile(path, 'utf8'));
  assert.equal(marketplace.name, pkg.name); assert.equal(marketplace.plugins.length, 1); assert.equal(marketplace.plugins[0].name, pkg.name); assert.equal(marketplace.plugins[0].source, './');
}
for (const file of ['LICENSE', 'THIRD-PARTY-NOTICES.md']) assert.equal(await readFile(file, 'utf8'), await readFile(`${skillPath}/${file}`, 'utf8'));
const bundle = `${skillPath}/scripts/pq-check.mjs`;
const rebuilt = await build({ entryPoints: ['src/cli.mjs'], outfile: bundle, bundle: true, platform: 'node', format: 'esm', target: 'node20.19', legalComments: 'eof', minify: false, write: false });
assert.equal(await readFile(bundle, 'utf8'), rebuilt.outputFiles[0].text, 'Portable CLI is stale. Run npm run build.');
assert((await stat(bundle)).mode & 0o111, 'Portable CLI must be executable.');
const result = spawnSync(process.execPath, [bundle, 'algorithms'], { encoding: 'utf8', timeout: 10000 });
assert.equal(result.status, 0, result.stderr); assert.equal(JSON.parse(result.stdout).algorithms.length, 4);
for (const name of ['README.md', 'COMPATIBILITY.md', 'docs/SECURITY-MODEL.md', 'CONTRIBUTING.md']) {
  const content = await readFile(name, 'utf8');
  for (const link of content.matchAll(/\]\(([^)]+)\)/g)) {
    if (/^[a-z]+:/.test(link[1]) || link[1].startsWith('#')) continue;
    await access(resolve(dirname(name), link[1].split('#')[0]));
  }
}
for (const name of await readdir('.github/workflows')) {
  const workflow = parse(await readFile(`.github/workflows/${name}`, 'utf8'), { uniqueKeys: true });
  assert(workflow.jobs && workflow.on, 'Workflow must contain jobs and triggers.');
  if (/deploy/.test(name)) assert.deepEqual(Object.keys(workflow.on), ['workflow_dispatch'], 'Publication must be manual, never on push.');
}
console.log('Skill schema, manifests, paths, licenses, portable bundle reproducibility, links and manual deployment gate validated.');

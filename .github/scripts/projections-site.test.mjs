// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { artifactManifest, sha256 } from '../../.projections/packages/integrations/github-action/src/lib.mjs';
import { renderSite } from './projections-site.mjs';

const site = process.env.SITE_DIR;
const manifest = JSON.parse(readFileSync(join(site, artifactManifest)));
const links = html => [...html.matchAll(/href="([^"]+)"/g)].map(m => m[1]);

test('every extraction opens its own interactive document and the original data from the index', () => {
  const hrefs = links(readFileSync(join(site, 'index.html'), 'utf8'));
  assert.ok(hrefs.includes(artifactManifest));
  const entries = manifest.projections.filter(p => p.status === 'extracted');
  const views = new Set();
  for (const href of hrefs.filter(h => h.endsWith('.html'))) {
    const html = readFileSync(join(site, href), 'utf8');
    const payload = JSON.parse(html.match(/<script type="application\/json" id="projections-export">([^<]+)<\/script>/)[1]);
    const doc = JSON.parse(gunzipSync(Buffer.from(payload.document, 'base64')));
    const entry = entries.find(p => p.id === doc.projection.id);
    assert.deepEqual(doc, JSON.parse(readFileSync(join(site, entry.path))), entry.id);
    views.add(entry.id);
  }
  assert.equal(views.size, entries.length);
  for (const entry of entries) {
    for (const doc of [entry, entry.verification].filter(Boolean)) {
      assert.ok(hrefs.includes(doc.path), doc.path);
      assert.equal(sha256(readFileSync(join(site, doc.path))), doc.sha256);
    }
    assert.ok(views.has(entry.id), entry.id);
  }
});

test('reject an unrelated run, a changed document or a substituted path before rendering', () => {
  const entry = manifest.projections.find(p => p.status === 'extracted');
  const expected = { ...manifest.subject, repository: process.env.GITHUB_REPOSITORY, run: manifest.run.id, attempt: manifest.run.attempt };
  const files = new Map([[artifactManifest, Buffer.from(JSON.stringify({ ...manifest, projections: [entry] }))],
    [entry.path, Buffer.from('{}')]]);
  if (entry.verification) files.set(entry.verification.path, readFileSync(join(site, entry.verification.path)));
  assert.throws(() => renderSite(files, { ...expected, run: 0 }), /Unexpected/);
  assert.throws(() => renderSite(files, expected), /Invalid extraction/);
  const changed = { ...entry, path: 'index.html' };
  files.set(changed.path, readFileSync(join(site, entry.path)));
  files.set(artifactManifest, Buffer.from(JSON.stringify({ ...manifest, projections: [changed] })));
  assert.throws(() => renderSite(files, expected), /Invalid extraction/);
  files.set(artifactManifest, Buffer.from(JSON.stringify({ ...manifest, projections: [{ ...entry, id: '../index' }] })));
  assert.throws(() => renderSite(files, expected), /Invalid projection ID/);
});

test('publishing and removing one preview preserves the live main and other preview links', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pages-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const origin = join(dir, 'origin.git');
  execFileSync('git', ['init', '-q', '--bare', origin]);
  const env = {
    PATH: process.env.PATH, HOME: dir, GITHUB_REPOSITORY: 'example/project', GIT_ALLOW_PROTOCOL: 'file',
    GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: `url.${pathToFileURL(origin)}.insteadOf`,
    GIT_CONFIG_VALUE_0: 'https://github.com/example/project.git',
  };
  const pages = (...args) => execFileSync('.github/scripts/projections-pages.sh', args, { env });
  const read = path => execFileSync('git', ['-C', origin, 'show', `gh-pages:${path}`], { encoding: 'utf8' });
  const staging = join(dir, 'staging');
  cpSync(site, staging, { recursive: true });
  function publish(target, id) {
    const subject = target === 'main' ? { kind: 'push', ref: 'refs/heads/main' } : { kind: 'pull-request', number: Number(target) };
    writeFileSync(join(staging, artifactManifest), JSON.stringify({ ...manifest, subject, run: { id, attempt: 1 } }));
    pages('publish', target, staging);
  }
  for (const target of ['main', '7', '23']) publish(target, 42);
  publish('7', 43);
  publish('7', 41);
  assert.equal(JSON.parse(read(`pr/7/${artifactManifest}`)).run.id, 43);
  assert.deepEqual(links(read('index.html')).sort(), ['main/', 'pr/23/', 'pr/7/']);
  const paths = links(read('pr/7/index.html')).filter(link => !link.startsWith('https:') && link !== artifactManifest);
  for (const path of paths) {
    const data = execFileSync('git', ['-C', origin, 'show', `gh-pages:pr/7/${path}`], { maxBuffer: 64 * 1024 * 1024 });
    assert.equal(sha256(data), sha256(readFileSync(join(site, path))), path);
  }
  pages('remove', '7');
  assert.deepEqual(links(read('index.html')), ['main/', 'pr/23/']);
  assert.equal(read('main/index.html'), read('pr/23/index.html'));
  assert.equal(execFileSync('git', ['-C', origin, 'ls-tree', 'gh-pages', 'pr/7']).length, 0);
});

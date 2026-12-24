// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { artifactManifest, sha256 } from '../../.projections/packages/integrations/github-action/src/lib.mjs';
import { readComparisons, renderSite } from './projections-site.mjs';

const site = process.env.SITE_DIR;
const manifest = JSON.parse(readFileSync(join(site, artifactManifest)));
const index = readFileSync(join(site, 'index.html'), 'utf8');
const entries = manifest.projections.filter(p => p.status === 'extracted');
const batch = manifest.subject.number && readComparisons(process.env.COMPARISON_DIR);
const links = html => [...html.matchAll(/href="([^"]+)"/g)].map(m => m[1]);

function viewer(href, root = site) {
  const html = readFileSync(join(root, href), 'utf8');
  const payload = JSON.parse(html.match(/<script type="application\/json" id="projections-export">([^<]+)<\/script>/)[1]);
  return JSON.parse(gunzipSync(Buffer.from(payload.document, 'base64')));
}

test('every extraction opens its own interactive document and the original data from the index', () => {
  const hrefs = links(index);
  assert.ok(hrefs.includes(artifactManifest));
  const views = new Set();
  for (const href of hrefs.filter(h => h.endsWith('.html') && !/^[^/]+\.compare\.html$/i.test(h))) {
    const doc = viewer(href);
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

test('only real changes get interactive diffs and JSON for the actual first parent and merge', () => {
  const hrefs = links(index);
  const diffs = hrefs.filter(h => /^[^/]+\.compare\.html$/i.test(h));
  if (!batch) return assert.deepEqual(diffs, []);
  const parent = execFileSync('git', ['rev-parse', 'HEAD^1'], { encoding: 'utf8' }).trim();
  assert.ok(hrefs.includes(`https://github.com/${process.env.GITHUB_REPOSITORY}/commit/${parent}`));
  const expected = [];
  for (const { id } of entries) {
    const item = batch.results.find(r => r.id === id);
    const row = index.split('\n').find(line => line.includes(`>${id}</a>`));
    const html = `${id}.compare.html`;
    const path = `comparisons/${id}.json`;
    if (item.status !== 'changed') {
      assert.ok(row.includes({ 'head-only': 'New', unchanged: 'Unchanged', error: 'Diff unavailable' }[item.status]), id);
      assert.ok(!hrefs.includes(html) && !hrefs.includes(path), id);
      continue;
    }
    expected.push(html);
    assert.ok(links(row).includes(html) && links(row).includes(path), id);
    const doc = viewer(html);
    assert.equal(doc.format, 'projections.comparison');
    assert.equal(doc.before.provenance.revision.commit, parent);
    assert.equal(doc.after.provenance.revision.commit, manifest.subject.revision);
    assert.equal(doc.after.projection.id, id);
    assert.ok(doc.comparison.changes.some(c => c.status !== 'unchanged' || ['declared', 'split', 'merge'].includes(c.correspondence)));
    assert.deepEqual(doc, item.comparison, id);
    assert.deepEqual(doc, JSON.parse(readFileSync(join(site, path))), id);
  }
  assert.deepEqual(diffs, expected);
});

test('a recorded base extraction failure preserves the current viewer, not a false unchanged result', { skip: !batch }, t => {
  const dir = mkdtempSync(join(tmpdir(), 'partial-diff-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const entry = entries[0];
  const files = new Map([[artifactManifest, Buffer.from(JSON.stringify({ ...manifest, projections: [entry] }))]]);
  for (const ref of [entry, entry.verification].filter(Boolean)) files.set(ref.path, readFileSync(join(site, ref.path)));
  const expected = { ...manifest.subject, repository: process.env.GITHUB_REPOSITORY, run: manifest.run.id,
    attempt: manifest.run.attempt, parent: execFileSync('git', ['rev-parse', 'HEAD^1'], { encoding: 'utf8' }).trim() };
  const error = { id: entry.id, status: 'error', definition: { id: entry.id }, diagnostics: [{ message: '<untrusted>' }] };
  const partial = { ...batch, failed: 1, results: [error] };
  assert.throws(() => renderSite(files, expected, null, null, { ...partial, failed: 0 }), /Invalid first-parent/);
  assert.throws(() => renderSite(files, expected, null, null,
    { ...partial, results: [{ ...error, diagnostics: [] }] }), /Invalid comparison failure/);
  const output = join(dir, 'site');
  renderSite(files, expected, process.env.PROJECTIONS_CLI, output, partial);
  const html = readFileSync(join(output, 'index.html'), 'utf8');
  assert.match(html, /Diff unavailable/);
  assert.doesNotMatch(html, /Unchanged|<untrusted>|\.compare\.html|comparisons\//);
  assert.ok(links(html).includes(entry.path));
  assert.deepEqual(viewer(links(html).find(h => h.endsWith('.html')), output), JSON.parse(files.get(entry.path)));
});

const paired = batch?.results.find(r => r.comparison && entries.some(e => e.id === r.id));
test('reject an unrelated merge parent or missing comparison before rendering', { skip: !paired }, () => {
  const entry = entries.find(e => e.id === paired.id);
  const files = new Map([[artifactManifest, Buffer.from(JSON.stringify({ ...manifest, projections: [entry] }))]]);
  for (const ref of [entry, entry.verification].filter(Boolean)) files.set(ref.path, readFileSync(join(site, ref.path)));
  const expected = { ...manifest.subject, repository: process.env.GITHUB_REPOSITORY, run: manifest.run.id,
    attempt: manifest.run.attempt, parent: manifest.subject.revision };
  assert.throws(() => renderSite(files, expected, null, null, batch), /mismatched comparison/);
  expected.parent = paired.comparison.before.provenance.revision.commit;
  assert.throws(() => renderSite(files, expected, null, null, { ...batch, failed: 0, results: [] }), /Missing/);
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

test('publish, capacity fallback and removal preserve the live main and other previews', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pages-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const origin = join(dir, 'origin.git');
  execFileSync('git', ['init', '-q', '--bare', origin]);
  const env = {
    PATH: process.env.PATH, HOME: dir, GITHUB_REPOSITORY: 'example/project', GIT_ALLOW_PROTOCOL: 'file',
    GITHUB_OUTPUT: join(dir, 'output'), GITHUB_STEP_SUMMARY: join(dir, 'summary'),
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
    return pages('publish', target, staging).toString();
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
  // A sparse file keeps the replacement under budget alone but over it with the other previews.
  const bytes = parseInt(execFileSync('du', ['-sb', staging], { encoding: 'utf8' }), 10);
  truncateSync(join(staging, 'index.html'), 950_000_000 - bytes);
  const tip = () => execFileSync('git', ['-C', origin, 'rev-parse', 'gh-pages'], { encoding: 'utf8' });
  const before = tip();
  const output = readFileSync(env.GITHUB_OUTPUT, 'utf8');
  assert.match(output, /path=pr\/7/);
  assert.match(publish('7', 44), /::warning::.*projections-html/);
  assert.match(readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8'), /projections-html/);
  assert.equal(readFileSync(env.GITHUB_OUTPUT, 'utf8'), output);
  assert.equal(tip(), before);
  pages('remove', '7');
  assert.deepEqual(links(read('index.html')), ['main/', 'pr/23/']);
  assert.equal(read('main/index.html'), read('pr/23/index.html'));
  for (const path of paths.filter(path => path.endsWith('.compare.html'))) {
    assert.ok(links(read('pr/23/index.html')).includes(path));
    assert.equal(execFileSync('git', ['-C', origin, 'rev-parse', `gh-pages:pr/23/${path}`], { encoding: 'utf8' }),
      execFileSync('git', ['-C', origin, 'hash-object', join(site, path)], { encoding: 'utf8' }));
  }
  assert.equal(execFileSync('git', ['-C', origin, 'ls-tree', 'gh-pages', 'pr/7']).length, 0);
});

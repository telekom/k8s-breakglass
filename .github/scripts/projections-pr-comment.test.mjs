// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { summarize, sync } from './projections-pr-comment.mjs';

const head = 'a'.repeat(40);
const base = 'b'.repeat(40);
const bot = { login: 'github-actions[bot]' };
const comparison = `<!-- projections:pull-request-comparison -->\n<!-- projections:compared head=${head} base=${base} -->\n![diff](image.png)`;
const legacy = '<!-- projections:sticky-comment -->';
const repo = { full_name: 'org/project' };
const run = {
  repository: repo, head_repository: { full_name: 'fork/project' }, head_branch: 'topic',
  id: 42, run_attempt: 1, workflow_id: 7, event: 'pull_request', head_sha: head, pull_requests: [],
};

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'projections-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'verifications'));
  const pull = { number: 5, state: 'open', head: { sha: head, repo: run.head_repository, ref: 'topic' }, base: { sha: base, ref: 'main', repo } };
  const comments = [];
  const writes = [];
  const client = {
    repository: repo.full_name,
    async list(route) {
      if (route === '/actions/runs/99/artifacts') return [{ name: 'projections-comparison-42' }, { name: 'projections-comparison-42-html' }];
      if (route === '/actions/runs/42/artifacts?name=projections') return [{ id: 9, name: 'projections' }];
      assert.equal(route, '/issues/5/comments');
      return comments;
    },
    async request(route, options) {
      if (route.startsWith('/pulls?')) return [pull];
      if (route === '/pulls/5') return pull;
      if (route === '/git/ref/heads/main') return { object: { sha: base } };
      if (route === `/commits/${'c'.repeat(40)}`) return { parents: [{ sha: base }, { sha: head }] };
      if (route === '/actions/runs/42') return run;
      writes.push([options.method, route, options.body && JSON.parse(options.body).body]);
    },
    async download() {
      return execFileSync('zip', ['-q', '-r', '-', 'projections.artifact.json', 'verifications'], { cwd: dir });
    },
  };
  function save(enforcement = 'pass', number = 5) {
    const path = 'verifications/deps.json';
    const data = JSON.stringify({ format: 'projections.verification', projection: 'deps', enforcement,
      results: [{ rule: 'api-only', enforcement, selected: 90, error: '@team <untrusted>' }] });
    writeFileSync(join(dir, path), data);
    const sha256 = createHash('sha256').update(data).digest('hex');
    writeFileSync(join(dir, 'projections.artifact.json'), JSON.stringify({
      format: 'projections.artifact', version: 1, repository: { owner: 'org', name: 'project' },
      run: { id: 42, attempt: 1 }, subject: { kind: 'pull-request', number, head, base: 'e'.repeat(40), revision: 'c'.repeat(40) },
      projections: [{ id: 'deps', verification: { enforcement, path, sha256 } }],
    }));
  }
  save();
  return { client, dir, pull, comments, writes, save, execute: (trigger = run) => sync(client, trigger, 99, 'https://github.com') };
}

test('base push enriches only the compared fork PR and preserves upstream images and state on retries', async t => {
  const { comments, writes, execute, pull } = fixture(t);
  pull.base.sha = 'd'.repeat(40);
  comments.push({ user: bot, body: comparison, id: 1 }, { user: bot, body: legacy, id: 2 }, { user: { login: 'other' }, body: legacy, id: 3 });
  await execute({ event: 'push', workflow_id: 7 });
  assert.deepEqual(writes.map(w => w.slice(0, 2)), [['PATCH', '/issues/comments/1'], ['DELETE', '/issues/comments/2']]);
  const body = writes[0][2];
  assert.ok(body.startsWith(comparison));
  assert.match(body, /`api-only`: \*\*pass\*\* \(90 selected\)/);
  assert.doesNotMatch(body, /@team|untrusted/);
  comments[0].body = body;
  comments.splice(1, 1);
  await execute();
  assert.equal(writes.length, 2);
});

test('warn without a diff posts once, then recovery removes the fallback', async t => {
  const { comments, writes, save, execute } = fixture(t);
  save('warn');
  await execute();
  assert.deepEqual(writes[0].slice(0, 2), ['POST', '/issues/5/comments']);
  comments.push({ user: bot, id: 4, body: writes[0][2] });
  await execute();
  save();
  await execute();
  assert.deepEqual(writes[1].slice(0, 2), ['DELETE', '/issues/comments/4']);
  assert.equal(writes.length, 2);
});

test('preserve the comparison and fall back to a link only if it fits', async t => {
  const { comments, writes, execute } = fixture(t);
  const original = comparison.padEnd(65536 - 130, 'x');
  comments.push({ user: bot, body: original, id: 1 });
  await execute();
  assert.ok(writes[0][2].startsWith(original));
  assert.match(writes[0][2], /\[Structural rules\]\(https:\/\/github.com\/org\/project\/actions\/runs\/42\)$/);
  assert.doesNotMatch(writes[0][2], /api-only/);
  comments[0].body = comparison.padEnd(65536, 'x');
  await execute();
  assert.equal(writes.length, 1);
});

test('missing merge revisions leave comments untouched; unrelated API errors propagate', async t => {
  const { client, comments, writes, execute } = fixture(t);
  comments.push({ user: bot, body: legacy, id: 1 });
  const request = client.request;
  for (const status of [404, 422, 503]) {
    client.request = async (route, options) => {
      if (route.startsWith('/commits/')) throw Object.assign(new Error('merge lookup'), { status });
      return request(route, options);
    };
    if (status === 503) await assert.rejects(execute(), /merge lookup/);
    else await execute();
  }
  assert.deepEqual(writes, []);
});

test('ignore mismatched PRs, superseded comparisons and stale runs; reject altered reports', async t => {
  const { dir, comments, writes, save, execute, pull } = fixture(t);
  comments.push({ user: bot, body: comparison, id: 1 });
  save('fail', 6);
  await execute();
  save();
  await execute({ ...run, run_attempt: 2 });
  pull.head.sha = base;
  await execute();
  pull.head.sha = head;
  comments[0].body = comparison.replace(base, head);
  await execute();
  comments[0].body = comparison.replace(head, base);
  await execute();
  writeFileSync(join(dir, 'verifications/deps.json'), '{}');
  await assert.rejects(execute(), /digest/);
  assert.deepEqual(writes, []);
});

test('render the verification documents from the actual extraction', () => {
  const root = process.env.ARTIFACT_DIR;
  const manifest = JSON.parse(readFileSync(join(root, 'projections.artifact.json')));
  const files = new Map(manifest.projections.filter(p => p.verification?.path)
    .map(p => [p.verification.path, readFileSync(join(root, p.verification.path))]));
  const { lines } = summarize(manifest, files);
  assert.ok(lines.some(line => line.includes('`api-module-stands-alone`') && /\([1-9]\d* selected\)/.test(line)));
});

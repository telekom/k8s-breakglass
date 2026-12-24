// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { enrichTarget, plan, summarize } from './projections-pr-comment.mjs';

const head = 'a'.repeat(40);
const base = 'b'.repeat(40);
const bot = { login: 'github-actions[bot]' };
const comparison = `<!-- projections:pull-request-comparison -->\n<!-- projections:compared head=${head} base=${base} -->\n![diff](image.png)`;
const legacy = '<!-- projections:sticky-comment -->';
const repo = { full_name: 'org/project' };
const pushTrigger = { event: 'push', workflow_id: 7, repository: repo, head_repository: repo, head_branch: 'main', conclusion: 'success' };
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
      if (route === '/git/ref/heads/main') return { object: { sha: pull.base.sha } };
      if (route === `/commits/${'c'.repeat(40)}`) return { parents: [{ sha: base }, { sha: head }] };
      if (route === '/actions/runs/42') return run;
      writes.push([options.method, route, options.body && JSON.parse(options.body).body]);
    },
    async download() {
      return execFileSync('zip', ['-q', '-r', '-', 'projections.artifact.json', 'verifications'], { cwd: dir });
    },
  };
  function save(enforcement = 'pass', number = 5, attempt = 1) {
    const path = 'verifications/deps.json';
    const data = JSON.stringify({ format: 'projections.verification', projection: 'deps', enforcement,
      results: [{ rule: 'api-only', enforcement, selected: 90, error: '@team <untrusted>' }] });
    writeFileSync(join(dir, path), data);
    const sha256 = createHash('sha256').update(data).digest('hex');
    writeFileSync(join(dir, 'projections.artifact.json'), JSON.stringify({
      format: 'projections.artifact', version: 1, repository: { owner: 'org', name: 'project' },
      run: { id: 42, attempt }, subject: { kind: 'pull-request', number, head, base: 'e'.repeat(40), revision: 'c'.repeat(40) },
      projections: [{ id: 'deps', verification: { enforcement, path, sha256 } }],
    }));
  }
  save();
  async function execute(trigger = run) {
    for (const target of await plan(client, trigger, 99)) {
      await enrichTarget(client, trigger, target, 'https://github.com');
    }
  }
  return { client, dir, pull, comments, writes, save, execute };
}

test('base push enriches only the compared fork PR and preserves upstream images and state on retries', async t => {
  const { comments, writes, execute, pull } = fixture(t);
  pull.base.sha = 'd'.repeat(40);
  comments.push({ user: bot, body: comparison, id: 1 }, { user: bot, body: legacy, id: 2 }, { user: { login: 'other' }, body: legacy, id: 3 });
  await execute(pushTrigger);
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

test('warn without a diff survives main advancing and recovery removes the fallback', async t => {
  const { comments, writes, save, execute, pull } = fixture(t);
  pull.base.sha = 'd'.repeat(40);
  save('warn');
  await execute();
  assert.deepEqual(writes[0].slice(0, 2), ['POST', '/issues/5/comments']);
  assert.match(writes[0][2], /merge `cccccccc`/);
  comments.push({ user: bot, id: 4, body: writes[0][2] });
  await execute();
  save();
  await execute();
  assert.deepEqual(writes[1].slice(0, 2), ['DELETE', '/issues/comments/4']);
  assert.equal(writes.length, 2);
});

test('older sticky comparison does not suppress fallback on warn or fail and is never overwritten', async t => {
  const { comments, writes, save, execute } = fixture(t);
  const previousHead = 'f'.repeat(40);
  const olderComparison = comparison.replace(head, previousHead);
  comments.push({ user: bot, body: olderComparison, id: 1 });
  save('warn');
  await execute();
  assert.deepEqual(writes.map(w => w.slice(0, 2)), [['POST', '/issues/5/comments']]);
  assert.match(writes[0][2], /<!-- projections:structural-rules-only -->/);
  assert.match(writes[0][2], new RegExp(`Projections for \`${head.slice(0, 8)}\``));
  assert.match(writes[0][2], /`api-only`: \*\*warn\*\* \(90 selected\)/);
  comments.push({ user: bot, id: 4, body: writes[0][2] });
  await execute();
  assert.equal(writes.length, 1);
  save('fail');
  await execute();
  assert.deepEqual(writes[1].slice(0, 2), ['PATCH', '/issues/comments/4']);
  assert.match(writes[1][2], /`api-only`: \*\*fail\*\* \(90 selected\)/);
  comments[1].body = writes[1][2];
  save('pass');
  await execute();
  assert.deepEqual(writes[2].slice(0, 2), ['DELETE', '/issues/comments/4']);
  assert.equal(writes.length, 3);
  assert.equal(comments[0].body, olderComparison);
});

test('live PR head recheck suppresses writes when the PR moves on before fallback', async t => {
  const { client, comments, writes, save, execute, pull } = fixture(t);
  const newerHead = '9'.repeat(40);
  comments.push({ user: bot, body: comparison.replace(head, newerHead), id: 1 });
  save('fail');
  const request = client.request;
  let pullReads = 0;
  client.request = async (route, options) => {
    if (route === '/pulls/5') {
      pullReads++;
      if (pullReads === 2) return { ...pull, head: { ...pull.head, sha: newerHead } };
    }
    return request(route, options);
  };
  await execute();
  assert.equal(pullReads, 2);
  assert.deepEqual(writes, []);
});

test('plan fans out per compared PR for main pushes and enrichTarget binds writes to the planned PR', async t => {
  const { client, comments, writes, execute } = fixture(t);
  const sameRepoRun = {
    repository: repo, head_repository: repo, head_branch: 'fix',
    id: 43, run_attempt: 1, workflow_id: 7, event: 'pull_request', head_sha: 'd'.repeat(40), pull_requests: [{ number: 8 }],
  };
  const otherWorkflowRun = { ...sameRepoRun, id: 44, workflow_id: 99, pull_requests: [{ number: 9 }] };
  const list = client.list;
  const request = client.request;
  client.list = async (route, options) => {
    if (route === '/actions/runs/99/artifacts') {
      return [
        { name: 'projections-comparison-43' },
        { name: 'projections-comparison-42' },
        { name: 'projections-comparison-42-html' },
        { name: 'projections-comparison-41', expired: true },
        { name: 'projections-comparison-44' },
      ];
    }
    return list(route, options);
  };
  client.request = async (route, options) => {
    if (route === '/actions/runs/43') return sameRepoRun;
    if (route === '/actions/runs/44') return otherWorkflowRun;
    return request(route, options);
  };
  assert.deepEqual(await plan(client, pushTrigger, 99), [{ run: 42, number: 5 }, { run: 43, number: 8 }]);
  assert.deepEqual(await plan(client, run, 99), [{ run: 42, number: 5 }]);
  assert.deepEqual(await plan(client, { ...pushTrigger, head_branch: 'release' }, 99), []);
  assert.deepEqual(await plan(client, { ...pushTrigger, conclusion: 'cancelled' }, 99), []);
  comments.push({ user: bot, body: comparison, id: 1 });
  await enrichTarget(client, pushTrigger, { run: 42, number: 8 }, 'https://github.com');
  await enrichTarget(client, run, { run: 43, number: 5 }, 'https://github.com');
  assert.deepEqual(writes, []);
  await enrichTarget(client, pushTrigger, { run: 42, number: 5 }, 'https://github.com');
  assert.deepEqual(writes.map(w => w.slice(0, 2)), [['PATCH', '/issues/comments/1']]);
  await execute({ ...pushTrigger, head_branch: 'other' });
  assert.equal(writes.length, 1);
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

test('link only the successful same-repository preview for the exact published extraction', async t => {
  const { client, dir, pull, comments, writes, execute } = fixture(t);
  comments.push({ user: bot, body: comparison, id: 1 });
  const download = client.download;
  let published;
  let live;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.match(url, /^https:\/\/org\.github\.io\/project\/pr\/5\/projections\.artifact\.json\?run=42-/);
    assert.equal(new Headers(options.headers).has('authorization'), false);
    return live ? new Response(live) : new Response('', { status: 404 });
  });
  client.download = async route => {
    if (route.startsWith('/actions/')) return download();
    assert.equal(route, '/contents/pr/5/projections.artifact.json?ref=gh-pages');
    if (!published) throw Object.assign(new Error('missing preview'), { status: 404 });
    return published;
  };
  const internal = { ...run, conclusion: 'success', head_repository: repo };
  pull.head.repo = repo;
  await execute(internal);
  published = Buffer.from('{}');
  await execute(internal);
  published = readFileSync(join(dir, 'projections.artifact.json'));
  await execute({ ...internal, conclusion: 'failure' });
  pull.head.repo = run.head_repository;
  await execute({ ...run, conclusion: 'success' });
  pull.head.repo = repo;
  await execute(internal);
  live = Buffer.from('{}');
  await execute(internal);
  assert.equal(writes.length, 6);
  for (const [, , body] of writes) assert.doesNotMatch(body, /github\.io/);
  live = published;
  await execute({ ...internal, run_attempt: 2 });
  assert.ok(writes.at(-1)[2].includes('[All projections, diffs and JSON](https://org.github.io/project/pr/5/)'));
  assert.match(writes.at(-1)[2], /`api-only`: \*\*pass\*\*/);
  comments[0].body = comparison.replace(base, 'missing');
  pull.base.sha = 'd'.repeat(40);
  await execute(internal);
  assert.equal(writes.length, 8);
  assert.ok(writes.at(-1)[2].startsWith(comments[0].body));
  assert.match(writes.at(-1)[2], /github\.io/);
  live = undefined;
  await execute(internal);
  assert.equal(writes.length, 9);
  assert.match(writes.at(-1)[2], /`api-only`: \*\*pass\*\*/);
  assert.doesNotMatch(writes.at(-1)[2], /github\.io/);
});

test('do not reuse future or invalid extractions, or stale ones in failed reruns', async t => {
  const { save, comments, writes, execute } = fixture(t);
  comments.push({ user: bot, body: comparison, id: 1 });
  await execute({ ...run, run_attempt: 2, conclusion: 'failure' });
  for (const attempt of [0, -1, 1.5, '1', 3]) {
    save('pass', 5, attempt);
    await execute({ ...run, run_attempt: 2, conclusion: 'success' });
  }
  assert.deepEqual(writes, []);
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

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { compare, report, publish } = require('./cluster-scale.cjs');

function trials(...peaks) {
  return peaks.map(peak => [0, 100, 200, 300].map(clusters => ({
    clusters, peakKiB: peak * 1024, heapBytes: 20 * 1024 ** 2,
    allocated: (clusters + 1) * 1024 ** 2, cpuUsec: 10000 * (clusters + 1),
    secretGETs: 0, lookupUsec: clusters * 1000,
    afterSARKiB: peak * 1024, afterSARHeapBytes: 30 * 1024 ** 2,
    authorization: clusters === 300 ? Object.fromEntries(['allow', 'deny', 'cold', 'keycloak', 'parallel', 'fleet', 'repeat', 'burst', 'absent', 'rbac', 'policy', 'selector', 'policyAudit', 'selectorAudit', 'mixed', 'mixedDefault'].map(name => {
      const mixed = name === 'mixed' || name === 'mixedDefault';
      const audited = name.endsWith('Audit');
      const fleet = mixed || audited || ['fleet', 'repeat', 'absent', 'rbac', 'policy', 'selector'].includes(name);
      return [name, { requests: mixed ? clusters * 11 : fleet ? clusters : name === 'burst' ? 1800 : 100,
        workers: mixed ? 32 : fleet || name === 'burst' ? 16 : name === 'parallel' ? 4 : 1,
        wallUsec: 1000000, p50Usec: 1000, p95Usec: 2000, secretGETs: 0, sessionLists: 0,
        namespaceGETs: (audited || name === 'policy' || name === 'selector') ? clusters * 2 : 0, auditEvents: audited ? clusters : 0,
        first256Usec: fleet ? 256000 : 0, first256P50Usec: fleet ? 1000 : 0, first256P95Usec: fleet ? 2000 : 0,
        cpuUsec: 500000, allocated: clusters * 32 * 1024 }];
    })) : undefined,
  })));
}

const base = trials(100, 100, 100);
test('compare high-cardinality traffic and the post-authorization peak only for complete runs', () => {
  const head = trials(100, 100, 100);
  for (const trial of head) {
    trial[3].authorization.mixed.wallUsec *= 2;
    trial[3].authorization.mixedDefault.wallUsec /= 2;
    trial[3].afterSARKiB *= 2;
    trial[3].afterSARHeapBytes *= 2;
  }
  const result = compare(base, head);
  assert.match(result.comment, /Mixed users and service accounts \(200 QPS\).*3300\.00 \| 1650\.00/);
  assert.match(result.comment, /Mixed users and service accounts \(default hub reads\).*3300\.00 \| 6600\.00/);
  assert.match(result.comment, /Peak RSS through authorization and overload .*100\.00 \| 200\.00/);
  assert.match(result.comment, /Live heap after authorization and overload .*30\.00 \| 60\.00/);
  delete head[0][3].afterSARHeapBytes;
  assert.throws(() => compare(base, head), /Invalid authorization heap/);
  head[0][3].afterSARHeapBytes = head[1][3].afterSARHeapBytes;
  head[0][3].authorization.mixed.requests--;
  assert.throws(() => compare(base, head), /Invalid authorization sample/);
  head[0][3].authorization.mixed.requests++;
  delete head[0][3].authorization.mixedDefault;
  assert.throws(() => compare(base, head), /Invalid authorization sample/);
  head[0][3].afterSARKiB = 1;
  assert.throws(() => compare(base, head), /Invalid authorization RSS/);
});
test('report denial burst throughput and live session traffic without accepting incomplete batches', () => {
  const head = trials(100, 100, 100);
  for (const samples of head) {
    samples[3].authorization.burst.wallUsec = 500000;
    samples[3].authorization.absent.sessionLists = 300;
    samples[3].authorization.selector.allocated *= 0.75;
    samples[3].authorization.rbac.cpuUsec = 250000;
  }
  const result = compare(base, head);
  assert.match(result.body, /No-session deny burst .*throughput .*1800\.00 \| 3600\.00 \| \*\*\+100\.0%\*\*/);
  assert.match(result.body, /Fleet no-session deny .*session LISTs .* \*\*\+300\*\*/);
  assert.match(result.body, /Fleet label selector deny .*allocated .*32\.00 \| 24\.00 \| \*\*-25\.0%\*\*/);
  assert.match(result.body, /Fleet session RBAC deny .*CPU .* \*\*-50\.0%\*\*/);
  head[1][3].authorization.policy.sessionLists = -1;
  assert.throws(() => compare(base, head), /Invalid authorization sample/);
});
test('separate audit modes and reject missing namespace observations or incomplete log delivery', () => {
  const head = trials(100, 100, 100);
  for (const samples of head) {
    samples[3].authorization.policy.namespaceGETs = 0;
    samples[3].authorization.policyAudit.namespaceGETs = 300;
    samples[3].authorization.selectorAudit.p95Usec = 3000;
  }
  const result = compare(base, head);
  assert.match(result.comment, /namespace policy deny \(audit disabled\).*Namespace GETs .*600 \| 0 \| \*\*-100\.0%\*\*/);
  assert.match(result.comment, /namespace policy deny \(audit enabled\).*Namespace GETs .*600 \| 300 \| \*\*-50\.0%\*\*/);
  assert.match(result.comment, /label selector deny \(audit enabled\).*p95 .*2\.00 \| 3\.00/);
  assert.doesNotMatch(result.comment, /label selector deny \(audit disabled\)/);
  for (const [name, patch] of [
    ['selector', { namespaceGETs: 0 }], ['policy', { namespaceGETs: undefined }],
    ['policy', { auditEvents: 1 }], ['policyAudit', { auditEvents: 299 }],
    ['selectorAudit', { namespaceGETs: '600' }],
  ]) {
    const invalid = structuredClone(head);
    Object.assign(invalid[1][3].authorization[name], patch);
    assert.throws(() => compare(base, invalid), /Invalid authorization sample/);
  }
});
test('compare matched SAR latency and GETs independently of manager metrics', () => {
  const head = trials(100, 100, 100);
  for (const trial of head) trial[3].authorization.parallel.p95Usec = 2499;
  assert.equal(compare(base, head).significant, false);
  head[0][3].authorization.parallel.p95Usec = 2500;
  head[1][3].authorization.parallel.p95Usec = 9000;
  const result = compare(base, head);
  assert.equal(result.significant, true);
  assert.match(result.body, /Keycloak allow \(4 in flight\) p95 \(ms\) \| 2\.00 \| 2\.50 \| \*\*\+25\.0%\*\*/);
  for (const trial of head) trial[3].authorization.cold.secretGETs = 100;
  assert.match(compare(base, head).body, /Cold allow .*Secret GETs .* \*\*\+100\*\*/);
});
test('report fleet throughput only for the same request count and concurrency', () => {
  const head = trials(100, 100, 100);
  for (const trial of head) trial[3].authorization.repeat.wallUsec *= 2;
  const result = compare(base, head);
  assert.equal(result.significant, true);
  assert.match(result.body, /Fleet allow, repeat .*throughput .*300\.00 \| 150\.00 \| \*\*-50\.0%\*\*/);
  head[1][3].authorization.fleet.requests = 100;
  assert.throws(() => compare(base, head), /Invalid authorization sample/);
});
test('distinguish initial fleet throughput from a batch waiting on client throttling', () => {
  const head = trials(100, 100, 100);
  for (const samples of head) {
    samples[3].authorization.policy.first256Usec /= 2;
    samples[3].authorization.policy.first256P95Usec = 1500;
  }
  const result = compare(base, head);
  assert.match(result.comment, /Fleet namespace policy deny .*first 256 .*1000\.00 \| 2000\.00 \| \*\*\+100\.0%\*\*/);
  assert.match(result.comment, /Fleet namespace policy deny .*first 256 p95 .*2\.00 \| 1\.50 \| \*\*-25\.0%\*\*/);
  assert.doesNotMatch(result.comment, /Fleet namespace policy deny .*throughput/);
  head[0][3].authorization.policy.first256Usec = 1000001;
  assert.throws(() => compare(base, head), /Invalid authorization sample/);
});
test('apply both throughput thresholds before rounding reciprocal durations', () => {
  const elapsed = usec => {
    const runs = trials(100, 100, 100);
    for (const trial of runs) trial[3].authorization.allow.wallUsec = usec;
    return runs;
  };
  assert.equal(compare(elapsed(850000), elapsed(1000000)).significant, true);
  assert.equal(compare(elapsed(1149999), elapsed(1000000)).significant, false);
  assert.equal(compare(elapsed(2000000), elapsed(2500000)).significant, true);
  assert.equal(compare(elapsed(2000000), elapsed(2499999)).significant, false);
});
test('reject missing, malformed and unmatched authorization trials', () => {
  for (const patch of [{ workers: 4 }, { requests: 99 }, { p50Usec: 2001 }, { p95Usec: 'bad' }, { secretGETs: -1 }]) {
    const head = trials(100, 100, 100);
    Object.assign(head[1][3].authorization.allow, patch);
    assert.throws(() => compare(base, head), /Invalid authorization sample/);
  }
  const head = trials(100, 100, 100);
  delete head[0][3].authorization.deny;
  assert.throws(() => compare(base, head), /Invalid authorization sample/);
});
test('ignore a single outlier, small relative drift and small absolute changes', () => {
  assert.equal(compare(base, trials(110, 110, 300)).significant, false);
  assert.equal(compare(trials(20, 20, 20), trials(25, 25, 25)).significant, false);
});
test('flag both regressions and improvements at the boundary', () => {
  for (const peak of [85, 115]) {
    const result = compare(base, trials(100, peak, peak));
    assert.equal(result.significant, true);
    assert.match(result.body, /\*\*[+-]15\.0%\*\*/);
  }
});
test('compare CPU microseconds before rounding or converting to seconds', () => {
  const cpu = usec => trials(100, 100, 100).map(samples =>
    samples.map(s => ({ ...s, cpuUsec: 10000 + Math.floor(usec * s.clusters / 300) })));
  const baseline = cpu(2400000);
  assert.match(compare(baseline, cpu(2040000)).body, /\*\*-15\.0%\*\*/);
  assert.equal(compare(baseline, cpu(2040001)).significant, false);
  assert.equal(compare(cpu(1250000), cpu(1500000)).significant, true);
  assert.equal(compare(cpu(1250000), cpu(1499999)).significant, false);
});
test('subtract startup CPU and flag workload drift', () => {
  const head = trials(100, 100, 100);
  for (const samples of head) {
    for (const s of samples) s.cpuUsec += 2000000;
  }
  assert.equal(compare(base, head).significant, false);
  for (const samples of head) samples[3].cpuUsec += 600000;
  assert.match(compare(base, head).body, /\*\*\+20\.0%\*\*/);
});
test('reject partial, incomparable and non-numeric artifact data', () => {
  assert.throws(() => compare(base, base.slice(1)));
  const head = trials(100, 100, 100);
  head[0][2].clusters = 199;
  assert.throws(() => compare(base, head));
  head[0][2].clusters = 200;
  head[1][3].heapBytes = '@someone';
  assert.throws(() => compare(base, head));
});

test('report direct reads from a cached baseline and slower lookups without dividing by zero', () => {
  const head = trials(100, 100, 100);
  for (const samples of head) {
    for (const s of samples) s.secretGETs = s.clusters;
  }
  const result = compare(base, head);
  assert.equal(result.significant, true);
  assert.match(result.body, /Secret GETs \(requests\) \| 0 \| 300 \| \*\*\+300\*\*/);
  assert.match(compare(head, base).body, /\*\*-100\.0%\*\*/);
  for (const samples of head) samples[3].lookupUsec += 300000;
  assert.match(compare(base, head).body, /Lookup wall time \(s\) \| 0\.30 \| 0\.60 \| \*\*\+100\.0%\*\*/);
  head[0][3].secretGETs = 1;
  assert.throws(() => compare(base, head), /Counter decreased/);
});

test('a changed workload cannot hide a broken baseline', { skip: process.platform !== 'linux' }, t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cluster-build-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const pkg = path.join(dir, 'baseline/pkg/reconciler');
  fs.mkdirSync(pkg, { recursive: true });
  fs.mkdirSync(path.join(dir, 'pkg/reconciler'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'profiles'));
  fs.writeFileSync(path.join(dir, 'baseline/go.mod'), 'module example.org/base\ngo 1.23\n');
  fs.writeFileSync(path.join(dir, 'pkg/reconciler/cluster_scale_linux_test.go'), 'package reconciler\nvar _ = HeadOnlyAPI\n');
  const build = () => spawnSync('bash', [path.join(__dirname, 'cluster-scale-build.sh')], {
    cwd: dir, encoding: 'utf8', env: { ...process.env, RUNNER_TEMP: dir, GITHUB_STEP_SUMMARY: path.join(dir, 'summary') },
  });
  const original = path.join(pkg, 'reconciler_test.go');
  fs.writeFileSync(original, 'package reconciler\nvar _ = BrokenBaseline\n');
  const broken = build();
  assert.match(broken.stderr, /undefined: BrokenBaseline/);
  assert.notEqual(broken.status, 0);
  assert.equal(fs.existsSync(path.join(dir, 'profiles/base-incompatible')), false);

  fs.writeFileSync(original, 'package reconciler\n');
  const incompatible = build();
  assert.equal(incompatible.status, 0, incompatible.stderr);
  assert.match(incompatible.stdout, /undefined: HeadOnlyAPI/);
  assert.equal(report(path.join(dir, 'profiles')), null);
});

test('only an explicit incompatible baseline skips reporting without clearing a previous result', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cluster-scale-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  fs.writeFileSync(path.join(dir, 'base-sha'), 'a'.repeat(40) + '\n');
  assert.throws(() => report(dir), /ENOENT/);
  fs.writeFileSync(path.join(dir, 'base-incompatible'), 'head only\n');
  await publish({ paginate: () => assert.fail('unexpected PR lookup') }, { payload: {} }, report(dir));
});

test('read full audit trials but reject oversized sample files even when valid JSON', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cluster-scale-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  fs.writeFileSync(path.join(dir, 'base-sha'), 'a'.repeat(40) + '\n');
  for (const rev of ['base', 'head']) {
    for (const [i, trial] of base.entries()) {
      const folder = path.join(dir, rev, String(i + 1));
      fs.mkdirSync(folder, { recursive: true });
      fs.writeFileSync(path.join(folder, 'samples.json'), JSON.stringify(trial));
    }
  }
  assert.match(report(dir).body, /label selector deny \(audit enabled\)/);
  fs.appendFileSync(path.join(dir, 'head', '3', 'samples.json'), ' '.repeat(8192));
  assert.throws(() => report(dir), /Oversized sample/);
});

test('post only for the current PR, update the bot comment and clear it after recovery', async () => {
  const head = { sha: 'abc', ref: 'feature', repo: { id: 2 } };
  const baseSha = 'a'.repeat(40);
  const pr = { state: 'open', head, base: { ref: 'main', sha: 'b'.repeat(40), repo: { id: 1 } }, number: 5 };
  const run = { head_sha: head.sha, head_branch: head.ref, head_repository: head.repo, html_url: 'https://example.org/run' };
  const context = { repo: { owner: 'org', repo: 'repo' }, payload: { workflow_run: run, repository: pr.base.repo } };
  const comments = [{ id: 1, user: { login: 'human' }, body: '<!-- cluster-scale -->' }];
  const calls = [];
  const issues = {
    listComments: () => comments,
    createComment: args => calls.push(['create', args.issue_number, args.body]),
    updateComment: args => calls.push(['update', args.comment_id, args.body]),
    deleteComment: args => calls.push(['delete', args.comment_id]),
  };
  const repos = { listPullRequestsAssociatedWithCommit: () => [pr, { ...pr, number: 6, head: { ...head, sha: 'new' } }] };
  const git = { getRef: ({ ref }) => {
    assert.equal(ref, 'heads/main');
    return { data: { object: { sha: baseSha } } };
  } };
  const github = { rest: { issues, repos, git }, paginate: fn => fn() };
  const quiet = { ...compare(base, base), baseSha };
  const changed = { ...compare(base, trials(140, 130, 120)), baseSha };
  await publish(github, context, { ...changed, baseSha: 'b'.repeat(40) });
  await publish(github, context, quiet);
  await publish(github, context, changed);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].slice(0, 2), ['create', 5]);
  assert.match(calls[0][2], /\+30\.0%/);
  assert.doesNotMatch(calls[0][2], /Live heap|Warm allow/);
  assert.ok(calls[0][2].includes(`Base \`${baseSha}\` vs. its test merge with PR head \`${head.sha}\``));
  comments.push({ id: 2, user: { login: 'github-actions[bot]' }, body: calls[0][2] });
  await publish(github, context, { ...quiet, baseSha: 'b'.repeat(40) });
  assert.equal(calls.length, 1, 'a stale baseline cannot clear the current report');
  await publish(github, context, changed);
  await publish(github, context, quiet);
  assert.deepEqual(calls.slice(1).map(call => call.slice(0, 2)), [['update', 2], ['delete', 2]]);
});

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

const fs = require('node:fs');
const path = require('node:path');

const MiB = 1024 ** 2;
const metrics = [
  ['peakKiB', 'Peak RSS', 1024, 'MiB', 8],
  ['heapBytes', 'Live heap', MiB, 'MiB', 8],
  ['allocated', 'Allocated', MiB, 'MiB', 32],
  ['cpuUsec', 'CPU', 1e6, 's', 0.25],
  ['lookupUsec', 'Lookup wall time', 1e6, 's', 0.25],
  ['secretGETs', 'Lookup Secret GETs', 1, 'requests', 50],
];
const scenarios = [
  ['allow', 'Warm allow', 1, 100],
  ['deny', 'No-session deny', 1, 100],
  ['cold', 'Cold allow', 1, 100],
  ['keycloak', 'Keycloak allow', 1, 100],
  ['parallel', 'Keycloak allow', 4, 100],
  ['fleet', 'Fleet allow, first pass', 16],
  ['repeat', 'Fleet allow, repeat', 16],
  ['burst', 'No-session deny burst', 16, 1800],
  ['absent', 'Fleet no-session deny', 16],
  ['rbac', 'Fleet session RBAC deny', 16],
  ['policy', 'Fleet namespace policy deny (audit disabled)', 16],
  ['selector', 'Fleet label selector deny (audit disabled)', 16],
  ['policyAudit', 'Fleet namespace policy deny (audit enabled)', 16],
  ['selectorAudit', 'Fleet label selector deny (audit enabled)', 16],
  ['mixed', 'Mixed users and service accounts (200 QPS)', 32],
  ['mixedDefault', 'Mixed users and service accounts (default hub reads)', 32],
];

// The privileged reporter must never interpolate PR-supplied strings.
function compare(base, head) {
  const size = base[0][1].clusters;
  if (!Number.isInteger(size) || size < 1 || size > 500) throw Error('Invalid wave size');
  for (const runs of [base, head]) {
    if (!Array.isArray(runs) || runs.length !== 3) throw Error('Expected three trials');
    for (const samples of runs) {
      if (!Array.isArray(samples) || samples.length !== 4) throw Error('Incomplete trial');
      samples.forEach((sample, wave) => {
        if (sample.clusters !== size * wave) throw Error('Mismatched workloads');
        for (const [key] of metrics) {
          const min = key === 'secretGETs' || (key === 'lookupUsec' && wave === 0) ? 0 : 1;
          if (!Number.isSafeInteger(sample[key]) || sample[key] < min) throw Error('Invalid sample');
          if (wave && key !== 'heapBytes' && sample[key] < samples[wave - 1][key]) throw Error('Counter decreased');
        }
      });
    }
  }
  const lines = [
    `### Cluster scale: 3 × ${size} clusters`,
    '',
    '| Resource | Base | Head | Change |',
    '| --- | ---: | ---: | ---: |',
  ];
  const deviations = [];
  function row(label, divisor, unit, floor, value, requests = 0) {
    const median = runs => runs.map(value).sort((a, b) => a - b)[1];
    const a = median(base);
    const b = median(head);
    if (unit !== 'requests' && (a <= 0 || b <= 0)) throw Error('Invalid measurement');
    // With equal counts, median throughput is count / median elapsed time.
    // Compare |N/a - N/b| against the floor and |a-b|/b against 15%.
    const diff = BigInt(Math.abs(b - a));
    const flag = requests
      ? diff * BigInt(requests * 1e6) >= BigInt(floor) * BigInt(a) * BigInt(b) && diff * 100n >= BigInt(b) * 15n
      : diff >= BigInt(floor * divisor) && diff * 100n >= BigInt(a) * 15n;
    const before = requests ? requests * 1e6 / a : a;
    const after = requests ? requests * 1e6 / b : b;
    const delta = after - before;
    const change = before === 0 ? (after ? `+${after}` : '0') : `${delta > 0 ? '+' : ''}${(100 * delta / before).toFixed(1)}%`;
    const places = unit === 'requests' ? 0 : 2;
    const line = `| ${label} (${unit}) | ${(before / divisor).toFixed(places)} | ${(after / divisor).toFixed(places)} | ${flag ? `**${change}**` : change} |`;
    lines.push(line);
    if (flag) deviations.push(line);
  }
  for (const [key, label, divisor, unit, floor] of metrics) {
    row(label, divisor, unit, floor, samples => {
      const start = ['allocated', 'cpuUsec'].includes(key) ? samples[0][key] : 0;
      return samples[3][key] - start;
    });
  }
  row('Peak RSS through authorization and overload', 1024, 'MiB', 8, samples => {
    const { afterSARKiB, peakKiB } = samples[3];
    if (!Number.isSafeInteger(afterSARKiB) || afterSARKiB < peakKiB) throw Error('Invalid authorization RSS');
    return afterSARKiB;
  });
  row('Live heap after authorization and overload', MiB, 'MiB', 8, samples => {
    const { afterSARHeapBytes } = samples[3];
    if (!Number.isSafeInteger(afterSARHeapBytes) || afterSARHeapBytes <= 0) throw Error('Invalid authorization heap');
    return afterSARHeapBytes;
  });
  const active = Math.min(400, size * 3);
  lines.push('', `Manager process only; ${size * 6} serial lookups, not full pod usage.`,
    '', `### Authorization webhook (${size * 3} per fleet pass, 1,800 per burst, ${active * 11} per mixed pass, 100 per other scenario)`,
    '', `Mixed: ${active} active clusters, ${active * 5} users, ${active * 5} service accounts, ${active} cross-cluster denials.`,
    '', '| SAR handler | Base | Head | Change |', '| --- | ---: | ---: | ---: |');
  for (const [name, label, concurrency, fixedCount] of scenarios) {
    const requests = name === 'mixed' || name === 'mixedDefault' ? active * 11 : fixedCount ?? size * 3;
    const initialBurst = !fixedCount && requests >= 256;
    const audited = name.endsWith('Audit');
    const workers = Math.min(concurrency, requests);
    const sample = samples => samples[3].authorization?.[name];
    for (const trial of [...base, ...head]) {
      const s = sample(trial);
      if (s?.requests !== requests || s.workers !== workers ||
          !Number.isSafeInteger(s.p50Usec) || s.p50Usec <= 0 ||
          !Number.isSafeInteger(s.p95Usec) || s.p95Usec < s.p50Usec ||
          !Number.isSafeInteger(s.wallUsec) || s.wallUsec < s.p95Usec ||
          !Number.isSafeInteger(s.first256Usec) || s.first256Usec > s.wallUsec ||
          (initialBurst ? s.first256Usec <= 0 : s.first256Usec !== 0) ||
          !Number.isSafeInteger(s.first256P50Usec) || !Number.isSafeInteger(s.first256P95Usec) ||
          (initialBurst ? s.first256P50Usec <= 0 : s.first256P50Usec !== 0) ||
          s.first256P95Usec < s.first256P50Usec || s.first256P95Usec > s.first256Usec ||
          !Number.isSafeInteger(s.allocated) || s.allocated <= 0 ||
          !Number.isSafeInteger(s.cpuUsec) || s.cpuUsec <= 0 ||
          !Number.isSafeInteger(s.secretGETs) || s.secretGETs < 0 ||
          !Number.isSafeInteger(s.namespaceGETs) || s.namespaceGETs < (audited || name === 'selector' ? requests : 0) ||
          s.auditEvents !== (audited ? requests : 0) ||
          !Number.isSafeInteger(s.sessionLists) || s.sessionLists < 0) throw Error('Invalid authorization sample');
    }
    const prefix = `${label} (${workers} in flight)`;
    row(`${prefix} p50`, 1000, 'ms', 0.5, trial => sample(trial).p50Usec);
    row(`${prefix} p95`, 1000, 'ms', 0.5, trial => sample(trial).p95Usec);
    row(`${prefix} throughput`, 1, 'req/s', 10, trial => sample(trial).wallUsec, requests);
    if (initialBurst) {
      row(`${prefix} first 256`, 1, 'req/s', 10, trial => sample(trial).first256Usec, 256);
      row(`${prefix} first 256 p50`, 1000, 'ms', 0.5, trial => sample(trial).first256P50Usec);
      row(`${prefix} first 256 p95`, 1000, 'ms', 0.5, trial => sample(trial).first256P95Usec);
    }
    row(`${prefix} allocated`, 1024 * requests, 'KiB/req', 8, trial => sample(trial).allocated);
    row(`${prefix} CPU`, 1e6, 's', 0.25, trial => sample(trial).cpuUsec);
    row(`${prefix} Secret GETs`, 1, 'requests', 50, trial => sample(trial).secretGETs);
    row(`${prefix} Namespace GETs`, 1, 'requests', 50, trial => sample(trial).namespaceGETs);
    row(`${prefix} session LISTs`, 1, 'requests', 50, trial => sample(trial).sessionLists);
  }
  lines.push('', 'Median of three trials. Bold: ≥15% and ≥8 MiB RSS/heap, ≥32 MiB manager or ≥8 KiB/req SAR allocations, ≥0.25 s CPU/wall time, ≥0.5 ms SAR latency, ≥10 req/s or ≥50 GETs or LISTs (absolute only from zero). In-process HTTP handler, loopback Kubernetes RBAC, warm Keycloak membership. Audit service attached throughout; enabled passes verify one label-filtered local log write per denial, without timing the final queue drain.');
  const comment = [`### Cluster scale deviations: 3 × ${size} clusters`, '',
    '| Metric | Base | Head | Change |', '| --- | ---: | ---: | ---: |', ...deviations, '', lines.at(-1), '',
    `Mixed: ${active} active clusters, ${active * 5} users and ${active * 5} service accounts. Only the default hub reads pass removes the fixture's 200 QPS / 400 burst limiter for live reads. Faster early decisions can increase full-pass queueing; compare the first 256 completions separately.`];
  return { significant: deviations.length > 0, body: lines.join('\n'), comment: comment.join('\n') };
}

function report(dir) {
  if (fs.existsSync(path.join(dir, 'base-incompatible'))) return null;
  const revision = path.join(dir, 'base-sha');
  if (fs.statSync(revision).size !== 41) throw Error('Invalid base revision');
  const baseSha = fs.readFileSync(revision, 'utf8').trim();
  if (!/^[0-9a-f]{40}$/.test(baseSha)) throw Error('Invalid base revision');
  const trials = rev => [1, 2, 3].map(n => {
    const file = path.join(dir, rev, String(n), 'samples.json');
    if (fs.statSync(file).size > 8192) throw Error('Oversized sample');
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  });
  return { ...compare(trials('base'), trials('head')), baseSha };
}

async function publish(github, context, result) {
  if (result === null) return;
  const run = context.payload.workflow_run;
  const marker = '<!-- cluster-scale -->';
  // The PR payload can still name an older base than the test merge.
  const { data: main } = await github.rest.git.getRef({ ...context.repo, ref: 'heads/main' });
  if (main.object.sha !== result.baseSha) return;
  const prs = await github.paginate(github.rest.repos.listPullRequestsAssociatedWithCommit, {
    ...context.repo, commit_sha: run.head_sha,
  });
  for (const pr of prs) {
    if (pr.state !== 'open' || pr.head.sha !== run.head_sha ||
        pr.head.repo?.id !== run.head_repository.id || pr.head.ref !== run.head_branch ||
        pr.base.repo.id !== context.payload.repository.id || pr.base.ref !== 'main') continue;
    const issue = { ...context.repo, issue_number: pr.number };
    const comments = await github.paginate(github.rest.issues.listComments, issue);
    const old = comments.find(c => c.user.login === 'github-actions[bot]' && c.body?.startsWith(marker));
    if (!result.significant) {
      if (old) await github.rest.issues.deleteComment({ ...context.repo, comment_id: old.id });
      continue;
    }
    const body = `${marker}\n${result.comment}\n\n[Full comparison, profiles and CI logs](${run.html_url}) · Base \`${result.baseSha}\` vs. its test merge with PR head \`${run.head_sha}\``;
    if (old) await github.rest.issues.updateComment({ ...context.repo, comment_id: old.id, body });
    else await github.rest.issues.createComment({ ...issue, body });
  }
}

module.exports = { compare, report, publish };
if (require.main === module) {
  const result = report(process.argv[2]);
  if (result) console.log(result.body);
}

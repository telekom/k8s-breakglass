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
          if (!Number.isSafeInteger(sample[key]) || sample[key] <= 0) throw Error('Invalid sample');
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
  let significant = false;
  for (const [key, label, divisor, unit, floor] of metrics) {
    const median = runs => runs.map(samples => {
      const start = ['allocated', 'cpuUsec'].includes(key) ? samples[0][key] : 0;
      return (samples[3][key] - start) / divisor;
    }).sort((a, b) => a - b)[1];
    const before = median(base);
    const after = median(head);
    if (before <= 0 || after <= 0) throw Error('Invalid measurement');
    const delta = after - before;
    const flag = Math.abs(delta) >= floor && Math.abs(delta) >= before * 0.15;
    significant ||= flag;
    const change = `${delta > 0 ? '+' : ''}${(100 * delta / before).toFixed(1)}%`;
    lines.push(`| ${label} (${unit}) | ${before.toFixed(2)} | ${after.toFixed(2)} | ${flag ? `**${change}**` : change} |`);
  }
  lines.push('', 'Median of three trials. Bold: ≥15% and ≥8 MiB RSS/heap, ≥32 MiB allocated or ≥0.25 s CPU. Includes fixture creation, not full pod usage.');
  return { significant, body: lines.join('\n') };
}

function report(dir) {
  const trials = rev => [1, 2, 3].map(n => {
    const file = path.join(dir, rev, String(n), 'samples.json');
    if (fs.statSync(file).size > 4096) throw Error('Oversized sample');
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  });
  return compare(trials('base'), trials('head'));
}

module.exports = { compare, report };
if (require.main === module) console.log(report(process.argv[2]).body);

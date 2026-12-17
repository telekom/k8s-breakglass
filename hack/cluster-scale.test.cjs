// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { compare } = require('./cluster-scale.cjs');

function trials(...peaks) {
  return peaks.map(peak => [0, 100, 200, 300].map(clusters => ({
    clusters, peakKiB: peak * 1024, heapBytes: 20 * 1024 ** 2,
    allocated: (clusters + 1) * 1024 ** 2, cpuUsec: 10000 * (clusters + 1),
  })));
}

const base = trials(100, 100, 100);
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

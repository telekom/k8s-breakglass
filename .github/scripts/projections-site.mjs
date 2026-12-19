// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { place } from '../../.projections/packages/integrations/github-action/src/artifact.mjs';
import { artifactManifest, artifactPath, artifactProblems, eventSubject, projectionId, sha256, writerProfile } from '../../.projections/packages/integrations/github-action/src/lib.mjs';
import { manifestProblem, mergeParents, sameDefinition } from '../../.projections/packages/integrations/github-action/src/pull-request/lib.mjs';
import { unzip, writeFiles } from '../../.projections/packages/integrations/github-action/src/zip.mjs';

const limit = 32 * 1024 * 1024;

function archive(directory, maxBytes) {
  const names = readdirSync(directory);
  if (names.length !== 1) throw new Error('Expected exactly one Projections archive');
  const zip = join(directory, names[0]);
  if (statSync(zip).size > maxBytes) throw new Error('Oversized Projections archive');
  return new Map(unzip(readFileSync(zip), maxBytes));
}

export function readComparisons(directory) {
  // A comparison contains both extractions and the computed changes.
  return JSON.parse(archive(directory, 3 * limit).get('comparisons.json'));
}

function checkComparison(item, current, parent, revision) {
  const id = current.projection.id;
  const matches = (doc, sha) => doc?.format === 'projections.extraction' && doc.projection?.id === id &&
    doc.provenance?.revision?.kind === 'commit' && doc.provenance.revision.commit === sha && doc.provenance.revision.dirty === false;
  if (item?.status === 'head-only' && matches(item.extraction, revision) && item.extraction.digest === current.digest) return;
  const diff = item?.comparison;
  const count = item?.review?.reviewable;
  if (diff?.format !== 'projections.comparison' || !matches(diff.before, parent) || !matches(diff.after, revision) ||
      !sameDefinition(diff.before, diff.after) || (sameDefinition(current, diff.after) && diff.after.digest !== current.digest) ||
      !Array.isArray(diff.comparison?.changes) || !Number.isSafeInteger(count) || count < 0 || count > diff.comparison.changes.length ||
      item.status !== (count ? 'changed' : 'unchanged')) {
    throw new Error(`Missing or mismatched comparison for ${id}`);
  }
}

export function renderSite(files, expected, cli, out, batch) {
  const manifest = JSON.parse(files.get(artifactManifest));
  const problem = manifestProblem(manifest, expected);
  if (problem || manifest.version !== 1 || manifest.subject.revision !== expected.revision ||
      manifest.subject.number !== expected.number || manifest.run.attempt !== expected.attempt) {
    throw new Error('Unexpected Projections artifact or revision');
  }
  // Only publish the manifest and the documents it identifies. Never take HTML from the extractor.
  const docs = new Map([[artifactManifest, files.get(artifactManifest)]]);
  const entries = manifest.projections.filter(p => p.status === 'extracted');
  if (!entries.length) throw new Error('No extracted projections to publish');
  for (const entry of entries) {
    const { id } = entry;
    if (typeof id !== 'string' || !projectionId.test(id)) throw new Error('Invalid projection ID');
    for (const role of ['extraction', 'verification']) {
      const ref = role === 'extraction' ? entry : entry.verification;
      if (!ref) continue;
      const path = artifactPath(id, role);
      const bytes = files.get(path);
      if (ref.path !== path || !bytes || sha256(bytes) !== ref.sha256) throw new Error(`Invalid ${role} for ${id}`);
      const doc = JSON.parse(bytes);
      if (doc.format !== `projections.${role}` || (role === 'extraction' ? doc.projection?.id : doc.projection) !== id) {
        throw new Error(`Mismatched ${role} for ${id}`);
      }
      place(docs, path, bytes);
    }
  }
  if (artifactProblems(manifest, files, writerProfile).length) throw new Error('Oversized Projections artifact');

  const { number, revision, repository, run, parent } = expected;
  const comparisons = new Map();
  if (number) {
    if (!parent || batch?.format !== 'projections.batch' || batch.version !== 0 || batch.operation !== 'compare' ||
        !Array.isArray(batch.results) || batch.failed !== batch.results.filter(item => item.status === 'error').length) {
      throw new Error('Invalid first-parent comparison batch');
    }
    for (const item of batch.results) {
      if (comparisons.has(item.id)) throw new Error('Duplicate comparison');
      if (item.status === 'error' && (item.definition?.id !== item.id || !Array.isArray(item.diagnostics) ||
          !item.diagnostics.length || item.comparison || item.extraction)) {
        throw new Error('Invalid comparison failure');
      }
      comparisons.set(item.id, item);
    }
    for (const { id, path } of entries) {
      const item = comparisons.get(id);
      if (item?.status === 'error') continue;
      checkComparison(item, JSON.parse(docs.get(path)), parent, revision);
      if (item.status === 'changed') place(docs, `comparisons/${id}.json`, Buffer.from(JSON.stringify(item.comparison)));
    }
  }

  mkdirSync(out);
  writeFiles(out, docs);
  function render(path, view) {
    // Run outside the checkout without --trust, credentials, or repository renderers.
    execFileSync(cli, ['show', '--from', path, '--html', view], {
      cwd: out, env: { PATH: process.env.PATH, HOME: process.env.HOME }, stdio: 'ignore', timeout: 60_000,
    });
  }
  const rows = entries.map(({ id, path, verification }) => {
    const view = /^(?:index|.*\.compare)$/i.test(id) ? `projections/${id}.html` : `${id}.html`;
    render(path, view);
    const item = comparisons.get(id);
    let change = item?.status === 'head-only' ? 'New' : 'Unchanged';
    if (item?.status === 'error') change = 'Diff unavailable';
    if (item?.status === 'changed') {
      render(`comparisons/${id}.json`, `${id}.compare.html`);
      change = `<a href="${id}.compare.html">Diff</a> (${item.review.reviewable}) &middot; <a href="comparisons/${id}.json">Diff JSON</a>`;
    }
    const rules = verification ? ` &middot; <a href="${verification.path}">Rules JSON</a>` : '';
    return `<tr><td><a href="${view}">${id}</a></td>${number ? `<td>${change}</td>` : ''}<td><a href="${path}">JSON</a>${rules}</td></tr>`;
  });
  const target = number ? `PR #${number}` : 'main';
  const source = number ? `pull/${number}` : `commit/${revision}`;
  writeFileSync(join(out, 'index.html'), `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>Projections - ${target}</title>
<style>html{color-scheme:light dark}body{font:1rem/1.6 system-ui;max-width:52rem;margin:3rem auto;padding:0 1rem}table{width:100%;text-align:left}td,th{padding:.5rem;border-bottom:1px solid #8886}a{color:LinkText}</style>
<h1>Projections: <a href="https://github.com/${repository}/${source}">${target}</a></h1>
<p>${rows.length} interactive views at <code>${revision.slice(0, 12)}</code> &middot;
<a href="${artifactManifest}">Artifact manifest</a> &middot; <a href="https://github.com/${repository}/actions/runs/${run}">CI run</a></p>
${number ? `<p>Diffs compare <a href="https://github.com/${repository}/commit/${parent}"><code>${parent.slice(0, 12)}</code></a> with the merge using the base definitions. Counts are reviewable changes.</p>` : ''}
<table><thead><tr><th>Interactive view</th>${number ? '<th>PR changes</th>' : ''}<th>Data</th></tr></thead><tbody>
${rows.join('\n')}
</tbody></table></html>
`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const files = archive(env.ARTIFACT_DIR, limit);
  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH));
  const subject = eventSubject(env.GITHUB_EVENT_NAME, event, env.GITHUB_REF, { sha: env.GITHUB_SHA });
  let parent, batch;
  if (subject.number) {
    const shas = execFileSync('git', ['show', '-s', '--format=%P', subject.revision], { encoding: 'utf8' }).trim().split(' ');
    parent = mergeParents({ parents: shas.map(sha => ({ sha })) }, subject.head);
    batch = readComparisons(env.COMPARISON_DIR);
  }
  renderSite(files, {
    ...subject, parent, repository: env.GITHUB_REPOSITORY, run: Number(env.GITHUB_RUN_ID), attempt: Number(env.EXTRACTION_ATTEMPT),
  }, env.PROJECTIONS_CLI, env.SITE_DIR, batch);
}

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { place } from '../../.projections/packages/integrations/github-action/src/artifact.mjs';
import { artifactManifest, artifactPath, artifactProblems, eventSubject, projectionId, sha256, writerProfile } from '../../.projections/packages/integrations/github-action/src/lib.mjs';
import { manifestProblem } from '../../.projections/packages/integrations/github-action/src/pull-request/lib.mjs';
import { unzip, writeFiles } from '../../.projections/packages/integrations/github-action/src/zip.mjs';

const limit = 32 * 1024 * 1024;

export function renderSite(files, expected, cli, out) {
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

  mkdirSync(out);
  writeFiles(out, docs);
  const rows = entries.map(({ id, path, verification }) => {
    const view = id.toLowerCase() === 'index' ? 'projections/index.html' : `${id}.html`;
    // Run outside the checkout without --trust, credentials, or repository renderers.
    execFileSync(cli, ['show', '--from', path, '--html', view], {
      cwd: out, env: { PATH: process.env.PATH, HOME: process.env.HOME }, stdio: 'ignore', timeout: 60_000,
    });
    const rules = verification ? ` &middot; <a href="${verification.path}">Rules JSON</a>` : '';
    return `<tr><td><a href="${view}">${id}</a></td><td><a href="${path}">JSON</a>${rules}</td></tr>`;
  });
  const { number, revision, repository, run } = expected;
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
<table><thead><tr><th>Interactive view</th><th>Data</th></tr></thead><tbody>
${rows.join('\n')}
</tbody></table></html>
`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const archives = readdirSync(env.ARTIFACT_DIR);
  if (archives.length !== 1) throw new Error('Expected exactly one extraction archive');
  const zip = join(env.ARTIFACT_DIR, archives[0]);
  if (statSync(zip).size > limit) throw new Error('Oversized extraction archive');
  const files = new Map(unzip(readFileSync(zip), limit));
  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH));
  const subject = eventSubject(env.GITHUB_EVENT_NAME, event, env.GITHUB_REF, { sha: env.GITHUB_SHA });
  renderSite(files, {
    ...subject, repository: env.GITHUB_REPOSITORY, run: Number(env.GITHUB_RUN_ID), attempt: Number(env.EXTRACTION_ATTEMPT),
  }, env.PROJECTIONS_CLI, env.SITE_DIR);
}

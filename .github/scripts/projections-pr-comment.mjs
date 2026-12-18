// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { gitHub } from '../../.projections/packages/integrations/github-action/src/github.mjs';
import { artifactManifest, artifactPath, projectionId, sha256 } from '../../.projections/packages/integrations/github-action/src/lib.mjs';
import { comparisonMarker, shownState } from '../../.projections/packages/integrations/github-action/src/pull-request/comment.mjs';
import { manifestProblem, mergeParents } from '../../.projections/packages/integrations/github-action/src/pull-request/lib.mjs';
import { runPullRequest } from '../../.projections/packages/integrations/github-action/src/run-pull-request.mjs';
import { unzip } from '../../.projections/packages/integrations/github-action/src/zip.mjs';

const limit = 32 * 1024 * 1024;
const legacy = '<!-- projections:sticky-comment -->';
const standalone = '<!-- projections:structural-rules-only -->';
const marker = '\n\n<!-- projections:structural-rules -->\n';

// Report only identifiers, fixed outcomes and counts. The PR controls even
// correctly hashed diagnostics; leave free-form text in the run summary.
export function summarize(manifest, files) {
  const lines = [];
  let issues = false;
  for (const { id, verification } of manifest.projections) {
    if (!verification) continue;
    const { enforcement, path } = verification;
    if (typeof id !== 'string' || !projectionId.test(id) || !['pass', 'warn', 'fail'].includes(enforcement)) {
      throw new Error('Invalid verification status');
    }
    issues ||= enforcement !== 'pass';
    if (!path && enforcement === 'fail') {
      lines.push(`- \`${id}\`: could not enforce rules`);
      continue;
    }
    const bytes = files.get(path);
    if (path !== artifactPath(id, 'verification') || !bytes || sha256(bytes) !== verification.sha256) {
      throw new Error('Invalid verification document digest or path');
    }
    const report = JSON.parse(bytes);
    if (report.format !== 'projections.verification' || report.projection !== id ||
        report.enforcement !== enforcement || !Array.isArray(report.results)) {
      throw new Error('Inconsistent verification document');
    }
    for (const { rule, enforcement: status, selected } of report.results) {
      if (typeof rule !== 'string' || !/^[a-z0-9-]+$/.test(rule) || !['pass', 'warn', 'fail'].includes(status)) {
        throw new Error('Invalid structural rule');
      }
      const count = Number.isSafeInteger(selected) && selected >= 0 ? ` (${selected} selected)` : '';
      lines.push(`- \`${id}\` / \`${rule}\`: **${status}**${count}`);
    }
  }
  return { lines, issues };
}

export async function enrich(client, run, server) {
  if (run.event !== 'pull_request' || run.repository.full_name !== client.repository || run.conclusion === 'cancelled') return;
  const artifacts = await client.list(`/actions/runs/${run.id}/artifacts?name=projections`, { key: 'artifacts' });
  const [artifact] = artifacts.filter(a => a.name === 'projections' && !a.expired).sort((a, b) => b.id - a.id);
  if (!artifact || artifact.size_in_bytes > limit) return;
  const archive = await client.download(`/actions/artifacts/${artifact.id}/zip`, limit);
  const files = new Map(unzip(archive, limit));
  if (!files.has(artifactManifest)) return;
  const manifest = JSON.parse(files.get(artifactManifest));
  if (manifestProblem(manifest, { kind: 'pull-request', repository: client.repository, run: run.id, head: run.head_sha }) ||
      manifest.run.attempt !== run.run_attempt) return;
  const { number, head, revision } = manifest.subject;
  const { pull } = await runPullRequest(client.request, run, number);
  if (pull?.state !== 'open' || pull.head.sha !== head ||
      pull.base.repo.full_name !== client.repository || pull.head.ref !== run.head_branch) return;
  // Match the upstream comparison's merge parent even if main moved during extraction.
  let base;
  try {
    base = mergeParents(await client.request(`/commits/${revision}`), head);
  } catch (error) {
    if ([404, 422].includes(error.status)) return;
    throw error;
  }
  if (!base || pull.base.ref !== 'main') return;
  const { lines, issues } = summarize(manifest, files);
  const route = `/issues/${number}/comments`;
  const bots = (await client.list(route)).filter(c => c.user?.login === 'github-actions[bot]');
  const comparison = bots.find(c => c.body.startsWith(comparisonMarker));
  const fallback = bots.find(c => c.body.startsWith(standalone));
  const remove = c => client.request(`/issues/comments/${c.id}`, { method: 'DELETE' });
  const state = shownState(comparison?.body);
  if (comparison && state?.head !== head) return;
  const expectedBase = state && state.base !== 'missing' ? state.base : (await client.request('/git/ref/heads/main')).object.sha;
  if (expectedBase !== base) return;
  if (comparison || issues) {
    const current = comparison ?? fallback;
    const original = comparison?.body.split(marker)[0] ?? `${standalone}\n### Projections for \`${head.slice(0, 8)}\``;
    const link = `[Structural rules](${server}/${client.repository}/actions/runs/${run.id})`;
    let body = lines.length ? `${original}${marker}#### ${link}\n\n${lines.join('\n')}` : original;
    if (body.length > 65536) body = `${original}${marker}${link}`;
    if (body.length <= 65536 && body !== current?.body) {
      await client.request(current ? `/issues/comments/${current.id}` : route, {
        method: current ? 'PATCH' : 'POST', body: JSON.stringify({ body }),
      });
    }
  }
  if (fallback && (comparison || !issues)) await remove(fallback);
  for (const comment of bots.filter(c => c.body.startsWith(legacy))) await remove(comment);
}

export async function sync(client, trigger, comparisonRun, server) {
  if (trigger.event === 'pull_request') return enrich(client, trigger, server);
  if (trigger.event !== 'push') return;
  // Use the comparisons the upstream workflow actually produced, not every open PR.
  const artifacts = await client.list(`/actions/runs/${comparisonRun}/artifacts`, { key: 'artifacts' });
  for (const { name } of artifacts) {
    const match = /^projections-comparison-(\d+)$/.exec(name);
    if (!match) continue;
    const run = await client.request(`/actions/runs/${match[1]}`);
    if (run.workflow_id === trigger.workflow_id) await enrich(client, run, server);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const client = gitHub({ api: env.GITHUB_API_URL, repository: env.GITHUB_REPOSITORY, token: env.GH_TOKEN });
  const { workflow_run } = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH));
  await sync(client, workflow_run, env.GITHUB_RUN_ID, env.GITHUB_SERVER_URL);
}

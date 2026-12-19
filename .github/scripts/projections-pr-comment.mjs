// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { gitHub } from '../../.projections/packages/integrations/github-action/src/github.mjs';
import { artifactManifest, artifactPath, projectionId, sha256 } from '../../.projections/packages/integrations/github-action/src/lib.mjs';
import { comparisonMarker, shownState } from '../../.projections/packages/integrations/github-action/src/pull-request/comment.mjs';
import { manifestProblem, mergeParents } from '../../.projections/packages/integrations/github-action/src/pull-request/lib.mjs';
import { associatedPullRequests, runPullRequest } from '../../.projections/packages/integrations/github-action/src/run-pull-request.mjs';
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

async function catalogueLink(client, run, number, manifest) {
  if (run.conclusion !== 'success' || run.head_repository.full_name !== client.repository) return '';
  // A skipped publisher also leaves the workflow green. Never link a previous preview.
  try {
    const published = await client.download(`/contents/pr/${number}/${artifactManifest}?ref=gh-pages`,
      1024 * 1024, { accept: 'application/vnd.github.raw+json' });
    if (!published.equals(manifest)) return '';
  } catch (error) {
    if (error.status === 404) return '';
    throw error;
  }
  const [owner, repo] = client.repository.split('/');
  const url = `https://${owner}.github.io/${repo}/pr/${number}/`;
  // A successful branch update can precede (or outlive) the Pages build.
  // Do not forward the API client's credentials to the public origin.
  const pages = gitHub({ repository: client.repository });
  const live = await pages.download(`${url}${artifactManifest}?run=${run.id}-${run.run_attempt}`, 1024 * 1024).catch(() => null);
  return live?.equals(manifest) ? `[All projections, diffs and JSON](${url})` : '';
}

async function enrich(client, run, server, expectedNumber) {
  if (run.event !== 'pull_request' || run.repository?.full_name !== client.repository || run.conclusion === 'cancelled') return;
  const artifacts = await client.list(`/actions/runs/${run.id}/artifacts?name=projections`, { key: 'artifacts' });
  const [artifact] = artifacts.filter(a => a.name === 'projections' && !a.expired).sort((a, b) => b.id - a.id);
  if (!artifact || artifact.size_in_bytes > limit) return;
  const archive = await client.download(`/actions/artifacts/${artifact.id}/zip`, limit);
  const files = new Map(unzip(archive, limit));
  if (!files.has(artifactManifest)) return;
  const manifest = JSON.parse(files.get(artifactManifest));
  if (manifestProblem(manifest, { kind: 'pull-request', repository: client.repository, run: run.id, head: run.head_sha })) return;
  // Re-running failed downstream jobs reuses the successful extraction from the same run.
  const attempt = manifest.run.attempt;
  if (!Number.isSafeInteger(attempt) || attempt < 1 || !Number.isSafeInteger(run.run_attempt) ||
      attempt > run.run_attempt || (attempt !== run.run_attempt && run.conclusion !== 'success')) return;
  const { number, head, revision } = manifest.subject;
  if (number !== expectedNumber) return;
  const isCurrentPull = pull =>
    pull?.state === 'open' &&
    pull.head?.sha === head &&
    pull.base?.repo?.full_name === client.repository &&
    pull.base?.ref === 'main' &&
    pull.head?.ref === run.head_branch &&
    Boolean(run.head_repository?.full_name) &&
    pull.head?.repo?.full_name === run.head_repository.full_name;
  const { pull } = await runPullRequest(client.request, run, number);
  if (!isCurrentPull(pull)) return;
  // Match the upstream comparison's merge parent even if main moved during extraction.
  let base;
  try {
    base = mergeParents(await client.request(`/commits/${revision}`), head);
  } catch (error) {
    if ([404, 422].includes(error.status)) return;
    throw error;
  }
  if (!base) return;
  const { lines, issues } = summarize(manifest, files);
  const route = `/issues/${number}/comments`;
  const bots = (await client.list(route)).filter(c => c.user?.login === 'github-actions[bot]');
  let comparison = bots.find(c => c.body?.startsWith(comparisonMarker));
  const fallback = bots.find(c => c.body?.startsWith(standalone));
  const remove = c => client.request(`/issues/comments/${c.id}`, { method: 'DELETE' });
  let state = shownState(comparison?.body);
  if (comparison && state?.head !== head) {
    // Leave the older comparison intact, but let this head report new findings.
    if (!isCurrentPull(await client.request(`/pulls/${number}`))) return;
    comparison = undefined;
    state = undefined;
  }
  const expectedBase = state && state.base !== 'missing' ? state.base : (await client.request('/git/ref/heads/main')).object.sha;
  const pages = comparison || issues ? await catalogueLink(client, run, number, files.get(artifactManifest)) : '';
  // A verified preview names its own merge parent even if main advanced without a push baseline.
  if (expectedBase !== base && !(state?.base === 'missing' && pages)) return;
  if (comparison || issues) {
    const current = comparison ?? fallback;
    const original = comparison?.body.split(marker)[0] ?? `${standalone}\n### Projections for \`${head.slice(0, 8)}\``;
    const link = `[Structural rules](${server}/${client.repository}/actions/runs/${run.id})`;
    const links = [link, pages].filter(Boolean).join(' · ');
    let body = lines.length || pages ? `${original}${marker}#### ${links}\n\n${lines.join('\n')}`.trimEnd() : original;
    if (body.length > 65536) body = `${original}${marker}${links}`;
    if (body.length > 65536) body = `${original}${marker}${link}`;
    if (body.length <= 65536 && body !== current?.body) {
      await client.request(current ? `/issues/comments/${current.id}` : route, {
        method: current ? 'PATCH' : 'POST', body: JSON.stringify({ body }),
      });
    }
  }
  if (fallback && (comparison || !issues)) await remove(fallback);
  for (const comment of bots.filter(c => c.body?.startsWith(legacy))) await remove(comment);
}

async function resolveTarget(client, run) {
  if (run?.event !== 'pull_request' || run.repository?.full_name !== client.repository ||
      run.conclusion === 'cancelled' || !run.head_repository?.full_name || !run.head_branch) return undefined;
  if (!Number.isSafeInteger(run.id) || run.id < 1) return undefined;
  const numbers = await associatedPullRequests(client.request, run);
  if (numbers.length !== 1 || !Number.isSafeInteger(numbers[0]) || numbers[0] < 1) return undefined;
  return { run: run.id, number: numbers[0] };
}

export async function plan(client, trigger, comparisonRun) {
  if (trigger.event === 'pull_request') {
    const target = await resolveTarget(client, trigger);
    return target ? [target] : [];
  }
  if (trigger.event !== 'push' || trigger.repository?.full_name !== client.repository ||
      trigger.head_repository?.full_name !== client.repository || trigger.head_branch !== 'main' ||
      trigger.conclusion === 'cancelled') return [];
  // Use the comparisons the upstream workflow actually produced, not every open PR.
  const artifacts = await client.list(`/actions/runs/${comparisonRun}/artifacts`, { key: 'artifacts' });
  const targets = new Map();
  for (const artifact of artifacts) {
    if (artifact.expired) continue;
    const match = /^projections-comparison-(\d+)$/.exec(artifact.name);
    if (!match) continue;
    const run = await client.request(`/actions/runs/${match[1]}`);
    if (run.workflow_id !== trigger.workflow_id) continue;
    const target = await resolveTarget(client, run);
    if (!target) continue;
    const existing = targets.get(target.number);
    if (!existing || target.run > existing.run) targets.set(target.number, target);
  }
  return [...targets.values()].sort((a, b) => a.number - b.number);
}

export async function enrichTarget(client, trigger, target, server) {
  const runId = Number(target?.run);
  const number = Number(target?.number);
  if (!Number.isSafeInteger(runId) || runId < 1 || !Number.isSafeInteger(number) || number < 1) return;
  if (trigger.event === 'pull_request') {
    if (runId !== trigger.id) return;
    return enrich(client, trigger, server, number);
  }
  if (trigger.event !== 'push' || trigger.repository?.full_name !== client.repository ||
      trigger.head_repository?.full_name !== client.repository || trigger.head_branch !== 'main' ||
      trigger.conclusion === 'cancelled') return;
  const run = await client.request(`/actions/runs/${runId}`);
  if (run.workflow_id !== trigger.workflow_id) return;
  return enrich(client, run, server, number);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const client = gitHub({ api: env.GITHUB_API_URL, repository: env.GITHUB_REPOSITORY, token: env.GH_TOKEN });
  const { workflow_run } = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  const command = process.argv[2];
  if (command === 'plan') {
    const targets = await plan(client, workflow_run, env.GITHUB_RUN_ID);
    appendFileSync(env.GITHUB_OUTPUT, `targets=${JSON.stringify(targets)}\n`);
  } else if (command === 'enrich') {
    await enrichTarget(client, workflow_run, { run: env.PROJECTIONS_RUN_ID, number: env.PROJECTIONS_PR_NUMBER }, env.GITHUB_SERVER_URL);
  } else {
    throw new Error(`Unknown command: ${command}`);
  }
}

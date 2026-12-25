// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const marker = "<!-- ui-screenshot-diff -->";
const botEmail = "41898282+github-actions[bot]@users.noreply.github.com";
const pngSignature = Buffer.from("89504e470d0a1a0a", "hex");

function readReport(archive) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ui-screenshot-diff-"));
  try {
    const zip = path.join(dir, "report.zip");
    fs.writeFileSync(zip, archive);
    const entries = execFileSync("unzip", ["-Z1", zip], { encoding: "utf8", maxBuffer: 32768 }).trim().split("\n");
    if (
      entries.length > 9 ||
      new Set(entries).size !== entries.length ||
      entries.some((name) => name !== "comparison.json" && !/^preview-00[0-7]\.png$/.test(name))
    ) {
      throw new Error("Unexpected screenshot artifact entries");
    }
    const report = JSON.parse(
      execFileSync("unzip", ["-p", zip, "comparison.json"], {
        encoding: "utf8",
        maxBuffer: 128 * 1024,
      }),
    );
    if (
      !/^[a-f0-9]{40}$/.test(report.baseSha) ||
      !/^[a-f0-9]{40}$/.test(report.headSha) ||
      !Array.isArray(report.changes) ||
      report.changes.length > 200
    ) {
      throw new Error("Invalid screenshot report");
    }
    const images = new Map();
    const names = new Set();
    for (const change of report.changes) {
      if (
        !/^[A-Za-z0-9][A-Za-z0-9._-]{0,179}\.png$/.test(change.name) ||
        names.has(change.name) ||
        !["changed", "added", "removed"].includes(change.kind) ||
        !Number.isSafeInteger(change.changedPixels) ||
        change.changedPixels < 0
      ) {
        throw new Error("Invalid screenshot change");
      }
      names.add(change.name);
      if (change.preview === undefined) continue;
      if (!/^preview-00[0-7]\.png$/.test(change.preview) || images.has(change.preview)) {
        throw new Error("Invalid preview name");
      }
      const bytes = execFileSync("unzip", ["-p", zip, change.preview], { maxBuffer: 6 * 1024 * 1024 });
      if (
        bytes.length < 45 ||
        !bytes.subarray(0, 8).equals(pngSignature) ||
        bytes.toString("ascii", 12, 16) !== "IHDR" ||
        bytes.readUInt32BE(16) < 1 ||
        bytes.readUInt32BE(16) > 1800 ||
        bytes.readUInt32BE(20) < 1 ||
        bytes.readUInt32BE(20) > 1800 ||
        bytes.toString("ascii", bytes.length - 8, bytes.length - 4) !== "IEND"
      ) {
        throw new Error("Invalid PNG preview");
      }
      images.set(change.preview, bytes);
    }
    if (report.changes.length && !images.size) throw new Error("Changed screenshots require a preview");
    return { report, images };
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
}

async function publish({ github, context, core }) {
  const run = context.payload.workflow_run;
  if (
    run.path !== ".github/workflows/ui-screenshots.yml" ||
    run.event !== "pull_request" ||
    run.conclusion !== "success"
  ) {
    throw new Error("Expected a successful PR screenshot workflow");
  }
  const repo = context.repo;
  const prs = await github.paginate(github.rest.repos.listPullRequestsAssociatedWithCommit, {
    ...repo,
    commit_sha: run.head_sha,
  });
  const current = prs.filter(
    (pr) =>
      pr.state === "open" && pr.head.sha === run.head_sha && pr.base.repo.full_name === `${repo.owner}/${repo.repo}`,
  );
  if (!current.length) {
    core.notice("Skipping stale or closed screenshot run");
    return;
  }
  const artifacts = await github.paginate(github.rest.actions.listWorkflowRunArtifacts, { ...repo, run_id: run.id });
  const artifact = artifacts.find((item) => item.name === "ui-screenshot-diffs" && !item.expired);
  if (!artifact || artifact.size_in_bytes > 64 * 1024 * 1024) throw new Error("Missing or oversized screenshot report");
  const download = await github.rest.actions.downloadArtifact({
    ...repo,
    artifact_id: artifact.id,
    archive_format: "zip",
  });
  const { report, images } = readReport(Buffer.from(download.data));
  for (const pr of current) {
    if (report.headSha !== pr.head.sha || report.baseSha !== pr.base.sha) {
      core.notice(`Skipping changed base/head for PR #${pr.number}`);
      continue;
    }
    const comments = await github.paginate(github.rest.issues.listComments, { ...repo, issue_number: pr.number });
    const existing = comments.find(
      (comment) =>
        comment.user.login === "github-actions[bot]" &&
        (comment.body?.startsWith(marker) || comment.body?.includes("## 📸 UI Screenshots")),
    );
    if (!report.changes.length && !existing) continue;
    let body = `${marker}\n## UI Screenshots\n\nBase: \`${report.baseSha}\`\nHead: \`${report.headSha}\`\n\n`;
    body += report.changes.length
      ? `**${report.changes.length} screenshot changes.** Red pixels show the actual delta; each preview contains base, head, and delta.\n\n`
      : "No screenshot changes between this PR's base and head.\n\n";
    if (images.size) {
      const branch = `ui-screenshot-diffs/pr-${pr.number}`;
      const title = `UI screenshot deltas for PR #${pr.number}\n`;
      let previous;
      try {
        const ref = await github.rest.git.getRef({ ...repo, ref: `heads/${branch}` });
        previous = ref.data.object.sha;
        const commit = await github.rest.git.getCommit({ ...repo, commit_sha: previous });
        if (commit.data.author.email !== botEmail || !commit.data.message.startsWith(title)) {
          throw new Error("Refusing to modify a non-reporting branch");
        }
      } catch (error) {
        if (error.status !== 404) throw error;
      }
      const tree = [];
      for (const [name, bytes] of images) {
        const blob = await github.rest.git.createBlob({
          ...repo,
          content: bytes.toString("base64"),
          encoding: "base64",
        });
        tree.push({ path: name, mode: "100644", type: "blob", sha: blob.data.sha });
        tree.push({
          path: `${name}.license`,
          mode: "100644",
          type: "blob",
          content: "SPDX-FileCopyrightText: 2026 Deutsche Telekom AG\nSPDX-License-Identifier: Apache-2.0\n",
        });
      }
      tree.push({
        path: "LICENSES/Apache-2.0.txt",
        mode: "100644",
        type: "blob",
        content: fs.readFileSync(path.join(__dirname, "../LICENSES/Apache-2.0.txt"), "utf8"),
      });
      const createdTree = await github.rest.git.createTree({ ...repo, tree });
      const commit = await github.rest.git.createCommit({
        ...repo,
        message: `${title}\nSource: ${pr.head.sha}`,
        tree: createdTree.data.sha,
        parents: previous ? [previous] : [],
        author: { name: "github-actions[bot]", email: botEmail },
      });
      if (previous) {
        await github.rest.git.updateRef({ ...repo, ref: `heads/${branch}`, sha: commit.data.sha, force: false });
      } else {
        await github.rest.git.createRef({ ...repo, ref: `refs/heads/${branch}`, sha: commit.data.sha });
      }
      for (const change of report.changes.filter((change) => change.preview)) {
        body += `### ${change.name} (${change.kind})\n\n`;
        body += `![Base, head and pixel delta for ${change.name}](https://raw.githubusercontent.com/${repo.owner}/${repo.repo}/${commit.data.sha}/${change.preview})\n\n`;
      }
    }
    body += `[All captures, comparison report and logs](${run.html_url})\n`;
    const latest = await github.rest.pulls.get({ ...repo, pull_number: pr.number });
    if (
      latest.data.state !== "open" ||
      latest.data.head.sha !== report.headSha ||
      latest.data.base.sha !== report.baseSha
    ) {
      core.notice(`Skipping stale comment for PR #${pr.number}`);
      continue;
    }
    if (existing) await github.rest.issues.updateComment({ ...repo, comment_id: existing.id, body });
    else await github.rest.issues.createComment({ ...repo, issue_number: pr.number, body });
  }
}

module.exports = { publish, readReport };

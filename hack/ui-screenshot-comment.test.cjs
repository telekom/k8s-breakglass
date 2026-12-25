// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const test = require("node:test");
const { publish, readReport } = require("./ui-screenshot-comment.cjs");

const baseSha = "a".repeat(40);
const headSha = "b".repeat(40);
const png = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aL5sAAAAASUVORK5CYII=",
  "base64",
);
const changed = { name: "home-light.png", kind: "changed", changedPixels: 1, preview: "preview-000.png" };

function archive(changes = [changed], extra = {}) {
  const entries = {
    "comparison.json": Buffer.from(JSON.stringify({ baseSha, headSha, changes })).toString("base64"),
    ...(changes.some((change) => change.preview) ? { "preview-000.png": png.toString("base64") } : {}),
    ...extra,
  };
  return execFileSync("python3", [
    "-c",
    "import base64,io,json,sys,zipfile; b=io.BytesIO(); z=zipfile.ZipFile(b,'w'); " +
      "[z.writestr(k,base64.b64decode(v)) for k,v in json.loads(sys.argv[1]).items()]; z.close(); sys.stdout.buffer.write(b.getvalue())",
    JSON.stringify(entries),
  ]);
}

function fixture(options = {}) {
  const calls = [];
  const pr = {
    number: 7,
    state: "open",
    head: { sha: headSha },
    base: { sha: baseSha, repo: { full_name: "owner/repo" } },
  };
  const method = (name, data) => async (args) => {
    calls.push({ name, args });
    if (data instanceof Error) throw data;
    return { data };
  };
  const missing = Object.assign(new Error("not found"), { status: 404 });
  const github = {
    rest: {
      repos: { listPullRequestsAssociatedWithCommit: method("associated", options.stale ? [] : [pr]) },
      actions: {
        listWorkflowRunArtifacts: method("artifacts", [{ id: 1, name: "ui-screenshot-diffs", size_in_bytes: 4096 }]),
        downloadArtifact: method("download", archive(options.changes)),
      },
      issues: {
        listComments: method("comments", options.comments || []),
        createComment: method("createComment", {}),
        updateComment: method("updateComment", {}),
      },
      git: {
        getRef: method("getRef", missing),
        getCommit: method("getCommit", {}),
        createBlob: method("blob", { sha: "blob-sha" }),
        createTree: method("tree", { sha: "tree-sha" }),
        createCommit: method("commit", { sha: "image-commit-sha" }),
        createRef: method("createRef", {}),
        updateRef: method("updateRef", {}),
      },
      pulls: { get: method("latest", options.changedHead ? { ...pr, head: { sha: "c".repeat(40) } } : pr) },
    },
    paginate: async (method, args) => (await method(args)).data,
  };
  return {
    github,
    calls,
    core: { notice() {} },
    context: {
      repo: { owner: "owner", repo: "repo" },
      payload: {
        workflow_run: {
          path: ".github/workflows/ui-screenshots.yml",
          event: "pull_request",
          conclusion: "success",
          head_sha: headSha,
          id: 12,
          html_url: "https://github.com/owner/repo/actions/runs/12",
        },
      },
    },
  };
}

test("publishes actual preview bytes on an isolated branch and embeds the immutable image URL", async () => {
  const f = fixture();
  await publish(f);
  assert.equal(f.calls.find((call) => call.name === "blob").args.content, png.toString("base64"));
  const commit = f.calls.find((call) => call.name === "commit").args;
  assert.deepEqual(commit.parents, []);
  assert.equal(f.calls.find((call) => call.name === "createRef").args.ref, "refs/heads/ui-screenshot-diffs/pr-7");
  const comment = f.calls.find((call) => call.name === "createComment").args.body;
  assert.match(comment, /home-light\.png \(changed\)/);
  assert.match(comment, /https:\/\/raw\.githubusercontent\.com\/owner\/repo\/image-commit-sha\/preview-000\.png/);
});

test("updates one bot-owned comment rather than posting repeated reports", async () => {
  const f = fixture({
    comments: [{ id: 33, user: { login: "github-actions[bot]" }, body: "<!-- ui-screenshot-diff -->old" }],
  });
  await publish(f);
  assert.equal(f.calls.find((call) => call.name === "updateComment").args.comment_id, 33);
  assert.equal(
    f.calls.some((call) => call.name === "createComment"),
    false,
  );
});

test("skips a stale head before downloading or publishing anything", async () => {
  const f = fixture({ stale: true });
  await publish(f);
  assert.deepEqual(
    f.calls.map((call) => call.name),
    ["associated"],
  );
});

test("does not overwrite a newer head's comment if the PR changes during publication", async () => {
  const f = fixture({ changedHead: true });
  await publish(f);
  assert.equal(
    f.calls.some((call) => call.name.endsWith("Comment")),
    false,
  );
});

test("does not create branches or comments when screenshots are unchanged", async () => {
  const f = fixture({ changes: [] });
  await publish(f);
  assert.equal(
    f.calls.some((call) => ["createRef", "createComment", "updateComment"].includes(call.name)),
    false,
  );
});

test("clears an old report when the new head has no differences", async () => {
  const f = fixture({
    changes: [],
    comments: [{ id: 33, user: { login: "github-actions[bot]" }, body: "<!-- ui-screenshot-diff -->old" }],
  });
  await publish(f);
  assert.match(f.calls.find((call) => call.name === "updateComment").args.body, /No screenshot changes/);
});

test("refuses non-reporting branch ownership", async () => {
  const f = fixture();
  f.github.rest.git.getRef = async () => ({ data: { object: { sha: "other-sha" } } });
  f.github.rest.git.getCommit = async () => ({
    data: { author: { email: "someone@example.com" }, message: "Other work" },
  });
  await assert.rejects(publish(f), /non-reporting branch/);
  assert.equal(
    f.calls.some((call) => call.name === "updateRef"),
    false,
  );
});

test("rejects traversal, executable payloads, malformed images and injected captions", () => {
  assert.throws(() => readReport(archive([changed], { "../escape.png": png.toString("base64") })), /Unexpected/);
  assert.throws(
    () => readReport(archive([changed], { "run.sh": Buffer.from("exit 0").toString("base64") })),
    /Unexpected/,
  );
  assert.throws(
    () => readReport(archive([{ ...changed, name: "page.png](https://evil.example)" }])),
    /Invalid screenshot/,
  );
  assert.throws(
    () => readReport(archive([changed], { "preview-000.png": Buffer.from("not PNG").toString("base64") })),
    /Invalid PNG/,
  );
});

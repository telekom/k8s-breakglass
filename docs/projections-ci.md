# Projections CI

The Projections workflow extracts repository architecture data on pull requests
and pushes to `main`. Definitions live in `.github/projections/<id>/` and use
the Projections v0.8.0 schema
(`https://schemas.projections.githubnext.com/definition/v0.json`).

## Shared extraction job

A single read-only `Projections` job (`permissions: {contents: read}`) runs on
both pull requests and pushes to `main`, disables checkout credential
persistence, uses the repository Go toolchain from `go.mod` (matching `ci.yml`
while type-checking the `api/` module), and enforces structural rules
(`enforce: true`, `fail-on-error: true`, `summary: true`). Pull request runs
cancel superseded runs for the same PR and retain artifacts for seven days;
`main` runs are keyed by commit SHA with `cancel-in-progress: false` so rapid
merges never cancel an in-flight baseline, and follow the repository's default
artifact retention.

In the same read-only job:

- `authorization-flow` uses `go-request-flows` for the Gin API and webhook
  routes and their calls into rate limiting, impersonation, session,
  escalation, cluster, policy, configuration and audit packages. Dynamic
  router prefixes may appear as expressions instead of concrete paths. The
  architecture diagram is a static comparison, not a runtime trace. It can
  include multiple interface implementations and stops at the package filter.
- After extraction, `node --test .github/scripts/projections-pr-comment.test.mjs`
  exercises comment updates, per-PR planning and cleanup with simulated GitHub
  responses and renders rules from the real saved extraction. All sparse
  checkouts of the GitHub, archive and PR helpers use the same pinned
  Projections revision; update them and `PROJECTIONS_VERSION` alongside the
  Action and reusable workflow. Dependabot ignores Projections because it
  cannot update these copies.
- Every projection defining `.github/projections/<id>/rules.yaml` (or
  `rules.yml`) is discovered automatically and verified with
  `projections check -p <id> --trust --no-render` so all `rules.test.yaml`
  suites execute in CI (including `api-go-dependencies`'s
  `api-module-stands-alone` rule).
- Commit-only PNG snapshots are not rendered in the extractor job because pull
  request comparison comments render their own diff images in
  `Projections pull request`.

## Interactive catalogue

[Open the Projections catalogue](https://telekom.github.io/k8s-breakglass/).
The root links to `main/` after the first successful main publication and to
`pr/<number>/` for open previews. Each index identifies the projected commit
(the merge commit for a PR) and links **every extracted projection, including
unchanged ones**. Open `<id>.html` to explore a projection, or download the
original `projections.artifact.json`, `projections/<id>.json` and any
`verifications/<id>.json` using the paths in the manifest.

On a PR, choose **Diff** beside a changed projection to open the interactive
`<id>.compare.html`, or **Diff JSON** to download `comparisons/<id>.json`.
Counts are the native comparator's reviewable changes. **Unchanged** and
**New** projections keep their current view without an invented diff. A
projection named `index` or ending in `.compare` has its current viewer
under `projections/` to avoid colliding with an index or a diff.

The read-only job runs `projections compare --all --definition base
--artifact <extraction-directory> --trust HEAD^1..HEAD`. This compares the
actual first parent of GitHub's merge against the merge, even if the event's
base SHA is stale or no `main` artifact exists. The CLI reuses matching
extractions and computes missing sides on the runner, without a GitHub
token. This adds baseline extraction work, and a definition change can
require a second merge extraction: the diff uses the **base definition on
both sides**, while the current view uses the merge definition. New
definitions have no base version. The native `projections-diffs` batch is
retained for seven days. This preview does not replace the trusted
default-branch comparison described below.

1. On a fresh read-only runner, `catalogue` installs the same pinned,
   attestation-verified CLI and reads the immutable artifacts by ID.
   The upstream archive reader bounds compressed and expanded data to
   32 MiB for extractions and 96 MiB for comparisons (both sides and changes).
   The renderer checks the repository, run, attempt, event, revision, IDs,
   paths and SHA-256 digests. For PRs it independently checks both merge
   parents, the revision pair and definition identity of each comparison.
   A base definition can still point at a file renamed or removed in the PR.
   For explicit per-item errors in a valid native batch, CI warns and the
   affected row says **Diff unavailable**. The current view, JSON and other
   diffs remain available. Diagnostics stay in `projections-diffs`. Missing
   results, invalid documents, command failures without a valid error batch,
   and failures of current extraction or enforcement still fail the check.
   It passes only saved JSON to `projections
   show --from ... --html` outside the checkout without `--trust`. No HTML
   from the extractor is published.
2. CI opens each viewer's compressed payload, compares it with the original
   document and exercises updates, stale replays, storage limits and removal
   against a disposable Git remote. Download `projections-html` within seven
   days of the run, unzip it and open `index.html` offline. Fork and Dependabot
   PRs also get this artifact but cannot publish on the shared Pages origin.
3. Only public, non-fork repositories publish on `main` pushes and eligible
   same-repository PRs. The separate writer trusts internal branches' workflow
   and publication script, not extractors or project build steps. It downloads
   the verified catalogue by ID, checks the current branch or open PR head
   under the shared Pages lock, replaces just that target on `gh-pages` and
   rebuilds the index. Configure GitHub Pages to serve `gh-pages` from `/`.
   CI polls for the actual manifest and index to match for four minutes and
   checks every file over HTTPS before linking the deployment from the run
   summary. A delayed or disabled Pages build produces a warning and points
   to the offline artifact. Extraction, enforcement, rendering and Git push
   failures still block CI, as do broken links on a confirmed deployment.

The viewers are self-contained, so each includes its own copy of the
Inspector. If the combined tree would exceed 950 MB, the writer warns and
skips publication without blocking the PR or evicting any preview. The site
still shows the last published revisions. Use `projections-html` for this
run's views and diffs. Once space is available, rerun the publication job.

## Pull request comparisons and PR comment

After a non-cancelled `Projections` workflow run completes, the
`Projections pull request` workflow runs from the default branch through
`workflow_run` without checking out or executing pull request code:

1. **`pull-request` job** calls the pinned upstream reusable workflow
   (`githubnext/projections/.github/workflows/pull-request.yml@v0.8.0`),
   compares the pull request merge commit against its `main` parent baseline,
   publishes light/dark comparison images to `projections-snapshots` using
   content-hugging widths (upstream default `max-width: 0`, up to 4000 CSS px,
   so full-size clickable diagrams remain legible while GitHub fits inline
   previews to the comment column), exports interactive HTML viewers
   (`html: true`), publishes per-projection Pull Request Artifacts tab links
   (`pr-artifacts: true`), retains comparison artifacts for seven days, and
   posts or updates the sticky `<!-- projections:pull-request-comparison -->`
   comment with diff images, interactive viewer/artifact links, collapsible text
   change lists, and unchanged-projection summaries.
2. **`plan-enrich` job** runs `.github/scripts/projections-pr-comment.mjs plan`
   from the default branch with read-only permissions (`actions: read`,
   `contents: read`, `pull-requests: read`). For a pull request run it resolves
   the single associated PR (including fork PRs via GitHub's open-PR head
   association); for a `main` push run it discovers only the PR runs that
   produced `projections-comparison-<run>` artifacts in this workflow run.
3. **`enrich-comment` job** fans out per planned PR with read access to
   contents and Actions and write access to PR comments, running
   `.github/scripts/projections-pr-comment.mjs enrich` under the **same per-PR
   concurrency group** as upstream v0.8.0's comparison comment job
   (`projections-pull-request-comment-<repo>-<number>`,
   `cancel-in-progress: false`, `queue: max`). Sharing this group serializes
   PR-completion and `main`-push comparison writes with enrichment so an
   earlier run cannot overwrite a newly published comparison with a stale
   `base=missing` body. Upstream v0.8.0 shows rule details in the extraction
   summary and annotations, not in the comparison comment.
   This job binds the run and PR number to the planned target and checks the
   run, PR, head, manifest and verification hashes. A successful rerun of
   downstream jobs may reuse an earlier extraction from the same run.
   A failed rerun cannot reuse a previous attempt's results.
   It matches the comparison against the merge commit's first parent from
   GitHub, not the potentially older PR event base. A later push to `main`
   does not suppress a matching result.
   If an existing sticky comparison belongs to a different head, enrichment
   rechecks the live PR head: stale runs exit without writing, while an active
   head with no new comparison treats the older comparison as absent so
   warnings and failures still post (and recovery removes) the standalone
   fallback comment without overwriting the older comparison.
   When the comparison is missing or still waiting for a baseline, the
   structural results belong to the tested merge, even if `main` advanced
   or Pages is delayed. Enrichment rechecks the live PR head before writing
   and never appends results to a comparison with a different concrete base.
   It appends rule IDs, outcomes, selection counts and a link to the full
   summary, never arbitrary diagnostics. It links the complete Pages preview
   only for successful internal runs whose manifest on both `gh-pages`
   and the live site matches the saved extraction byte for byte. It preserves the comparison header
   and images. Without a comparison for the current head, only warnings and
   failures get a separate comment, removed on recovery. It also removes
   obsolete v0.4.0 sticky comments owned by GitHub Actions. Stale runs and
   archives larger than 32 MiB are skipped; the upstream comparison still
   stands. Missing merge revisions (404/422) leave comments unchanged. If the
   summary would exceed the 65,536-character comment limit, only the link is
   added if it fits.

## Main branch reporting

On PRs and pushes to `main`, the read-only `Projections` job runs canonical
`projections enforce --trust --sarif` across all projections with a rules file
(so stale or loose exceptions are evaluated canonically alongside unexcepted
violations) and validates the resulting SARIF 2.1.0 report. Only pushes to
`main` upload it as `projections-sarif` (1-day retention).

A separate `Projections report` job (`report-main`) — the only job with
`id-token: write`, `attestations: write`, and `security-events: write` —
downloads the `projections` and `projections-sarif` artifacts, validates
`projections.artifact.json` (run ID, SHA, ref, repository, schema version, and
SHA-256 of every extracted projection and verification document), attests
`projections.artifact.json` via `actions/attest`, and uploads the SARIF to
GitHub Code Scanning. Invalid or mismatched manifests fail validation before
attestation or SARIF upload.

## Features not enabled

- **In-job `attest: true` and `sarif: true` on `Projections`:** Kept `false` on
  the extraction job so `trust: true` (Go type-checking and `helm template` on
  PR code) never receives `id-token: write`, `attestations: write`, or
  `security-events: write`; attestation and SARIF upload stay isolated in
  `report-main` on `push` to `main`.
- **Unreleased upstream `main` features (`apng`, `pr-artifact-art`, stacked-PR
  comparison):** Not available in pinned `v0.8.0`.
- **Additional built-in extractors:** `kubernetes-resources` does not render Kustomize
  overlays or Helm templates (charts are already diffed via `helm-rendered`);
  the repository has no committed OpenAPI specification for `openapi-spec`.
- **Commit-only README snapshots, `hosted-url`, and Mermaid comments:** The
  upstream hosted service uses `<owner>/<repo>/pull/...` and `commit/...`,
  not the static Pages layout. Link the verified catalogue directly. The
  built-in PNG diff, HTML and PR Artifacts tab already provide interactive
  comparisons without separate README or Mermaid embeds.

## Preview cleanup and known limits

The `Projections preview cleanup` workflow removes `gh-pages` previews
(without creating `gh-pages` when absent) and per-PR `projections-snapshots`
directories when a same-repository PR closes. It shares the global Pages
publication lock so `main/` and other previews survive. Close-time cleanup queues
behind direct PR comparisons for the same repository and head branch, so a
publisher already running cannot recreate previews after removal. The
weekly sweep also covers races with main-push comparison batches.
Fork PRs (whose `pull_request`
close event receives a read-only token even though `workflow_run` publishes
their comparison images) and PRs closed with merge conflicts are cleaned by the
weekly (or manual) sweep. The cleanup workflow is excluded from `ci-gate.yml`
so a close-time housekeeping failure cannot block a reopened PR on the same
head commit, while `Projections` itself remains a required PR check.

**Dependabot auto-merge baseline caveat:** Merges performed by
`dependabot-auto-merge` with `GITHUB_TOKEN` do not trigger `push` workflows on
`main`, and `githubnext/projections@v0.8.0` only supports `pull_request` and
`push` events (not `workflow_dispatch`, while PR comparison resolution looks up
`event=push` runs). A PR whose merge base is a Dependabot auto-merged commit
will therefore report that no `main` baseline exists for that commit in the
upstream comparison. The catalogue's first-parent diffs do not require a
`push` run.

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
  Projections revision; update them alongside the Action and reusable workflow.
- Every projection defining `.github/projections/<id>/rules.yaml` (or
  `rules.yml`) is discovered automatically and verified with
  `projections check -p <id> --trust --no-render` so all `rules.test.yaml`
  suites execute in CI (including `api-go-dependencies`'s
  `api-module-stands-alone` rule).
- Commit-only PNG snapshots are not rendered in the extractor job because pull
  request comparison comments render their own diff images in
  `Projections pull request`.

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
   run, PR, head, manifest and verification hashes.
   It matches the comparison against the merge commit's first parent from
   GitHub, not the potentially older PR event base. A later push to `main`
   does not suppress a matching result.
   If an existing sticky comparison belongs to a different head, enrichment
   rechecks the live PR head: stale runs exit without writing, while an active
   head with no new comparison treats the older comparison as absent so
   warnings and failures still post (and recovery removes) the standalone
   fallback comment without overwriting the older comparison.
   Without a completed comparison, the PR base must still be current.
   It appends rule IDs, outcomes, selection counts and a link to the full
   summary, never arbitrary diagnostics. It preserves the comparison header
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
- **Commit-only README snapshots, `hosted-url`, and Mermaid comments:** No
  hosted Projections viewer or README snapshot embeds are used, and the
  built-in PNG diff + HTML viewer + PR Artifacts tab links provide richer
  diffs than Mermaid comment fallbacks.

## Preview cleanup and known limits

The `Projections preview cleanup` workflow removes legacy `gh-pages` previews
(without creating `gh-pages` when absent) and per-PR `projections-snapshots`
directories when a same-repository PR closes. Close-time cleanup queues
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
will therefore report that no `main` baseline exists for that commit until the
next `push` event on `main`.

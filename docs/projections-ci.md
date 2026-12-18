# Projections CI

The Projections workflow extracts repository architecture data on pull requests
and pushes to `main`. Definitions live in `.github/projections/<id>/` and use
the Projections v0.8.0 format.

## Shared extraction job

A single read-only `Projections` job (`permissions: {contents: read}`) runs on
both pull requests and pushes to `main`, disables checkout credential
persistence, and enforces structural rules (`enforce: true`,
`fail-on-error: true`). Pull request runs cancel superseded runs for the same
PR and retain artifacts for seven days; `main` runs are keyed by commit SHA
with `cancel-in-progress: false` so rapid merges never cancel an in-flight
baseline, and follow the repository's default artifact retention.

In the same job, `projections check -p api-go-dependencies --no-render` runs
the structural rule tests in
`.github/projections/api-go-dependencies/rules.test.yaml` against the
`api-module-stands-alone` rule. Commit-only PNG snapshots are not rendered in
the extractor job because pull request comparison comments render their own
diff images in `Projections pull request`.

## Pull request comparisons

After a non-cancelled `Projections` workflow run completes, the
`Projections pull request` workflow runs from the default branch through
`workflow_run` without checking out or executing pull request code. It calls
the pinned upstream reusable workflow
(`githubnext/projections/.github/workflows/pull-request.yml`), compares the
pull request merge commit against its `main` parent baseline, posts/updates a
PR comment, publishes comparison images to the `projections-snapshots` branch,
and retains HTML and pull request artifacts for seven days.

## Main branch reporting

On PRs and pushes to `main`, the read-only `Projections` job runs
`projections enforce --from` on the saved `api-go-dependencies` extraction
using the Action's verified CLI and checks the resulting SARIF 2.1.0 report.
Only pushes to `main` upload it as `projections-sarif` (1-day retention).

A separate `Projections report` job (`report-main`) — the only job with
`id-token: write`, `attestations: write`, and `security-events: write` —
downloads the `projections` and `projections-sarif` artifacts, validates
`projections.artifact.json` (run ID, SHA, ref, repository, schema version, and
SHA-256 of every extracted projection and verification document), attests
`projections.artifact.json` via `actions/attest`, and uploads the SARIF to
GitHub Code Scanning. Invalid or mismatched manifests fail validation before
attestation or SARIF upload.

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

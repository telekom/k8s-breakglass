# Projections CI

The Projections workflow extracts repository architecture data on pull requests
and pushes to `main`. Definitions live in `.github/projections/<id>/` and use
the Projections v0.8.0 format.

## Pull requests

The `Projections` check runs the extractors and enforces projection rules;
extraction or enforcement errors fail the check. It uses a read-only
`contents` token and disables checkout credential persistence. The API module
dependency projection also runs its rules through the Projections CLI.

After a successful extraction, the `Projections pull request` workflow compares
the pull request with the latest `main` snapshot, posts a comparison to the PR,
and retains HTML and PR artifacts for seven days. It runs from the default
branch through `workflow_run` and does not check out or execute pull request
code. The shared `projections-snapshots` branch stores comparison images; the
main run's Projections artifact is the baseline and follows the repository's
artifact-retention policy.

## Main branch

The `Projections` job on `main` runs trusted extractors with read-only
permissions and retains its artifact according to repository policy. A
separate `Projections report` job downloads that artifact, evaluates the saved
API dependency extraction without running its extractor, uploads SARIF, and
attests the manifest. Only this report job has OIDC, attestation, and
security-events permissions. Both projection jobs use the same pinned release
and enforce rules.

The preview-cleanup workflow removes legacy Pages previews and closed pull
request snapshots. Comparison artifacts expire automatically after seven days.

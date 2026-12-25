# Projections CI

[Projections](https://github.com/githubnext/projections) draws parts of this
repository as diagrams and shows how a change reshapes them. Definitions live in
`.github/projections/<id>/projection.json`.

## What it shows

| Projection | What a reviewer sees |
|---|---|
| `api-public-api` | The exported Go API of the `api` module; each change is breaking, additive or compatible |
| `api-go-dependencies`, `go-dependencies` | Go modules of the `api` and the root module |
| `frontend-dependencies` | npm packages of `frontend/` |
| `authorization-flow` | API and webhook routes and the code they call: rate limits, impersonation, sessions, escalations, clusters, policies and audit |
| `controller-manifests` | Deployment, RBAC, webhook and component manifests under `config/`, and what refers to what |
| `helm-rendered` | `helm template` output of both charts, line by line, for eight sets of values, including the defaults and the optional policies |
| `workflow-ci`, `workflow-release`, `workflow-utility-release` | The job graph of each workflow |

The authorization flow is static analysis, not a runtime trace: it can list
several implementations of an interface and stops at the listed packages.

A change to a projection never blocks a PR. An extractor that fails does, and so
does a broken structural rule. The one rule today is in
`api-go-dependencies/rules.yaml`: the `api` module must not require the root
module. `rules.test.yaml` beside it tests the rule.

## Where to look

- **PR comment.** Images of each changed projection, a link to its interactive
  view in the PR's **Artifacts** tab, and a download of all changed views. It
  also works for fork and Dependabot PRs.
- **[The catalogue](https://telekom.github.io/k8s-breakglass/).** Every
  projection of `main`, and of open PRs from this repository, changed or not,
  with the saved JSON. PR pages also link diffs. The `projections-html` artifact
  of each run holds the same pages for seven days.
- **Run summary and annotations.** Rule results and extractor errors.

## Run it locally

Install the [CLI](https://github.com/githubnext/projections/releases). `--trust`
lets it run the Go toolchain and Helm on your checkout.

```bash
projections list
projections show -p controller-manifests
projections compare main -p authorization-flow --trust
projections check -p api-go-dependencies --trust --no-render
```

`projections explore --sweep` tries more built-in projections on recent changes.
Add one only if it says something about a few changes, not about every change.

## How it works

`projections.yml` runs on PRs and on pushes to `main`:

1. `projections` has a read-only token, because it runs PR code. It extracts all
   projections of the PR's merge commit (or `main`), checks the rules, compares
   the merge with its first parent and builds the catalogue
   (`.github/scripts/projections-site.sh`).
2. `publish` copies the catalogue to `main/` or `pr/<number>/` on the `gh-pages`
   branch (`.github/scripts/projections-pages.sh`). Each publication also
   removes the previews of PRs that are no longer open. It skips fork and
   Dependabot PRs, whose token is read-only, and warns instead of publishing when
   the site would come close to the 1 GB limit of GitHub Pages.

`projections-pull-request.yml` then runs from `main` and never runs PR code. It
calls upstream's reusable workflows: one compares the PR with the saved
extraction of `main` and comments, the other adds the images. Upstream keeps the
images on the `projections-snapshots` branch. That branch only grows, and
deleting it breaks the images in old comments.

These two scripts are the only custom code. Upstream has no static site of all
projections, and its comment needs a saved extraction of the exact merge base.
Dependabot auto-merges leave none, because pushes made with `GITHUB_TOKEN` start
no workflow and the action does not support `workflow_dispatch`. The comment of
a PR based on such a commit says that the base is missing; use the diffs in the
catalogue until the PR is updated onto a newer `main`.

## Update Projections

Dependabot updates the action and the reusable workflows together. All of them
must have the same `<commit> # vX.Y.Z` pin. The first step of `projections.yml`
checks that and installs the CLI of that version, so there is no other version
to change. The PR run tests the action; `projections-pull-request.yml` takes
effect only after the merge, so look at the next PR's comment.

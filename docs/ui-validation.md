<!--
SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
SPDX-License-Identifier: Apache-2.0
-->

# UI validation and screenshot deltas

The UI has three complementary acceptance gates:

- **Frontend Tests** runs unit tests and mock-browser accessibility/layout tests.
- **UI E2E Tests** runs against the real single-cluster controller and Keycloak.
- **Multi-Cluster E2E Tests (ui)** runs the real browser against the existing
  hub plus two spoke clusters. It must not be replaced with API interception.

The multi-cluster browser regression explicitly selects the employee identity
provider in both browser contexts, creates sessions through the UI, checks
their persisted policy/user/cluster identity, approves only spoke A through a
second authenticated browser, and probes authorization on both actual spoke
API servers. Dropping A must revoke its grant without changing the pending B
request; withdrawing B must target B's recorded session. Kubernetes client
access is read-only except for the disposable policy fixture installed by CI.
Session cleanup uses the authenticated REST API.
Authentication detection requires a positive app indicator; a missing login
button during an OIDC redirect is not treated as a successful login.
Its focused regression runs against real browser DOM states in the mock-browser
lane, keeping Playwright infrastructure outside the Vue application's TypeScript
project.

With the multi-cluster environment already running and its environment sourced:

```bash
kubectl --kubeconfig "$E2E_HUB_KUBECONFIG" create \
  -f e2e/fixtures/escalations/ui-multicluster.yaml
kubectl --kubeconfig "$E2E_HUB_KUBECONFIG" wait \
  --for=condition=Ready breakglassescalation/ui-multicluster-targets \
  -n breakglass-system --timeout=90s
cd frontend
BREAKGLASS_UI_URL=http://localhost:8080 \
  npx playwright test --config=playwright.multicluster.config.ts
```

The kubeconfig variables are required; missing cluster setup fails rather than
skipping. The normal single-cluster configuration excludes this dedicated test.

## Screenshot stage

`UI Screenshots` captures the exact PR base revision and the tested head
separately. It generates fresh captures rather than reusing checked-in PNGs.
The `Compare Base and Head Screenshots` job reports added, removed, resized,
and pixel-changed images; a failed capture cannot produce a successful report.
Screenshot generation remains in update mode, but the comparison is now between
the two freshly rendered revisions, not against an overwritten baseline.

Screenshot captures use the same fixed UTC clock in the mock API and browser,
with an explicit locale and timezone. This keeps fixture timestamps and countdowns
identical across captures; normal mock development still uses the live clock.
Debug sessions retain state priority and newest-start ordering, with the session
name breaking ties so refreshes cannot shuffle equally ranked cards.

The targeted escalation captures cover the initial grouped card, open picker,
collapsed/expanded target-name lists, selected active/pending targets, and a
target-specific request dialog with
disabled-submit help visible. They run on desktop and mobile in light, dark,
high-contrast light, and high-contrast dark modes, and assert the corresponding
public UI state before each capture.

The comparison produces up to eight inline composites, prioritizing changed
existing screenshots over newly added captures. Each composite contains base,
head, and a red pixel-difference view. The complete captures and JSON comparison
remain available in workflow artifacts.

## PR comment publication

The separate `UI Screenshot Comment` workflow runs trusted reporting code from
the default branch after a successful screenshot run. It validates the run,
associated open PR, exact base/head SHAs, bounded artifact paths, PNG dimensions,
and filenames before publication. PR code and artifact scripts are never
executed with write permissions.

GitHub Actions installation tokens cannot upload user attachments. Instead the
reporter stores the bounded PNG previews on a dedicated bot-owned
`ui-screenshot-diffs/pr-<number>` branch and embeds immutable commit URLs in one
updated PR comment. It refuses to modify a branch not owned by the reporter.
This needs no additional secret and does not change `main` or release content.
No new comment is posted for an unchanged UI; an existing report is cleared
when the current head has no differences. Stale runs cannot overwrite a newer
head's comment.

New `workflow_run` reporters become active only after landing on the default
branch. Before that first merge, the comparison artifacts and reporter unit
tests are the acceptance evidence; the publisher can be exercised separately
with reviewed code and explicit repository credentials.

The comparison uses Pillow from `hack/screenshot-diff-requirements.txt`.
Its tests exercise actual pixels, image additions/removals/resizing, output
bounds, and invalid inputs. The publisher's tests exercise image bytes,
immutable URLs, stale-head rejection, comment updates, branch ownership, and
malformed artifacts.

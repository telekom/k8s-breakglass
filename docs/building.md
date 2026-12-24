# Building Breakglass

Instructions for building the breakglass application from source.

## Docker Image Build

### OSS Flavour (Recommended for Non-Telekom)

```bash
docker build -t breakglass:oss .
```

This builds the standard OSS-neutral UI suitable for all organizations.

### ⚠️ Telekom Branded Flavour

```bash
docker build --build-arg UI_FLAVOUR=telekom -t breakglass:telekom .
```

## IMPORTANT: TELEKOM BRANDED UI DISCLAIMER

The Telekom branded UI flavour is **PROPRIETARY TO DEUTSCHE TELEKOM** and is intended exclusively for use within Deutsche Telekom entities.

**Terms of Use:**

- The Telekom UI flavour contains proprietary Deutsche Telekom branding, designs, and customizations
- Unauthorized use outside of Deutsche Telekom is strictly prohibited
- Non-compliance with this restriction violates Deutsche Telekom's intellectual property rights
- Organizations not affiliated with Deutsche Telekom must use the OSS flavour

**Which version should I use?**

- **Deutsche Telekom employees and authorized entities:** May use the Telekom flavour
- **All other organizations:** MUST use the OSS flavour

The OSS flavour is fully functional, feature-complete, and appropriate for all use cases.

## Go Binary Build

Build the backend binary:

```bash
make build
```

Output: `./bin/breakglass`

## Frontend Build

Build the frontend separately:

```bash
cd frontend
npm install
npm run build
```

Output: `./frontend/dist/`

### Debug panel

The UI includes a developer-only debug panel for authentication diagnostics. It is **disabled in production builds** by default.
When an application modal is open, the debug panel toggle is disabled and any open debug panel closes automatically so development diagnostics do not stack a second dialog over user workflows.

To explicitly enable it in a non-dev build, set the following Vite environment variables at build time:

- `VITE_ENABLE_DEBUG_PANEL=true` to render the panel
- `VITE_DEBUG_PANEL_ALLOW_MOCK_TOKEN=true` to allow the mock access token fallback (recommended only for local debugging)

### Rapid local UI preview (mock backend)

Use the bundled mock API to edit the UI with hot module reloading—no controller container or cluster
is required. A single command spins up both the mock backend (port 8080) and the Vite dev server:

```bash
cd frontend
npm run dev:mock
```

What you get:

- Express-based mock API with sample breakglass sessions, escalations, and multi-IDP data
- Requests to `/api/*` are automatically proxied to the mock server via Vite
- Instant WYSIWYG feedback when editing Vue components or CSS
- Ability to approve/reject mock requests without configuring Keycloak/OIDC
- Seeded permutations covering every session state (pending, approved, rejected, withdrawn, expired,
  timeout, approval-timeout, dropped, waiting-for-schedule) plus single/multi-group escalations,
  Azure/Keycloak/no-IDP combinations, and huge approver stacks for chip stress tests

Override the mock API port by setting `MOCK_API_PORT` before running the script if 8080 is busy.

Need an even bigger dataset for scroll performance measurements? Call the REST endpoint with
`mockScale`, `scaleCount`, or `total`, e.g. `/api/breakglassSessions?mockScale=300`. The mock server
will append enough synthetic entries to reach that total without touching the seed file.

## Building for Production

1. Use OSS flavour (unless you are Deutsche Telekom)

```bash
docker build -t breakglass:prod -f Dockerfile .
```

2. Configure for production:

```bash
# Use external OIDC provider
# Enable TLS
# Configure proper email service
# Set resource limits
```

3. Push to your registry:

```bash
docker tag breakglass:prod myregistry.example.com/breakglass:v1.0.0
docker push myregistry.example.com/breakglass:v1.0.0
```

## Development Build

Build with dev configuration:

```bash
make deploy_dev
```

This includes:

- Keycloak for OIDC testing
- Mailhog for email testing
- Kafka for audit testing
- NodePort services for local access

## Dependency updates

[Dependabot configuration](../.github/dependabot.yml) checks supported
dependencies daily. A root Docker directory is not recursive: add each new
Docker build context or Kubernetes manifest directory to its `directories` list.

The `CI Gate` workflow merges a Dependabot PR once every other check on it has
passed, then dispatches the main-branch workflows a merge would normally start.
Semver-major updates other than GitHub Actions wait for a maintainer.

Docker major and minor/patch version changes keep separate groups. The final
`docker-digests` group has no `update-types` filter: digest-only changes do not
increase a SemVer component and otherwise fall through to individual PRs.
This groups shared builder/base digest refreshes across the configured image
directories without introducing another published base image.

| Dependency surface | Update owner |
| --- | --- |
| Root `go.mod` / `go.sum`, including indirect modules | Dependabot `gomod` |
| `api/go.mod` / `api/go.sum` (minimum versions for consumers of the api module) | By hand, when the api code needs newer dependencies or `govulncheck` flags a minimum |
| Source-built utility tools: `utils/network-debug/pwru` (pwru) and `utils/images/storage-debug/kubestr` (kubestr) `go.mod` / `go.sum`, including the linked `golang.org/x/*` modules | Dependabot `gomod` |
| Frontend `package.json` / `package-lock.json`, production and development dependencies | Dependabot `npm` |
| Pinned actions in `.github/workflows/` | Dependabot `github-actions` |
| Root Dockerfile, seven utility build contexts, and `e2e/images/tmux-debug` | Dependabot `docker` |
| Image references in `config/dev/resources`, its `crs` directory, `config/samples`, and `e2e/fixtures` | Dependabot `docker`, where the Kubernetes image parser recognizes the reference |
| Chart dependencies and supported image references in both `charts/*` charts | Dependabot `helm` |

`Dockerfile.validator` is a compatibility symlink; Dependabot updates its
canonical `utils/cluster-validator/Dockerfile` instead. Generated CRD schemas
are not dependency manifests. Our own `ghcr.io/telekom/k8s-breakglass*` image
references, including zero-digest catalogue placeholders, are excluded from
external updates: the signed release pipeline supplies verified immutable
digests. Dependabot security alerts and security updates are repository settings;
when they are enabled, each `gomod` and `npm` entry collects its security
updates in one `*-security` group PR.

Go tools used by the Makefile and CI (kustomize, controller-gen,
setup-envtest, govulncheck, gosec, go-licenses, kind and actionlint) each have
their own module under `hack/tools/<tool>/` with a `tool` directive.
Dependabot `gomod` updates only the tool modules in those `go.mod`/`go.sum`
files; `make <tool>` and the `install-kind` composite action build the tool
from them, and `go.sum` authenticates every downloaded module. Separate modules
keep each tool on its own upstream dependency graph, with explicit dependency
floors for security fixes. Updating the controller module does not update
these separate tool modules. For gosec, validate a dependency refresh with
`go -C hack/tools/gosec mod verify` and build the scanner from that module.
gosec's `golang.org/x/tools` floor is also raised manually ahead of its own
requirement when a new Go export-data format needs it. Minor/patch tool
releases arrive together in one `go-tools-minor-patch` PR across all
`hack/tools/*` modules, each major tool release in its own `go-tools-major` PR,
and security updates in one `go-tools-security` PR. A failing tool bump holds
the whole minor/patch bundle; split it out manually (update that tool in its
own PR) if needed. golangci-lint stays a
`versions.env` pin: upstream recommends against building it as a module
dependency, and some of its linters are GPL-3.0, which the dependency-review
license policy rejects for tracked manifests.

GitHub Dependabot is the only dependency updater. Unsupported pins listed below
require manual review, not an external updater installation. The OPA constraint
submodule appears only in `go.sum`; do not add a direct requirement merely to
drive updates. For an untagged submodule, verify any manual pseudo-version with
the Go proxy rather than selecting an unrelated parent-module release.

Review system package and `pwru` / `kubestr` updates against their upstream origin and
update related lock entries, upstream commit IDs and SHA-256/module checksums
together; never weaken verification to make an update pass. The pinned kind
compatibility fixture at Kubernetes 1.34 and the MinIO E2E source commit are
deliberate test inputs, not moving dependencies. Product image versions,
zero-digest source-built images and immutable release trust anchors remain
release-owned; update their duplicated metadata only with the corresponding
reviewed image change.

The legacy `github.com/google/cel-go` module is restricted to versions below
`v0.32.0`: newer releases declare `cel.dev/cel-go` and cannot be substituted
under the old module path still imported by Kubernetes. Compatible legacy-path
updates remain enabled. Remove this restriction when the consuming dependencies
migrate to the canonical module path; do not force the migration with a `replace`
directive that mixes incompatible Go type identities.

### Pins outside Dependabot support

Keep the utility runtime families separate: workload-debug, storage-debug and
node-maintenance use Alpine; dump-reader and diagnostic-artifact-collector use
BusyBox; cluster-validator uses distroless; network-debug uses netshoot. A
universal toolbox base would add unnecessary tools to restricted images.
Five utility builds already share the upstream Go builder without putting the
compiler into their runtimes. A new published shared base would still require
child digest updates, rebuilds, integration checks and signed attestations.

Dependabot cannot update arbitrary shell variables, `RUN apk add` / `apt-get`
package versions, tool checksums, or custom dependency inventories. Prefer a
form Dependabot tracks: a digest-pinned `FROM` in a covered directory, or a
per-tool `go.mod` with a `tool` directive for anything built with `go build`.

Utility images do not pin Alpine or Debian package versions. Package versions
follow the digest-pinned base or builder image: Alpine runtimes run
`apk upgrade --no-cache` against the base's own release repositories and
install their packages unversioned, so security fixes land on the next
rebuild. Each Alpine runtime records what was actually installed in
`/usr/share/breakglass/installed-packages`, alongside the BuildKit SPDX SBOM
and provenance. Two builds of the same commit can therefore contain different
package revisions; the published digest, its SBOM and the installed-package
record are the reproducibility evidence, not the Dockerfile. The blocking
`Utility image vulnerability` scans run on every utility change.

Do not treat a green Dependabot run as proof that these remaining pins are
current:

| Pins | Required maintenance |
| --- | --- |
| Root `versions.env` | Review tool releases manually. The weekly `Check Tool Updates` workflow reports selected tools but does not open version-update PRs. |
| `pwru` / `kubestr` patches and build steps | Dependabot bumps the tool modules; review that `kubestr-fio-breakglass-pod-contract.patch` still applies and that pwru's Makefile flow is unchanged. CI fails the image build otherwise. pwru and kubestr module integrity is covered by their `go.sum`. |
| kubectl, Node.js and cert-manager used by CI/E2E scripts | Review these unsupported version literals manually against the supported compatibility floor. |
| Kind node image references embedded in shell and workflow files; the ORT and local registry test images | Resolve published image tags and immutable digests manually; keep repeated references synchronized. Dependabot owns supported Dockerfiles and Kubernetes manifests. |
| kind node defaults in utility integration tests, the Kubernetes 1.34 `hard-expiry` lane, BusyBox digests in API tests, and MinIO source commit in `e2e/fixtures/artifacts/setup.sh` | Deliberate reproducible E2E fixtures / compatibility floors; update only with a reviewed fixture or support-policy change. |
| `versions.env` base/build image mirrors, OCI base labels, image metadata, source-built product versions and generated SBOMs | These are release/integrity records; synchronize with the corresponding Dependabot Dockerfile or release change. |

Keep immutable image digests. For image update PRs, run
the image's helper tests, multi-architecture build, real-tool integration, and
vulnerability checks before merging; regenerate release SBOM/provenance from
the resulting images. For controller/tool updates, run `make lint` and
`make test`, plus `make generate manifests` when code-generation inputs change.

GitHub's [options reference](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference)
and [supported ecosystems](https://docs.github.com/en/code-security/reference/supply-chain-security/supported-ecosystems-and-repositories)
define the native coverage boundaries.

### Security scan reporting

Vulnerability findings and scanner setup failures from govulncheck, gosec,
Trivy, and dependency review are advisory. Their full job logs and scanner
artifacts remain available, and the trusted `Security report` workflow updates
one bot-owned PR comment for the current head. It never executes PR code or
artifacts with the reporter's write token. Build, test, lint, dependency-license,
and REUSE checks remain blocking.

The Node tests exercise reporter behavior and real dependency extraction and
replacement, not workflow text assertions. Live acceptance still requires a
hosted PR run proving that scanner findings/setup errors warn without blocking,
while a failed build and a denied dependency license (including npm manifests)
remain blocking. These failure-injection checks have not been run locally.

## Testing

### Unit Tests

Run all unit tests with coverage:

```bash
make test
```

### Linting

Run golangci-lint:

```bash
make lint
```

### End-to-End (E2E) Tests

E2E tests run against a real Kind cluster with all dependencies (Keycloak, Kafka, MailHog).

#### Quick Start

```bash
# Build the dev image
make docker-build-dev

# Set up E2E environment (creates Kind cluster with all deps)
make e2e

# Or manually:
./e2e/kind-setup-single.sh
```

#### Running E2E Tests

```bash
# Run all E2E tests
cd e2e && go test -v ./...

# Run specific test file
go test -v ./e2e/api/session_state_test.go

# Run specific test
go test -v ./e2e/api/... -run TestSessionApprovalWorkflow
```

#### E2E Environment

The E2E environment includes:

| Component | Purpose | Port |
|-----------|---------|------|
| Breakglass Controller | Main service (`NODEPORT` default) | 31081 |
| Keycloak | OIDC identity provider | 30083 |
| MailHog | Email testing | 30084 |
| Kafka | Audit event streaming | Internal |

#### E2E Test Structure

```text
e2e/
├── api/                    # API integration tests
│   ├── session_state_test.go
│   ├── approval_workflow_test.go
│   ├── deny_policy_test.go
│   └── ...
├── helpers/                # Test utilities
│   ├── api.go              # API client helpers
│   ├── auth.go             # Token management
│   ├── cleanup.go          # Resource cleanup
│   ├── users.go            # Test user definitions
│   └── wait.go             # Polling utilities
├── fixtures/               # Test data
├── kind-setup-single.sh    # Cluster setup script
└── e2e-todo.md             # Test coverage checklist
```

#### Test Users

E2E tests use pre-configured Keycloak users:

| User | Role | Password |
|------|------|----------|
| `requester@example.com` | Session requester | `password` |
| `approver@example.com` | Session approver | `password` |
| `admin@example.com` | Admin user | `password` |

#### Cleanup

```bash
# Teardown E2E environment
./e2e/teardown.sh

# Or delete Kind cluster directly
kind delete cluster --name breakglass-e2e
```

#### Bootstrap configuration verification

The bootstrap smoke suite includes C-002, which verifies the effective API
server configuration after `kind-setup-single.sh` completes. It polls the
`kube-system` namespace until a typed `kube-apiserver` static Pod is visible,
then checks the parsed authentication and authorization arguments together
with their read-only hostPath volumes and mounts. This deliberately validates
the running cluster rather than searching generated YAML or source text.
The argument parser used by this check also has tagged table-driven tests for
both Kubernetes flag forms, duplicate values, and missing-value handling.

## Build Flags

Available build arguments for `docker build`:

- `UI_FLAVOUR` - `oss` (default) or `telekom`

Example:

```bash
docker build --build-arg UI_FLAVOUR=telekom -t breakglass:telekom .
```

## Dockerfile Details

The Dockerfile:

1. Builds Go backend
2. Builds frontend (with selected UI flavour)
3. Packages into final image
4. Sets up health checks

### TLS certificates inside the container

The final stage uses `gcr.io/distroless/static:nonroot`, which expects trusted certificates in `/etc/ssl/certs/`. We explicitly copy `/etc/ssl/certs` from the builder stage into the distroless image to ensure the runtime trust store matches the Go toolchain that compiled the binary. This avoids TLS failures when the OIDC proxy dials external authorities. If you change base images, confirm that CA bundles remain at `/etc/ssl/certs/ca-certificates.crt` or update the copy instructions accordingly.

## Cross-Platform Builds

Build for multiple architectures:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  -t breakglass:latest .
```

## Compliance

When building for any environment:

- Ensure you comply with licensing terms (REUSE standard)
- Non-Telekom organizations: use OSS flavour only
- Keep dependencies up to date
- Scan for vulnerabilities

## License Compliance

This project uses REUSE standard licensing. Each file contains license information.

View licenses:

```bash
ls ./LICENSES/
cat REUSE.toml
```

## Size Optimization

To reduce image size:

```bash
# Use alpine base (already minimal)
# Disable debug symbols in production
# Use multi-stage builds (automatic in Dockerfile)
```

Current image size: ~150MB (approximate, varies with flavour)

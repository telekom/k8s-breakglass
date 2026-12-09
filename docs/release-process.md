# Release Process

This document defines the release requirements for k8s-breakglass. It is intended to meet OpenSSF Best Practices and Scorecard expectations for signed, verifiable releases.

The separate `Catalogue utility integration` workflow is the required
real-tool proof for the `network-debug` and `node-maintenance` images. It uses
separate intent jobs, builds both `linux/amd64` and `linux/arm64` OCI artifacts,
and executes each image's command on the real runtime; it is not duplicated in
the ordinary controller CI suite.

## Goals

- Publish reproducible, verifiable release artifacts
- Provide provenance for supply-chain integrity
- Ensure releases are reviewed and auditable

## Release Requirements

1. **Release review**
   - All release PRs require at least one approving review.
   - CI checks must be green on the release commit.
   - Vulnerability findings and scanner setup failures are advisory: CI retains
     complete scan logs and reports, and trusted `workflow_run` jobs update a
     bot-owned PR comment (including fork PRs) for the current head. They never
     execute PR code with write permissions or report stale results on a newer
     head. Build, test, lint, dependency-license, and REUSE checks remain
     blocking.

2. **Checksums**
   - Publish SHA-256 checksums for every release payload artifact.
   - `release-<tag>-checksums.txt` covers manifests, all Helm chart packages, `bgctl` archives, and the SPDX SBOM.
   - Entries in `release-<tag>-checksums.txt` use downloaded asset filenames, without workflow staging directories.
   - `bgctl_<tag>_checksums.txt` and per-archive `.sha256` files are kept for CLI-only consumers.

3. **Release notes**
   - Include a summary of changes, security notes, and upgrade guidance.

4. **Provenance**
   - SLSA-compatible provenance is generated for every release image using `actions/attest-build-provenance` in the assemble job.
   - Provenance attestations are pushed to the container registry alongside the image.

5. **SBOM**
   - An SPDX-JSON SBOM is generated for each release image using Syft (`anchore/sbom-action`).
   - The SBOM is attached to the GitHub Release (via `GH_PUBLISH_TOKEN` when available, or as a workflow artifact otherwise).

6. **Artifact signing**
   - Release images are signed using keyless Sigstore Cosign (OIDC-based, no static keys).
   - An SPDX-JSON SBOM attestation is attached to each signed image via `cosign attest`.
   - When an optional Artifactory OCI mirror is configured, the signed image digest and its OCI referrers (Cosign signature and attestation bundles, SLSA provenance) are copied with `oras copy -r`, and the mirrored signature and SBOM attestation are checked with `cosign verify` / `cosign verify-attestation`.

7. **Helm chart publication**
   - `charts/escalation-config` and `charts/debug-session-catalogue` are packaged during release preparation.
   - Each packaged chart is pushed to GHCR as a Helm OCI artifact below `oci://ghcr.io/telekom/k8s-breakglass/charts/<chart-name>`.
   - Published catalogue charts are keylessly Cosign-signed and carry SPDX
     SBOM plus SLSA provenance attestations on the OCI manifest digest.
   - Chart `.tgz` packages are attached to the GitHub Release assets and included in release checksums.
   - Release preparation enumerates the authenticated OCI tag set (including all paginated pages), selects a version strictly above the published Helm SemVer maximum, and keeps chart versions independent from application tags. A rerun may reuse an already-published chart only when its remote `appVersion` matches the release tag. The immutable chart manifest and its chart layer are fetched and verified against the local package before signing, for both new publications and reruns. The version tag must still resolve to that verified manifest.
   - Helm OCI encodes chart SemVer build metadata (`+build`) in the registry tag as `_build`; release preparation normalizes that representation for ordering while retaining the raw tag for inspection.
   - The complete release workflow uses a static, non-canceling GitHub Actions concurrency group. This prevents two release runs from selecting and publishing chart versions concurrently. GitHub permits one running and one pending run per group; if additional tags arrive, a newer pending run may replace an older pending run even with cancellation disabled. The group therefore serializes work that is actually admitted, while the immutable publication guard remains authoritative for any stale or manually restarted run.

## Multi-Architecture Builds

Release images are built as multi-arch manifests supporting both `linux/amd64` and `linux/arm64` platforms. Each architecture is built natively on a dedicated runner (no QEMU emulation), then assembled into a single multi-arch manifest list.

**Build pipeline:**

1. **Prepare** — generates Kustomize manifests, packages both Helm charts, cross-compiles `bgctl` binaries for all OS/arch combinations, and uploads them as artifacts.
2. **Build** (matrix: `amd64`, `arm64`) — builds and pushes a single-platform image by digest on a native runner for each architecture.
3. **Assemble** — downloads all per-arch digests and creates a unified multi-arch manifest tagged with the release version. Stable `vX.Y.Z` tags also update `latest`; prerelease tags such as `vX.Y.Z-rc.1` keep only their explicit version tag. Tags with SemVer build metadata (`+build`) are rejected because Docker image tags cannot contain `+`. The assembled digest from Buildx is the subject of SLSA provenance, keyless signing and the SBOM attestation; the version tag must resolve to that same digest.
4. **Artifactory** — optionally mirrors the signed multi-arch image digest with its referrers (signatures, attestations) to an operator-configured Artifactory OCI registry and verifies them there (best-effort by default; see below).
5. **Publish charts** — pushes both charts to GHCR Helm OCI (`oci://ghcr.io/telekom/k8s-breakglass/charts`).
6. **Release** — creates a GitHub Release with manifests, Helm chart packages, `bgctl` binaries, release-wide checksums, CLI archive checksums, and SBOM (SPDX-JSON format via Syft).

> **Note:** Buildx layer caching (`cache-from`/`cache-to`) is intentionally omitted in
> release builds to ensure clean, reproducible images without layer reuse from prior
> development iterations.

### Optional OCI mirror configuration

Artifactory publishing is disabled by default while the configured mirror
credentials are repaired. GHCR image publication, signing, attestations, and
chart publication do not depend on the mirror.

| Repository variable | Default | Effect |
| --- | --- | --- |
| `ARTIFACTORY_MIRROR_ENABLED` | unset (off) | The `artifactory` release job runs only when this is `true`. |
| `ARTIFACTORY_MIRROR_REQUIRED` | unset (non-blocking) | When `true`, a mirror failure leaves the `artifactory` job (and the workflow run) failed. When unset, the job is `continue-on-error`. |

The GitHub Release job never depends on the mirror job, so a mirror failure
cannot block release creation in either mode. Every failed login, copy,
or signature/attestation verification emits a `::error title=Artifactory mirror::`
annotation and fails the step; there are no silent `|| true` checks. Secrets
are passed only through `env:` and `docker login --password-stdin`; `oras`
and `cosign` reuse that login.

**Re-enabling the mirror**

1. Rotate or repair `AF_USER` and `AF_TOKEN` in Artifactory, and confirm
   `AF_REGISTRY` and `AF_REPOSITORY`, then update the four Actions secrets.
   This is a manual repository-owner step; the workflow cannot do it.
2. Validate the credentials against the registry (for example, `docker login`
   plus a push to a scratch tag) before enabling.
3. Run a pre-release tag (for example, `vX.Y.Z-rc.1`) with
   `ARTIFACTORY_MIRROR_ENABLED=true` and check the job annotations.
4. Optionally set `ARTIFACTORY_MIRROR_REQUIRED=true` once the mirror is stable.

To disable again, unset `ARTIFACTORY_MIRROR_ENABLED` or set it to anything
other than `true`.

The release workflow uses repository or organization Actions secrets for the
optional Artifactory mirror:

| Secret | Value |
| --- | --- |
| `AF_REGISTRY` | Registry hostname, without a scheme (for example, `registry.example.com`) |
| `AF_REPOSITORY` | OCI repository path (for example, `images/platform`) |
| `AF_USER` | Registry username |
| `AF_TOKEN` | Registry access token |

When enabled, the job fails (see above) unless all four secrets are set. GHCR
publication and release signing do not depend on the mirror.
Deployments previously using the built-in mirror must configure `AF_REGISTRY`
and `AF_REPOSITORY` to retain it.

## Utility image releases

Standalone utility images are built by the separate `Utility image release`
workflow. Its explicit `hack/utility-image-matrix.json` inventory selects
publishable images, so nested test fixtures are excluded and images may use
either colocated or shared Makefiles. Add each new utility's name, context, and
Dockerfile to that inventory. The workflow builds each image independently for
`linux/amd64` and `linux/arm64`, and publishes it at
`ghcr.io/telekom/k8s-breakglass/utils/<intent>`.

Every declared image and platform is built on pull requests and `main`, then
run with its inventory-declared reference smoke command. The release gate also
requires the explicit core checks in `hack/release-required-checks.json` and
each image's uniquely named dedicated behavior checks. A new network, collector,
or other utility becomes publishable only after its inventory entry, smoke
contract, and dedicated checks have reached `main` successfully.
Its dedicated workflow must retain an unfiltered `push` trigger for `main` so
that the exact release commit always has those required check results.
The separate `Utility image security` workflow rebuilds every declared image
for both supported platforms and scans the exact local image produced by that
build with Trivy. It fails on fixed or actionable `HIGH` and `CRITICAL` OS or
library vulnerabilities (`ignore-unfixed=true`); it is intentionally separate
from the controller-image scan in `security.yml` and is included in the release
required-check inventory.

Utility base and builder images are pinned by digest and source-built Go tools
by per-tool `go.mod`/`go.sum`, all updated by Dependabot. Alpine and Debian
package versions are deliberately not pinned: they follow the digest-pinned
base, and each build upgrades the inherited packages from that base's release
repositories. A rebuild of the same commit (for example the weekly `nightly`
rebuild) can therefore contain newer package revisions. The published digest,
its SPDX SBOM and provenance, and the in-image
`/usr/share/breakglass/installed-packages` record identify exactly what a given
artifact contains; the Dockerfile alone does not.

On a controller release tag, every utility is published under a unique
`dev-<commit>-<run>-<attempt>` tag; the release version itself is deliberately
not assigned as a mutable registry tag. The weekly scheduled rebuild publishes
only the mutable `nightly` tag. Release artifacts are addressed by their
immutable digest, and their source must be on `main` with successful CI. The
workflow first publishes an untagged, digest-addressed staging image, resolves
its exact two platform subjects, generates and validates complete SPDX SBOMs,
publishes GitHub-native provenance, and signs/attests the index and platform
digests. `hack/publish-utility-tag.sh` then performs the full signature, SBOM,
provenance, platform, and reference-pull verification against those digests;
only a successful verification can reach the unique dev-tag assignment. The
tag binding is checked again after the write. Consumers should pin the digest,
and may retain the unique tag for discovery,
for example:

```yaml
image: ghcr.io/telekom/k8s-breakglass/utils/workload-debug:dev-<commit>-<run>-<attempt>@sha256:<manifest-digest>
```

This unique-tag-plus-digest form lets tooling discover the build while the
digest remains the immutable pull reference. A partial matrix rerun accepts
an existing unique tag only when its index and platform signatures, SBOMs,
provenance, source SHA/ref, and reference pulls all verify against this exact
workflow; a missing or competing claim fails closed rather than overwriting it.

Before a release is approved, maintainers may manually dispatch the workflow
from the `main` branch with `publish_rolling=true`. This publishes every
declared utility to the mutable `rolling` tag for integration testing. The
rolling channel is intentionally overwriteable and is never a release input;
consumers must use a signed digest and must not treat `rolling` as an immutable
deployment reference. A dispatch from another branch, or without the explicit
input, is rejected. The weekly `nightly` channel has the same mutable-tag
semantics.

The OCI Distribution API does not define an atomic create-only manifest PUT for
tags, and GHCR does not provide one for this workflow. The release path
therefore never assigns stable version tags: it uses a unique commit/run/attempt
tag only as a discovery handle and consumes the attested digest. `nightly` and
`rolling` remain intentionally mutable and use the overwrite-capable path with
post-write verification.

Release-matrix integration harnesses use the same ownership boundary. A Kind
cluster is removable only through the exact Docker node IDs captured after a
successful create; failed creates and same-name node replacement are leaked
for inspection. Kubernetes Pod, PVC, PV, namespace, and fixture cleanup uses
the API server's UID precondition on DELETE, so a replacement between
observation and cleanup is preserved. Locally built images are removed only when
the harness can prove ownership from the captured immutable image ID; otherwise
they are left for the runner's managed cleanup. The harness does not race a
mutable image tag during teardown.

## Release artifact inventory and gates

`hack/release-artifact-inventory.json` lists every OCI image and Helm chart the
release publishes and binds each to a digest subject that is signed (Cosign keyless),
carries an SPDX SBOM attestation and a SLSA provenance attestation, and is
verified after publication:

| Artifact | Source | Publisher | Verified by |
|---|---|---|---|
| Controller image `ghcr.io/<repo>` | `Dockerfile` | `release.yml` `assemble` | `release.yml` "Verify controller image signature and attestations" step |
| Utility images `.../utils/<name>` (derived from `hack/utility-image-matrix.json`) | each matrix `file` | `release.yml` `build-utility-images`, `utility-release.yml` | `hack/resolve-release-refs.sh`, `hack/verify-utility-publication.sh` |
| Charts `.../charts/escalation-config`, `.../charts/debug-session-catalogue` | `charts/*/Chart.yaml` | `release.yml` `publish-chart` | same job, plus `hack/verify-catalogue-supply-chain.sh` for the catalogue |

GitHub Release assets (manifests, `bgctl` binaries, checksums) are covered by
the release checksums, not by this inventory. Test fixtures (`e2e/images/**`,
`e2e/fixtures/**` charts) and the `Dockerfile.validator` compatibility symlink
are listed under `excluded` with a reason; only `e2e/` fixtures and symlinks to
an inventoried source may be excluded. The optional Artifactory mirror copies
the controller image digest with its signatures and attestations and is not a
separate subject.

`hack/verify-release-inventory.sh` fails when

- a `Dockerfile`, `Containerfile` or `Chart.yaml` (including symlinks, outside
  `node_modules/` and `vendor/`) exists that is neither inventoried nor excluded, or an exclusion breaks the rule above,
- an inventoried source is missing, or the utility build matrix in
  `release.yml` differs from `hack/utility-image-matrix.json` (name and context),
- a publisher no longer binds a digest (`...@sha256`) subject,
- any signature, SBOM or provenance publish or verify gate named in the
  inventory's `gateSets` is gone from the workflow or verifier script, or
- a gate script listed under `invocations` is no longer called from
  `release.yml` or `utility-release.yml`.

Comment lines do not satisfy a gate. The check is textual: it catches a removed
or commented-out gate, not one disabled with `if:` or `continue-on-error`, which
review has to catch.

It is a static check. It runs on every PR through `make verify-release-provenance`
(the CI lint job, the dry run) and as the `Verify release artifact inventory`
step of `validate-tag` before anything is published. To add an image or chart,
add its inventory entry (utilities: a matrix entry) in the same change.

Negative tests prove the gates fail closed: `hack/test-release-inventory.sh`
(unlisted Dockerfile/Containerfile/symlink/chart, matrix drift, bad exclusions,
tag-only or unbound subject, a commented-out gate, and every gate and invocation
in the inventory removed in turn), `hack/verify-catalogue-supply-chain-test.sh`
(signature, SBOM or provenance rejected by Cosign, standing in for a missing or
tampered one, for an image or the chart; tag-only chart or image reference),
`hack/test-slsa-provenance.sh` (tag-only, malformed or embedded digests and a
non-SHA commit are refused) and `hack/test-utility-publication.sh` (tag-only
subjects refused by the digest guard, digest mismatch, and the earlier
signature, SBOM, provenance, platform and smoke failures). They run through
`make test-release-security` and the utility release contract.

## Release Checklist

- Verify CI success on the release commit.
- Open the release PR `chore(release): vX.Y.Z` with `make changelog-release RELEASE=X.Y.Z` (see [CONTRIBUTING.md](../CONTRIBUTING.md#release-process)); check `make changelog` output and the `changes/` fragments first. It also pins `go.mod` to `github.com/telekom/k8s-breakglass/api vX.Y.Z`; the release workflow refuses a tag without that pin and then creates the `api/vX.Y.Z` tag for the Go api module.
- Use `vX.Y.Z` tags for stable releases and `vX.Y.Z-rc.1` style tags for prereleases. Do not use SemVer build metadata in release tags. Which releases receive security fixes is defined in [Supported Versions](../SECURITY.md#supported-versions).
- Chart versions are selected automatically during release preparation. The
  selector keeps the source chart version independent from the controller tag,
  advances only the patch component beyond the authoritative OCI maximum when
  an OCI version belongs to another release, and reuses a version only when
  its remote `appVersion` matches the current release. Registry authentication,
  pagination, malformed responses, and network failures fail closed. The
  catalogue's map-to-list migration remains a breaking
  values-interface change recorded by its `0.2.0` chart version. Release
  packaging overrides `appVersion` with the controller tag (`helm package
  --app-version`).
- Generate artifacts via the release workflow.
- Verify both chart publications in GHCR (`.../charts/escalation-config` and `.../charts/debug-session-catalogue`).
- For a catalogue release, verify every rendered utility image is a
  linux/amd64 + linux/arm64 digest reference and run
  `SUPPLY_CHAIN_RELEASE_TAG=vX.Y.Z hack/verify-catalogue-supply-chain.sh
  --images-file <image-refs> --chart <chart-digest>` against the published
  chart digest. The tag is required so the default Cosign identity is bound to
  this exact release; an explicit exact `SUPPLY_CHAIN_IDENTITY` override is
  reserved for controlled alternate workflows.
- Publish checksums and update release notes.
- Verify provenance attestation was pushed to the registry.
- Verify SBOM is attached to the GitHub Release.
- Verify prerelease tags are marked as GitHub prereleases and do not become the repository's Latest release.
- Verify Cosign signature was pushed to the registry.

## CI bootstrap and crash-fixture reliability

Single- and multi-cluster setup download the same pinned cert-manager manifest
with curl retries before applying the local file.
Transient release-download failures such as HTTP 618 are retried; exhausted
downloads still stop setup rather than applying a partial manifest.

The incremental recording crash fixture uses two stdin gates. The stream helper
releases the first gate to produce a committed prefix; the remaining output stays
behind the second gate while the controller is killed. This avoids assuming that
the producer is slower than Kubernetes Pod deletion. Hash-chain, incomplete
publication, recovery-audit, and retention assertions remain enabled.

The gate protocol can be checked without a cluster:

```bash
go test ./e2e/helpers -run '^TestIncrementalCrashFixtureWaitsForSecondGate$' -count=1
```

## Verification

Consumers should be able to:

- Confirm checksums match the downloaded artifacts.
- Verify provenance attestation via `gh attestation verify` or the GitHub attestation API.
- Verify SBOM contents match the release image.
- Verify Cosign signature: `cosign verify ghcr.io/telekom/k8s-breakglass@<digest> --certificate-identity="https://github.com/telekom/k8s-breakglass/.github/workflows/release.yml@refs/tags/<release-tag>" --certificate-oidc-issuer='https://token.actions.githubusercontent.com'`
- Verify Helm chart availability:
   ```bash
   helm show chart oci://ghcr.io/telekom/k8s-breakglass/charts/debug-session-catalogue \
      --version <chart-version>
   ```
  - Confirm the returned `version` is the expected chart version and `appVersion` is the release tag.
- Verify SBOM attestation:
  ```bash
  cosign verify-attestation ghcr.io/telekom/k8s-breakglass@<digest> \
    --type spdxjson \
    --certificate-identity="https://github.com/telekom/k8s-breakglass/.github/workflows/release.yml@refs/tags/<release-tag>" \
    --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
    | jq -r '.payload' | base64 -d | jq
  ```

Changes to dump-reader, the shared utility integration tests, or their Makefile
trigger the catalogue utility runtime gate on pull requests and on main and
deployment-testing pushes. Other utility images also retain their dedicated
workflows.

Chart SBOM verification requires Python 3 with `jsonschema` (Ubuntu package
`python3-jsonschema`). It validates the complete document against the vendored
[upstream SPDX 2.3 JSON schema](https://github.com/spdx/spdx-spec/blob/v2.3/schemas/spdx-schema.json)
before checking the exact chart filename and SHA-256 binding. The schema is
unmodified and attributed to the SPDX contributors under CC-BY-3.0. Run
`make test-release-security` to exercise malformed-document and subject-binding
rejections; validation performs no schema downloads.

`make -C utils/images multiarch` builds and verifies both supported platforms
for storage-debug, dump-reader, and diagnostic-artifact-collector.

The catalogue utility integration workflow applies its optional dispatch `ref` to
every job, including diagnostic artifact collection. Without it, all jobs use
the PR head or triggering commit.

Verify dispatch revision selection in GitHub Actions: dispatch the catalogue
utility workflow from one branch with `ref` set to a different commit, then
check that every job's checkout log reports that requested commit. All jobs
must succeed. Local source assertions cannot establish this GitHub behavior.

# Changelog

All notable changes to the Breakglass Controller project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The
newest release is at the top.

Release sections are generated from the squash-merged pull request titles and
the notes in [changes/](changes/README.md);
[CONTRIBUTING.md](CONTRIBUTING.md#changelog) describes how. Do not edit this
file in a pull request: only the release pull request (`make changelog-release`)
writes it.

## [Unreleased]

## [0.3.0-rc.28] - 2026-12-25

### Highlights

- **Read the breaking changes before upgrading** (#1888). DenyPolicy
  impersonation rules that combine `actionVerbs` with `namespaces` must be
  migrated first, and the DenyPolicy CRD must be applied before the controller.
  API-only replicas need more RBAC and should receive only SubjectAccessReview
  traffic. The authorization routes on the main listener allow far more
  requests per IP than before, so restrict access to them and check explicit
  `spec.qps` and `spec.burst` values.
- The controller uses less hub memory and the authorization webhook handles
  more requests (#1888).
- `server.tlsAcceptPlainHTTP` serves HTTP and HTTPS on one port while a proxy
  moves to HTTPS. It is off by default (#1824).

### Breaking changes

- cluster: reduce hub cache memory and scale authorization ([#1888](https://github.com/telekom/k8s-breakglass/pull/1888))
- Before upgrading, migrate DenyPolicy `impersonationRules` that combine
  `actionVerbs` with non-empty `namespaces`. Apply the updated DenyPolicy CRD
  before the controller. It rejects new combinations even when admission
  webhooks are disabled. For stored rules, otherwise matching actions fail
  closed until migrated. Remove `namespaces` to retain an action denial;
  use a separate ServiceAccount identity rule to deny identities in specific
  namespaces. The two checks are independent, not an intersection.
  `docs/deny-policy.md` has a command that lists the affected rules (#1888).
- The reconciler watches Secret metadata and fetches Secret contents on demand
  instead of caching every hub Secret payload. The optional certificate
  rotator's separate cache now watches only its serving Secret, not every
  Secret in the controller namespace. Expect more API reads during
  cold lookups and cluster readiness checks. Concurrent kubeconfig lookups
  share one Secret read even on failure. Errors are not cached for later
  requests; a rotation during a read can require a retry.
  First observations of tracked Secrets also invalidate clients after a
  watch gap. Clientset lookups retry once in total if their input is
  replaced during a Secret read or client construction.
  Warm webhook approver credential checks can run concurrently. The webhook
  rechecks changes before publication so delayed reads cannot undo a rollback.
  Failed reads still deny that lookup without discarding a concurrently
  revalidated resolver.
  A new duplicate ClusterConfig name invalidates warm bare-name lookups
  across namespaces, including webhook calls waiting for rate-limit
  tokens or an OIDC refresh. Qualified names still work. Late refreshes
  cannot refill an invalidated token cache. With `rotatedRefreshTokenKey`,
  a one-use replacement is still saved on a best-effort basis if the
  Secret UID and effective token match. Grant `get` and `patch` on that
  Secret. Rotation now patches only the rotated key instead of applying
  a Secret and changing its management label. A forced privileged rebuild
  keeps the OIDC credential generation and its token, once a privileged
  operation has verified them and while the ClusterConfig, IdentityProvider and Secrets behind it are unchanged, so
  clients already acquired for debug deployments and terminal recordings
  are not superseded. A cluster's own rotation in the same replica does
  not evict its warm token or clients, and no rotation changes the
  terminal-recording credential generation. That input is identified by
  the Secret UID and every other data key, so external writes,
  replacements and seed changes still invalidate.
  A slow OIDC setup no longer
  delays dispatch on already acquired clients for other spokes.
  API/SAR replicas now require ClusterConfig and Secret
  `list`/`watch` permissions even with `--enable-controllers=false`. Failure
  to register invalidation handlers stops startup (#1888).
- Before rolling out API-only pods, allow cluster-wide `get`, `list` and
  `watch` on AuditConfigs and access to the configured sink credentials and
  destinations. These pods now load and refresh their own audit queues
  without updating AuditConfig status. Their manager's `/readyz` fails
  while audit configuration is unavailable, not when intentionally disabled.
  Replace `excludeNamespaces.selectorTerms` with namespace patterns. A
  rejected reload keeps the previous pipeline only if all its AuditConfigs
  are still present, enabled and unchanged.
  Verify delivery on every replica. In split deployments expose only the
  dedicated SAR listener on controller-disabled pods. Keep browser and REST
  traffic on controller-enabled pods for multi-provider login and MailProvider
  reload (#1888).
- On the main listener the two authorization POST routes now use the SAR
  budget (1,000/s, burst 5,000 per IP) instead of also hitting the ordinary
  API limit (20/s, burst 50). Both listeners share this budget in one
  process. All sources and both listeners share 64 concurrent SAR slots per
  pod, of which one cluster can use 32. When both listeners serve SARs,
  the main listener can use 56 slots, reserving eight for the dedicated
  listener. Saturation returns HTTP 429, even with tokens remaining. An
  upload must finish within five seconds and takes no slot; bodies above
  16 KiB are limited to eight uploads at a time. Restrict access to both
  paths and review proxy and hub capacity.
  Per spoke and replica, capability discovery, webhook RBAC, session SAR, namespace and pod
  calls share a client budget (1,000 QPS, burst 5,000 by default). Review
  explicit `ClusterConfig.spec.qps` and `spec.burst` together: low values
  can now queue probes across requests. Status-only updates keep clients
  and capability results warm. ClusterConfig changes invalidate both bare
  and qualified capability records on all API and controller replicas.
  A cached detection must match the ClusterConfig UID and generation,
  even while the replica is processing an update or deletion.
  Controllers without SAR traffic now detect impersonation support on
  demand for constrained debug deployments. A cold `Auto` detection uses a
  two-second deadline for the spoke version and optional UID probe.
  Inconclusive probes no longer log a confirmed constraint.
  Functional RBAC, session SARs, pod and namespace reads retry a
  superseded client once for the same ClusterConfig UID, generation,
  spec, API server URL, TLS server name, verification mode and CA trust.
  Changing the endpoint or even reformatting the CA bundle during
  credential rotation requires a new request. No resource limits changed (#1888).
- The authorization webhook avoids duplicate single-group RBAC probes and
  reads namespace labels for DenyPolicy only when a selector needs them.
  Explicitly disabled auditing no longer adds a namespace read to policy
  denials or pod security events. Enabled audit enrichment remains independent.
  Kubernetes `system:serviceaccount:` identities now require exact session
  usernames; they no longer trigger cluster-wide email alias lookups.
  The webhook reuses clients, not impersonated identities or decisions.
  Required namespace label lookup failures now also deny ServiceAccount
  impersonation instead of skipping selectors.
  Final live checks still apply. CI compares allow and denial throughput
  and resource use, including 400 active clusters with 4,000 distinct
  identities. It checks overload recovery and CPU autoscaling of API-only
  replicas on disposable fixtures. See `docs/performance.md`; no HPA is
  installed by default (#1888).

### Features

- api: serve plain HTTP next to HTTPS during a proxy migration ([#1824](https://github.com/telekom/k8s-breakglass/pull/1824))

### CI, build and tests

- Projections is now a required PR check. It comments on each PR that
  changes a projection, with images and interactive views of what changes
  in the Go and npm dependencies, the exported API, the authorization
  request flow, the controller manifests, the rendered Helm charts and
  the CI and release workflows. GitHub Pages publishes all extracted
  views, original JSON and verification results for main and
  same-repository PRs other than Dependabot's, with interactive
  first-parent diffs even without a saved main baseline. A failed
  comparison with an old definition is marked unavailable instead of
  hiding the current view (#1888).
- projections: per-PR Pages previews and projections of the api module, workflows and charts ([#1853](https://github.com/telekom/k8s-breakglass/pull/1853))
- dependabot: hold k8s.io 0.38 until controller-runtime supports it ([#1903](https://github.com/telekom/k8s-breakglass/pull/1903))
- move Projections to v0.12.0 and simplify its CI ([#1911](https://github.com/telekom/k8s-breakglass/pull/1911))
- dependabot: ignore mergo v1 under its old module path ([#1914](https://github.com/telekom/k8s-breakglass/pull/1914))

### Dependencies

- go: Bump github.com/google/gnostic-models ([#1855](https://github.com/telekom/k8s-breakglass/pull/1855))
- go: Bump k8s.io/streaming ([#1843](https://github.com/telekom/k8s-breakglass/pull/1843))
- utils: Bump github.com/google/gnostic-models ([#1857](https://github.com/telekom/k8s-breakglass/pull/1857))
- go: Bump the kubernetes group with 7 updates ([#1859](https://github.com/telekom/k8s-breakglass/pull/1859))
- npm: Bump the vue-ecosystem group in /frontend with 3 updates ([#1858](https://github.com/telekom/k8s-breakglass/pull/1858))
- npm: Bump the npm-minor-patch group in /frontend with 5 updates ([#1860](https://github.com/telekom/k8s-breakglass/pull/1860))
- utils: Bump golang.org/x/net ([#1864](https://github.com/telekom/k8s-breakglass/pull/1864))
- utils: Bump github.com/google/gnostic-models ([#1862](https://github.com/telekom/k8s-breakglass/pull/1862))
- tools: Bump golang.org/x/vuln ([#1861](https://github.com/telekom/k8s-breakglass/pull/1861))
- Bump github/codeql-action/upload-sarif ([#1866](https://github.com/telekom/k8s-breakglass/pull/1866))
- go: Bump the go-minor-patch group with 23 updates ([#1867](https://github.com/telekom/k8s-breakglass/pull/1867))
- utils: Bump github.com/Azure/azure-sdk-for-go/sdk/azcore ([#1856](https://github.com/telekom/k8s-breakglass/pull/1856))
- utils: Bump golang.org/x/mod ([#1863](https://github.com/telekom/k8s-breakglass/pull/1863))
- npm: Bump eslint in /frontend in the npm-minor-patch group ([#1870](https://github.com/telekom/k8s-breakglass/pull/1870))
- utils: Bump golang.org/x/tools ([#1872](https://github.com/telekom/k8s-breakglass/pull/1872))
- utils: Bump github.com/mattn/go-runewidth ([#1873](https://github.com/telekom/k8s-breakglass/pull/1873))
- go: Bump the go-minor-patch group with 3 updates ([#1871](https://github.com/telekom/k8s-breakglass/pull/1871))
- npm: Bump vue-router ([#1868](https://github.com/telekom/k8s-breakglass/pull/1868))
- go: Bump the go-minor-patch group with 3 updates ([#1875](https://github.com/telekom/k8s-breakglass/pull/1875))
- utils: Bump github.com/go-openapi/jsonreference ([#1876](https://github.com/telekom/k8s-breakglass/pull/1876))
- go: Bump sigs.k8s.io/apiserver-network-proxy/konnectivity-client ([#1869](https://github.com/telekom/k8s-breakglass/pull/1869))
- npm: Bump the npm-minor-patch group in /frontend with 2 updates ([#1880](https://github.com/telekom/k8s-breakglass/pull/1880))
- go: Bump the go-minor-patch group with 14 updates ([#1881](https://github.com/telekom/k8s-breakglass/pull/1881))
- go: Bump k8s.io/streaming ([#1887](https://github.com/telekom/k8s-breakglass/pull/1887))
- npm: Bump vite in /frontend in the vue-ecosystem group ([#1889](https://github.com/telekom/k8s-breakglass/pull/1889))
- go: Bump the go-minor-patch group with 13 updates ([#1891](https://github.com/telekom/k8s-breakglass/pull/1891))
- npm: Bump the vue-ecosystem group in /frontend with 5 updates ([#1892](https://github.com/telekom/k8s-breakglass/pull/1892))
- go: Bump the go-minor-patch group with 29 updates ([#1896](https://github.com/telekom/k8s-breakglass/pull/1896))
- npm: Bump the npm-minor-patch group across 1 directory with 3 updates ([#1894](https://github.com/telekom/k8s-breakglass/pull/1894))
- npm: Bump vue-router in /frontend in the vue-ecosystem group ([#1897](https://github.com/telekom/k8s-breakglass/pull/1897))
- go: Bump the go-minor-patch group with 14 updates ([#1898](https://github.com/telekom/k8s-breakglass/pull/1898))
- go: Bump the go-minor-patch group with 2 updates ([#1899](https://github.com/telekom/k8s-breakglass/pull/1899))
- go: Bump the go-minor-patch group with 2 updates ([#1901](https://github.com/telekom/k8s-breakglass/pull/1901))
- npm: Bump vue-tsc in /frontend in the vue-ecosystem group ([#1900](https://github.com/telekom/k8s-breakglass/pull/1900))
- bump Go to 1.27.5 ([#1902](https://github.com/telekom/k8s-breakglass/pull/1902))
- npm: force domutils 4.1.2 for its security fixes ([#1904](https://github.com/telekom/k8s-breakglass/pull/1904))
- utils: Bump github.com/go-openapi/swag/conv ([#1885](https://github.com/telekom/k8s-breakglass/pull/1885))
- npm: Bump the vue-ecosystem group in /frontend with 2 updates ([#1905](https://github.com/telekom/k8s-breakglass/pull/1905))
- Bump the actions-minor-patch group across 1 directory with 4 updates ([#1895](https://github.com/telekom/k8s-breakglass/pull/1895))
- go: bump t-caas-go-library to v0.1.9 ([#1906](https://github.com/telekom/k8s-breakglass/pull/1906))
- utils: Bump github.com/go-openapi/swag/fileutils ([#1886](https://github.com/telekom/k8s-breakglass/pull/1886))
- utils: Bump github.com/go-openapi/strfmt ([#1882](https://github.com/telekom/k8s-breakglass/pull/1882))
- utils: Bump github.com/go-openapi/swag/cmdutils ([#1884](https://github.com/telekom/k8s-breakglass/pull/1884))
- utils: Bump github.com/go-openapi/swag ([#1883](https://github.com/telekom/k8s-breakglass/pull/1883))
- tools: Bump github.com/securego/gosec/v2 ([#1907](https://github.com/telekom/k8s-breakglass/pull/1907))
- utils: Bump github.com/go-openapi/go-yaml ([#1908](https://github.com/telekom/k8s-breakglass/pull/1908))
- utils: Bump github.com/go-viper/mapstructure/v2 ([#1909](https://github.com/telekom/k8s-breakglass/pull/1909))
- Bump github/codeql-action/upload-sarif ([#1910](https://github.com/telekom/k8s-breakglass/pull/1910))
- go: Bump the go-minor-patch group with 2 updates ([#1913](https://github.com/telekom/k8s-breakglass/pull/1913))
- npm: Bump eslint-plugin-vue ([#1912](https://github.com/telekom/k8s-breakglass/pull/1912))

## [0.3.0-rc.27] - 2026-12-10

### Breaking changes

- api: move admission webhooks and client validation out of the api module ([#1841](https://github.com/telekom/k8s-breakglass/pull/1841))
- Go API of `github.com/telekom/k8s-breakglass/api/v1alpha1` (#1841): the
  admission webhooks moved to the controller's `internal/webhook/v1alpha1`
  package, so `api/v1alpha1` no longer imports controller-runtime, sprig,
  zap or kube-apiserver's CEL validation, and `api/go.mod` drops sprig and
  zap. controller-runtime stays in `api/go.mod` for the
  `api/v1alpha1/applyconfiguration/ssa` helper.
  Removed from `api/v1alpha1`: the `ValidateCreate`, `ValidateUpdate`,
  `ValidateDelete` and `SetupWebhookWithManager` methods of the CRD types,
  `ValidateClusterConfig`, `ValidateIdentityProvider`,
  `ValidateBreakglassSessionWithContext`, `CheckNameCollisions`,
  `SetSessionCreatorReviews`, `InitWebhookClient`, `InitWebhookReader`,
  `GetWebhookClient`, `GetWebhookReader`, `GetWebhookCache` and
  `KubernetesIdentityConfig.Validate`/`ValidateWithDiscoveryURL`.
  `SchemeBuilder` is now apimachinery's `runtime.SchemeBuilder` instead of
  controller-runtime's deprecated `scheme.Builder`, so
  `SchemeBuilder.Register(objs...)`, `SchemeBuilder.GroupVersion` and
  `SchemeBuilder.Build()` are gone; use `GroupVersion` and `AddToScheme`,
  which are unchanged. The other `Validate*` functions stay, joined by
  `ValidateDebugSessionUpdate` and four field validators. Admission behaviour
  is unchanged, except that the MailProvider "only one default" error names
  the admitted provider instead of an empty name.

### Upgrade notes

- The CRD Go types under `api/` are now the separate module
  `github.com/telekom/k8s-breakglass/api` (#1840). Import paths are unchanged.
  Release tags are mirrored to `api/vX.Y.Z`. A consumer whose `go.mod` still
  requires the root module at an earlier release keeps getting the api
  packages, and all of the controller's dependencies, from that root
  version: `go mod tidy` does not switch on its own. To get the smaller
  dependency graph, run `go get github.com/telekom/k8s-breakglass/api@vX.Y.Z`
  and drop the root requirement, or upgrade it to this release or later;
  keeping an older root version next to the api module makes Go report an
  ambiguous import. The root module itself is not meant to be imported by
  other modules (it requires the api module as `v0.0.0` with a local
  `replace`); releases are cut by pushing the tag alone.
- `go install github.com/telekom/k8s-breakglass/cmd/bgctl@<version>` no
  longer works for new releases: the root `go.mod` wires the api module
  through a `replace` directive, which `go install` rejects. Install bgctl
  from the release binaries or with `make build-bgctl` (#1840).

### Features

- api: publish the CRD types as a separate Go module ([#1840](https://github.com/telekom/k8s-breakglass/pull/1840))

### CI, build and tests

- labeler: apply PR labels from a workflow_run workflow ([#1848](https://github.com/telekom/k8s-breakglass/pull/1848))
- add non-blocking githubnext/projections experiment ([#1849](https://github.com/telekom/k8s-breakglass/pull/1849))
- release: release by tag only, without pinning the api module ([#1852](https://github.com/telekom/k8s-breakglass/pull/1852))
- post the projections summary as a sticky PR comment ([#1850](https://github.com/telekom/k8s-breakglass/pull/1850))

### Dependencies

- npm: Bump the npm-minor-patch group in /frontend with 2 updates ([#1822](https://github.com/telekom/k8s-breakglass/pull/1822))
- go: Bump the go-minor-patch group with 10 updates ([#1823](https://github.com/telekom/k8s-breakglass/pull/1823))
- npm: Bump minimatch ([#1825](https://github.com/telekom/k8s-breakglass/pull/1825))
- npm: Bump the vue-ecosystem group across 1 directory with 5 updates ([#1826](https://github.com/telekom/k8s-breakglass/pull/1826))
- go: Bump the go-minor-patch group with 26 updates ([#1828](https://github.com/telekom/k8s-breakglass/pull/1828))
- npm: Bump the npm-minor-patch group in /frontend with 6 updates ([#1827](https://github.com/telekom/k8s-breakglass/pull/1827))
- utils: Bump github.com/go-openapi/swag/fileutils ([#1833](https://github.com/telekom/k8s-breakglass/pull/1833))
- utils: Bump github.com/go-openapi/strfmt ([#1829](https://github.com/telekom/k8s-breakglass/pull/1829))
- utils: Bump github.com/go-openapi/swag/cmdutils ([#1831](https://github.com/telekom/k8s-breakglass/pull/1831))
- Bump actions/setup-node ([#1834](https://github.com/telekom/k8s-breakglass/pull/1834))
- utils: Bump github.com/go-openapi/swag/conv ([#1832](https://github.com/telekom/k8s-breakglass/pull/1832))
- utils: Bump github.com/go-openapi/swag ([#1830](https://github.com/telekom/k8s-breakglass/pull/1830))
- npm: Bump vue-tsc in /frontend in the vue-ecosystem group ([#1835](https://github.com/telekom/k8s-breakglass/pull/1835))
- utils: Bump github.com/go-openapi/jsonpointer ([#1837](https://github.com/telekom/k8s-breakglass/pull/1837))
- go: Bump the go-minor-patch group with 2 updates ([#1836](https://github.com/telekom/k8s-breakglass/pull/1836))
- npm: Bump jose in /frontend in the npm-minor-patch group ([#1838](https://github.com/telekom/k8s-breakglass/pull/1838))
- go: Bump the go-minor-patch group with 3 updates ([#1839](https://github.com/telekom/k8s-breakglass/pull/1839))
- npm: Bump vue-tsc in /frontend in the vue-ecosystem group ([#1842](https://github.com/telekom/k8s-breakglass/pull/1842))
- go: Bump the go-minor-patch group with 2 updates ([#1844](https://github.com/telekom/k8s-breakglass/pull/1844))
- utils: Bump golang.org/x/arch in /utils/network-debug/pwru ([#1846](https://github.com/telekom/k8s-breakglass/pull/1846))
- utils: Bump golang.org/x/sys ([#1845](https://github.com/telekom/k8s-breakglass/pull/1845))

## [0.3.0-rc.26] - 2026-12-03

### Fixes

- debug: enforce default renewal limits without template constraints ([#1817](https://github.com/telekom/k8s-breakglass/pull/1817))

### Behaviour changes

- DebugSession renewal now enforces the activation defaults when the resolved
  template has no `constraints` block or leaves `maxDuration`/`maxRenewals`
  unset: at most 3 renewals and a total lifetime of `4h` from
  `status.startsAt`. Previously such sessions, including those created from the
  debug-session catalogue chart, could be renewed without limit. Set explicit
  template constraints if longer sessions are needed.

### Dependencies

- go: Bump github.com/aws/aws-sdk-go-v2/service/s3 ([#1818](https://github.com/telekom/k8s-breakglass/pull/1818))
- Bump softprops/action-gh-release ([#1819](https://github.com/telekom/k8s-breakglass/pull/1819))

## [0.3.0-rc.25] - 2026-12-02

### Fixes

- storage-debug: resolve code-scanning alerts in kubestr image ([#1815](https://github.com/telekom/k8s-breakglass/pull/1815))
- ui: Show "starting now" for scheduled sessions past their start ([#1799](https://github.com/telekom/k8s-breakglass/pull/1799))

### Docs

- Drop the bearer token from webhook kubeconfig examples ([#1814](https://github.com/telekom/k8s-breakglass/pull/1814))

### Dependencies

- npm: Bump humanize-duration ([#1813](https://github.com/telekom/k8s-breakglass/pull/1813))

## [0.3.0-rc.24] - 2026-12-02

### Breaking changes

- debug: Constrain Pod Copy namespace and image policy ([#1803](https://github.com/telekom/k8s-breakglass/pull/1803))
- Go API of `github.com/telekom/k8s-breakglass/pkg/bgctl/client`:
  `InjectEphemeralContainerRequest.SecurityContext` is now
  `*corev1.SecurityContext` instead of `map[string]interface{}`. Callers that
  built the map must build a `corev1.SecurityContext`; the JSON sent to the
  hub is unchanged (#1667).
- Pod copies now require the configured target namespace to equal the source
  namespace. The unchanged `debug-copies` default no longer permits copying
  pods from other namespaces; configure templates for the intended source
  namespaces before upgrading.
- Non-privileged ephemeral containers now default omitted
  `allowPrivilegeEscalation` to `false`; image allowlist glob suffixes are
  enforced for digest references (#1803).

### Upgrade notes

- Local diagnostic artifact storage can now be provisioned through a supported path (#1659):
  - `breakglass artifacts provision` provisions an empty volume from the controller config.
  - The opt-in kustomize component `config/components/artifact-local-provision` runs it as a one-shot Job.

  Controller startup still never provisions, so empty, replaced or repointed volumes keep failing closed. Volumes that are already provisioned are unaffected.
  The local backend's `stagingDir` must be on the artifact volume (for example `/artifacts/uploads`). The command prepares it before it writes the sentinels.
- Terminal recording credential rotation can now be blue/green (TCAAS-1633):
  - New config `artifacts.credentialRotationGrace` (for example `30s`, maximum `15m`) keeps running streams on the retired credential generation until the grace deadline; new streams bind to the new generation immediately.
  - The default `0s` keeps today's behaviour: rotation aborts running streams. No action is needed on upgrade.
- The controller has the flags `--log-level` (`LOG_LEVEL`: `debug`, `info`,
  `warn`, `error`) and `--log-format` (`LOG_FORMAT`: `json`, `console`). The
  defaults, `info` and `json`, keep the current output. `--debug` is
  deprecated: it still means `--log-level=debug --log-format=console`, but
  `--debug` with `--log-format=json` now gives debug logs as JSON, and
  `--debug` with another `--log-level` stops the controller at startup.
  Replace `--debug` with `--log-level=debug` (JSON) or
  `--log-level=debug --log-format=console`. The JSON fields are documented in
  `docs/logging-and-debugging.md`.
- `docs/logging-reference.md` lists what each program logs at which level.
  `make test` fails when its generated message catalogue is out of date; run
  `go run ./hack/logref` after changing a log call.
- A panic in an HTTP handler is now logged as `[Recovery from panic]` with
  `error`, `cid`, `method` and `path`, without the request dump that included
  the request headers. client-go (klog) and Go standard-library log output now
  goes through the controller logger and uses `--log-format`.
- `bgctl` and `cluster-validator` take `--log-level` and `--log-format`
  (`LOG_LEVEL`, `LOG_FORMAT`). `bgctl` logs to stderr at `warn` in the
  `console` format by default; `--verbose` now means `--log-level=debug`, and
  its request lines use the logger format instead of `[DEBUG] [bgctl] …`.
  `cluster-validator` keeps its `cluster-validator: <error>` output (format
  `text`) by default.
- The controller no longer samples its logs. The `json` format used to keep
  only the first 100 identical lines per second and then every 100th, which
  dropped repeated authorization decisions and `audit_event` lines. Lines of
  the Go standard `log` package (for example `http: TLS handshake error`) are
  now JSON lines at `warn` with the logger name `stdlog`.
- The HTTP access log is now the controller's `http_request` line only, with
  `ip` and `user_agent` added. The `gin-contrib/zap` line, which logged the raw
  query string (OIDC `code`/`state`, approval-link `token`), is gone, and an
  `http_request` line is also written when a handler panics. The request mail
  subject (requester and group) is logged only as `subjectLength`. gRPC
  warnings and errors go through the controller logger.
- The node-maintenance `kexec-action`, `network-action` and `service-action`
  and the artifact collector `copier` and `uploader` read `LOG_LEVEL` and
  `LOG_FORMAT`. `LOG_FORMAT=json` writes their error line as JSON; the default
  output is unchanged.
- Mounted-volume storage diagnostics now require a writable filesystem with
  Linux `O_TMPFILE` support. The checks use an anonymous scratch file and
  leave no named scratch entries. `--dry-run` still works on unsupported
  filesystems (#1808).
- Apply the CRDs before the controller: `DebugSessionArtifact`
  `spec.recording.formatVersion` now accepts `2`. New terminal recordings use
  framing version 2 with monotonic per-frame timing and resize frames; version 1
  artifacts remain verifiable. New `bgctl debug terminal` and
  `bgctl debug recordings list|get|verify|export` commands (#1486).
- Apply the CRDs before the controller: `DebugSessionTemplate` has the new
  opt-in field `trafficMirror` and `DebugSession` the new `spec.trafficMirror`
  and `status.trafficMirror` (session-scoped traffic mirroring). Mirror Pods
  run in the existing `breakglass-node-maintenance` namespace with `hostPID`
  and `NET_ADMIN`, `SYS_ADMIN`, `SYS_PTRACE`; admit them there before
  enabling a template. `--disable-traffic-mirror` refuses new mirrors.
- The SubjectAccessReview webhook can be served on a dedicated mTLS listener,
  `server.webhook.listenAddress`, with its own `clientAuth`/`clientCAFile`.
  Under `clientAuth: require` the kube-apiserver client certificate must name
  the cluster in the request path, else the request gets 403: one of its DNS
  SANs must equal the cluster name exactly, or, only for a certificate without
  a subjectAltName extension, its CN must. `requireCommonNameMatch:
  false` is a transitional escape.
  `disableOnMainListener: true` removes the webhook from the main listener.
  Unset `server.webhook` keeps today's behaviour.

- The controller now stops when the HTTP server cannot bind
  `server.listenAddress` (or `server.webhook.listenAddress`) instead of
  logging the error and running without the listener.

### Behaviour changes

- Audit events carry `schemaVersion: "v1"` and conform to the published JSON
  Schema `api/audit/v1/audit-event.schema.json` (docs/audit-event-schema.md).
  Batched Kafka writes now carry the same `actor` and `correlation-id` headers
  as single writes, and every record has a `schema-version` header (TCAAS-1625).
- Audit sinks no longer drop a batch when a broker outage outlasts the retry
  window (#1538). The worker retains the batch and retries it every
  `queue.retryMaxBackoffMillis` until the sink recovers; only events that no
  longer fit in the queue are dropped and counted (`queue_full`,
  `enqueue_timeout`). The new gauge `breakglass_audit_events_retained` shows
  the held events. Apply the CRDs before the controller: `AuditConfig` has the
  new field `queue.dropAfterRetryWindow`. Setting it to `true` restores the
  earlier drop behaviour; it is a transitional escape hatch and will be
  removed in a future release.
- A reload that replaces the audit pipeline (changed AuditConfig, rotated
  Secret) hands the events the old pipeline still holds to the sink with the
  same AuditConfig, sink type, sink name and destination in the new pipeline instead of dropping them
  as `shutdown`; events still in the old manager's ingress queue move to the
  new manager. Only sinks removed by the reload still drop them.
- Permanent delivery failures no longer drop a whole batch: the batch is
  halved down to single events and only the failing event is dropped, with
  reason `rejected` (webhook HTTP 413/422, Kafka records or record lists too
  large or invalid), `serialization` or `panic` (a sink panic that persists
  past the retry window; panics are now logged with their stack). Webhook HTTP
  400 stays retryable.
- A panic in a sink write during a half-open circuit-breaker probe no longer
  leaves the breaker stuck reporting "circuit breaker is open" after the broker
  recovers; Kafka writer panics are returned as errors (TCAAS-1614).
- The controller audits BreakglassEscalation changes as `escalation.created`,
  `escalation.updated` and `escalation.deleted`, and the authorization webhook
  emits `debug_session.attached` when a DebugSession authorizes exec, attach
  or port-forward into one of its pods. Both have structured schemas in
  `api/audit/v1` and are never sampled; exclude them per sink with
  `eventTypes` or `filtering.excludeEventTypes` (TCAAS-1625).
- Auxiliary resources with a persisted create intent but no recorded UID are
  no longer adopted or recreated on retry. After an interrupted create, an
  operator must investigate and resolve the residual before using the cleanup
  acknowledgement procedure; see `docs/debug-session-cleanup.md` (#1805).
- `bgctl debug kubectl inject` now sends a security context. It sets
  `allowPrivilegeEscalation: false` unless the template allows privileged
  containers; when the session template requires non-root (or the session
  cannot be read) it also sets `runAsNonRoot: true`, `runAsUser` and
  `runAsGroup` `65534`, drops all
  capabilities and uses the `RuntimeDefault` seccomp profile, so injecting into
  `requireNonRoot` templates works without flags. New flags `--run-as-non-root`,
  `--run-as-user`, `--run-as-group`, `--allow-privilege-escalation`,
  `--add-capabilities`, `--drop-capabilities` and `--security-context-file`
  change it; `--default-security-context=false` restores the old behaviour.
  Policy rejections now show the template policy and the context sent (#1666).
- DebugSession activation now fails before the first target write when a
  required auxiliary resource needs an API the target cluster does not serve
  (for example a Kyverno `PolicyException` on a cluster without Kyverno). A
  client-side `NoMatch` on create counts as a definitive rejection, so no
  cleanup residual is left behind. Before, cleanup retried such sessions every
  5 seconds without end. Cleanup still never infers deletion from discovery:
  recorded objects and unresolved create intents of an uninstalled kind stay
  residuals until an operator retires them with the new
  `DebugSessionCleanupAcknowledgement` resource, which emits
  `debug_session.cleanup_acknowledged` (#1663).
- Creating a `DebugSessionCleanupAcknowledgement` requires RBAC `create` on
  the new resource; the new ClusterRole
  `breakglass-debugsession-cleanup-acknowledger` (`debugsession-cleanup-acknowledger`
  plus the `config/base` kustomize name prefix) is bound to nobody.
  Applied acknowledgements carry a retention finalizer: when uninstalling,
  end sessions through the API and wait for their cleanup, then delete the
  sessions, then the acknowledgements, then the controller (see
  `docs/installation.md#uninstalling-breakglass`). On Kubernetes 1.30+, add the optional kustomize component
  `config/components/cleanup-acknowledgement-policy`: its
  ValidatingAdmissionPolicy enforces `acknowledgedBy` in the API server, even
  before the webhook is deployed. Acknowledgements are processed only while their validating webhook
  is active for CREATE and UPDATE with `failurePolicy: Fail`; it also keeps
  the acknowledgement spec immutable on hubs without CEL validation. An acknowledgement by the session's
  requester, approver or a participant is rejected (#1663).
- Upgrade order: apply the CRDs (the new
  `debugsessioncleanupacknowledgements` CRD and the DebugSession status field
  `cleanupAcknowledgements`) before the controller. An older DebugSession CRD
  prunes the field; the controller then logs an error and keeps no
  provenance record on the session until the CRD is updated (#1663).
- Failed cleanup backs off exponentially up to 5 minutes and emits
  `debug_session.cleanup_failed` once per distinct residual set instead of on
  every attempt. To restore the previous behaviour, use the transitional
  opt-outs `--disable-debug-session-unserved-kind-handling` (preflight) and
  `--disable-debug-session-cleanup-backoff` (#1663).
- Sessions already in `CleanupFailed` when you upgrade emit one more
  `debug_session.cleanup_failed`, because their condition message predates the
  residual-set digest. Their next retry then waits the full 5-minute backoff,
  since they have been failing since before the upgrade (#1663).
- Sessions created, joined or approved before this version have no recorded
  party identities, so four-eyes cannot compare them fully: every cleanup
  acknowledgement for them is rejected (fail closed), including sessions
  already in `CleanupFailed`. To retire residuals of such a session, run the
  controller with `--allow-legacy-identity-cleanup-acknowledgement`, which
  compares only the identities that were recorded, create the
  acknowledgement, wait until its `status.phase` is `Applied` (each
  acknowledgement is decided once; without the flag it is rejected), then
  remove the flag again (#1663).
- Downgrading: older controllers never remove the
  `breakglass.t-caas.telekom.com/cleanup-acknowledgement-retention` finalizer
  from Applied acknowledgements, so deleting an acknowledgement or its
  namespace hangs. Remove the finalizer by hand as described in
  `docs/installation.md#uninstalling-breakglass`. First make sure the
  acknowledgement entry is gone from the breakglass
  ValidatingWebhookConfiguration (`kubectl apply` of the older manifests
  removes it; other tooling may not): the older controller does not serve it,
  and with `failurePolicy: Fail` it rejects the finalizer removal (#1663).
- Debug session cards with the same state and start time now sort by name
  instead of depending on API response order. State priority and
  newest-first start ordering are unchanged.
- Escalations targeting multiple clusters now appear as one card with a target
  cluster selector and cluster-specific session actions. Target names remain
  visible on the card, with an expandable list for scopes larger than two.
- PR screenshot checks compare fresh base/head captures and publish bounded
  inline pixel-difference previews through a trusted reporting workflow.
- Keycloak approver group sync now resolves a configured approver group only by its exact, case-sensitive name. Group names such as ZAM roles that differ only in case are distinct identities. A configured name that matches more than one group, including a same-named nested subgroup, fails closed with the `ApproverGroupAmbiguous` event: cached members are removed and the group is stored as an empty `status.approverGroupMembers` list, so nobody can approve through it, not even by token group claim. A group that exists only as a nested subgroup is not resolved and is reported as not found.
- New opt-in flag `--require-synced-approver-groups` (`BREAKGLASS_REQUIRE_SYNCED_APPROVER_GROUPS`, default off): approval through an approver group is denied (HTTP 403) until its members have been synced, instead of falling back to token or cluster groups. It closes the window before the first sync at the cost of possible lockout until that sync succeeds.
- When identity provider discovery fails, the escalation status updater keeps the last synced, provider-scoped approver status and reports `ApprovalGroupMembersResolved=False` (`GroupSyncFailed`) instead of switching to the legacy resolver.
- Transitional opt-out: `kubernetes.approverGroupCaseInsensitiveFallback: true` accepts a unique case-insensitive match when no exact match exists. It never restores first-match resolution; several candidates still fail closed. It will be removed in a future release.
- Recorded terminals no longer re-check authority with live API reads on every
  read and write. Input and output are admitted on a live check at most one
  second old; the stream still checks live every 500 ms and ends on the first
  failed check. A revocation now stops recorded terminal I/O within one second
  of being visible to the controller instead of on the next write. Set
  `artifacts.terminalRecordingStrictAuthorization: true` to keep the previous
  per-write checks, at the cost of throughput (about 20 KiB/s in Kind) (#1761).
- A recorded stream that loses output is never published as complete: a failed
  authority check inside the stream copy, a failed client read or write, or a
  target connection that ends without its final status (output in flight when
  the command exited) now ends the stream and publishes the recording
  incomplete with the audited `abortReason` of the fence that failed,
  `authority_check_failed`, `transport_failed` or `output_truncated` (#1760,
  #1761). A client that disconnects mid-write is usually audited as
  `transport_failed` instead of `client_disconnected`.
- A live authority check that could not complete (for example a timed-out read
  of the session, stream claim or target Pod) is audited as
  `authority_check_failed` instead of `session_authority_changed`,
  `lease_changed` or `expired`.
- Terminal recording (`DebugSessionTemplate.spec.audit.enableTerminalRecording`)
  now works end to end on the server: the controller publishes the connection
  credential generation bound to all hub credential and trust inputs of the
  target ClusterConfig and rotates it when any of them changes (including
  metadata-only updates, which abort active recorded streams). Streams require
  an enabled `AuditConfig` and emit `debug_session.terminal_recording_started`,
  `_finalized`, `_failed` and `_accessed` audit events. Templates without the
  flag are unchanged; ClusterConfigs without a credential Secret and
  controllers without an artifact backend or audit pipeline still fail closed
  (#1486).
- The HTTPS server reloads `server.tlsCertFile`/`server.tlsKeyFile` and
  `server.clientCAFile` when they change, so a rotated certificate or client
  CA is used for new connections without a pod restart. Set
  `server.tlsReloadDisabled: true` to keep reading them once at startup; this
  opt-out is transitional and will be removed in a future release.
- The UI ends its session when the identity provider session ends (OIDC
  Session Management through `check_session_iframe`); before, it stayed signed
  in until the access token expired. Where the browser hides the identity
  provider cookie from the iframe (blocked third-party cookies), the UI keeps
  the previous behaviour and logs a warning. Set `frontend.monitorSession:
  false` to turn monitoring off; this opt-out is transitional and will be
  removed in a future release. See `docs/configuration-reference.md`.

### Features

- debug: streaming ingress component and trailer-free terminal recording status ([#1744](https://github.com/telekom/k8s-breakglass/pull/1744))
- debug: blue/green connection credential rotation with bounded grace ([#1753](https://github.com/telekom/k8s-breakglass/pull/1753))
- artifacts: configurable terminal recording limits ([#1742](https://github.com/telekom/k8s-breakglass/pull/1742))
- debug: opt-in incremental flush of terminal recordings ([#1737](https://github.com/telekom/k8s-breakglass/pull/1737))
- Opt-in incremental flush of terminal recordings
  (`artifacts.terminalRecordingSegmentBytes`, default off): the recording is
  persisted in segments while the stream runs, which bounds per-stream memory.
  After a controller crash the artifact controller publishes the committed
  prefix as incomplete evidence and audits it with `recovered: true`. The audit
  schema gains the optional `recovered` field and the `flush` stage (#1737).
- Recorded terminals through ingress-nginx: the opt-in kustomize component
  `config/components/streaming-ingress` sets the streaming annotations (and
  disables the HTTPRoute timeouts with Gateway API). The controller names the
  recording in the new response header `X-Breakglass-Recording-Pending-ID`, and
  `bgctl debug terminal` reads the outcome from the recording listing when a
  proxy drops the response trailers. Also set `client-body-timeout` in the
  ingress-nginx ConfigMap (#1744).
- New optional `artifacts.terminalRecordingMaxBytes` and
  `artifacts.terminalRecordingMaxConcurrent` settings make the terminal
  recording size cap and per-replica concurrent stream limit configurable.
  Defaults keep current behaviour (`uploadMaxBytes`, 2 streams); out-of-range
  values are rejected at startup (#1741, #1742).

### Security

- DebugSession API responses omit audit destinations, including webhook URLs and headers; audit delivery configuration remains unchanged (#1801).
- DenyPolicy rules now cover collection requests when the collection could
  include a restricted resource name or namespace. Scope namespace-filtered
  rules to the resource kinds they protect to avoid blocking unrelated
  cluster-scoped collections (#1806).
- Admission now rejects `BreakglassSession` and `DebugSession` creation by
  callers with only ordinary `create` permission. Creation also requires the
  custom `set-requester` RBAC verb, checked with a `SubjectAccessReview`;
  `cluster-admin` qualifies through its wildcard. Before, a principal with
  direct create permission could submit a forged requester identity
  (GHSA-g98p-3vfv-7jvg). The generated controller role grants this verb. Split
  API and webhook deployments with different service accounts must grant the
  API's service account `set-requester`; other automation that created
  sessions directly must use the REST API or receive the explicit verb (#1809).

### Fixes

- debug: make connection lease cleanup successor-safe ([#1746](https://github.com/telekom/k8s-breakglass/pull/1746))
- debug: retry post-stream authority probe before marking a recording incomplete ([#1736](https://github.com/telekom/k8s-breakglass/pull/1736))
- debug: never mark a terminal recording complete after lost output; cache transport authority ([#1762](https://github.com/telekom/k8s-breakglass/pull/1762))
- frontend: group escalation targets into one selectable card ([#1791](https://github.com/telekom/k8s-breakglass/pull/1791))
- audit: Keep destination credentials out of diagnostics ([#1802](https://github.com/telekom/k8s-breakglass/pull/1802))
- policy: Enforce scoped denies on collection requests ([#1806](https://github.com/telekom/k8s-breakglass/pull/1806))
- api: Redact resolved audit destinations ([#1801](https://github.com/telekom/k8s-breakglass/pull/1801))
- webhook: Recheck session authorization after Pod lookup ([#1804](https://github.com/telekom/k8s-breakglass/pull/1804))
- debug: Refuse UID-less auxiliary resource adoption ([#1805](https://github.com/telekom/k8s-breakglass/pull/1805))
- release: Bind signatures to verified artifact digests ([#1807](https://github.com/telekom/k8s-breakglass/pull/1807))
- storage: Pin benchmark scratch file identity ([#1808](https://github.com/telekom/k8s-breakglass/pull/1808))
- security: require requester RBAC for direct session creation ([#1809](https://github.com/telekom/k8s-breakglass/pull/1809))
- frontend: Stabilize debug session ordering and screenshot clocks ([#1812](https://github.com/telekom/k8s-breakglass/pull/1812))
- frontend: show approved scheduled sessions as scheduled and allow cancelling them ([#1798](https://github.com/telekom/k8s-breakglass/pull/1798))
- security: Resolve open gosec code-scanning alerts ([#1797](https://github.com/telekom/k8s-breakglass/pull/1797))
- A terminal recording stream whose input or output can no longer be recorded
  (byte limit reached) now ends at once with incomplete evidence, instead of
  leaving the target running with its output silently dropped until the session
  expired (#1742).

### CI, build and tests

- gate public reference-usage lane on PR, main and releases ([#1739](https://github.com/telekom/k8s-breakglass/pull/1739))
- release: harden Artifactory mirror job ([#1735](https://github.com/telekom/k8s-breakglass/pull/1735))
- debug: generic DebugSession acceptance matrix and gap tests ([#1754](https://github.com/telekom/k8s-breakglass/pull/1754))
- artifacts: map acceptance bullets to named tests and add missing ones ([#1750](https://github.com/telekom/k8s-breakglass/pull/1750))
- release: machine-checked artifact inventory and negative gate tests ([#1748](https://github.com/telekom/k8s-breakglass/pull/1748))
- debug: controller rollover with an active session; document lease coverage ([#1756](https://github.com/telekom/k8s-breakglass/pull/1756))
- e2e: Retry the cert-manager manifest download ([#1800](https://github.com/telekom/k8s-breakglass/pull/1800))
- Resolve frontend audit and image metadata warnings ([#1811](https://github.com/telekom/k8s-breakglass/pull/1811))

### Docs

- link the IdP escalated-group rejection and network flows from the checklist and best practices ([#1721](https://github.com/telekom/k8s-breakglass/pull/1721))
- logging: name the data subject of every personal-data log field ([#1758](https://github.com/telekom/k8s-breakglass/pull/1758))
- catalogue: Clarify restricted packet capture ([#1795](https://github.com/telekom/k8s-breakglass/pull/1795))

### Dependencies

- utils: Bump k8s.io/klog/v2 in /utils/images/storage-debug/kubestr ([#1725](https://github.com/telekom/k8s-breakglass/pull/1725))
- utils: bump storage-debug kubestr k8s.io modules together ([#1728](https://github.com/telekom/k8s-breakglass/pull/1728))
- npm: Bump vue-router in /frontend in the vue-ecosystem group ([#1729](https://github.com/telekom/k8s-breakglass/pull/1729))
- utils: Bump go.yaml.in/yaml/v2 ([#1731](https://github.com/telekom/k8s-breakglass/pull/1731))
- go: Bump sigs.k8s.io/apiserver-network-proxy/konnectivity-client ([#1732](https://github.com/telekom/k8s-breakglass/pull/1732))
- npm: Bump the npm-minor-patch group in /frontend with 3 updates ([#1733](https://github.com/telekom/k8s-breakglass/pull/1733))
- go: Bump github.com/telekom/t-caas-go-library ([#1734](https://github.com/telekom/k8s-breakglass/pull/1734))
- utils: Bump cloud.google.com/go/compute/metadata ([#1730](https://github.com/telekom/k8s-breakglass/pull/1730))
- npm: Bump @vue/test-utils in /frontend in the vue-ecosystem group ([#1759](https://github.com/telekom/k8s-breakglass/pull/1759))
- npm: Bump postcss-html in /frontend in the npm-minor-patch group ([#1766](https://github.com/telekom/k8s-breakglass/pull/1766))
- go: Bump github.com/telekom/t-caas-go-library ([#1767](https://github.com/telekom/k8s-breakglass/pull/1767))
- go: Bump sigs.k8s.io/controller-runtime ([#1765](https://github.com/telekom/k8s-breakglass/pull/1765))
- go: Bump github.com/grpc-ecosystem/grpc-gateway/v2 ([#1768](https://github.com/telekom/k8s-breakglass/pull/1768))
- Bump actions/setup-go ([#1769](https://github.com/telekom/k8s-breakglass/pull/1769))
- npm: Bump the npm-minor-patch group in /frontend with 3 updates ([#1770](https://github.com/telekom/k8s-breakglass/pull/1770))
- tools: Bump the go-tools-minor-patch group across 2 directories with 2 updates ([#1771](https://github.com/telekom/k8s-breakglass/pull/1771))
- utils: Bump golang.org/x/tools ([#1776](https://github.com/telekom/k8s-breakglass/pull/1776))
- utils: Bump golang.org/x/net ([#1773](https://github.com/telekom/k8s-breakglass/pull/1773))
- utils: Bump github.com/go-openapi/jsonpointer ([#1775](https://github.com/telekom/k8s-breakglass/pull/1775))
- Bump the actions-minor-patch group with 3 updates ([#1777](https://github.com/telekom/k8s-breakglass/pull/1777))
- go: Bump the go-minor-patch group with 7 updates ([#1772](https://github.com/telekom/k8s-breakglass/pull/1772))
- npm: Bump vue in /frontend in the vue-ecosystem group ([#1778](https://github.com/telekom/k8s-breakglass/pull/1778))
- npm: Bump the npm-minor-patch group in /frontend with 2 updates ([#1779](https://github.com/telekom/k8s-breakglass/pull/1779))
- Bump github/codeql-action/upload-sarif ([#1781](https://github.com/telekom/k8s-breakglass/pull/1781))
- go: Bump k8s.io/streaming ([#1783](https://github.com/telekom/k8s-breakglass/pull/1783))
- go: Bump the go-minor-patch group across 1 directory with 3 updates ([#1782](https://github.com/telekom/k8s-breakglass/pull/1782))
- go: Bump github.com/quic-go/quic-go ([#1784](https://github.com/telekom/k8s-breakglass/pull/1784))
- go: Bump the kubernetes group with 8 updates ([#1786](https://github.com/telekom/k8s-breakglass/pull/1786))
- npm: Bump the vue-ecosystem group in /frontend with 2 updates ([#1787](https://github.com/telekom/k8s-breakglass/pull/1787))
- Bump the actions-minor-patch group across 1 directory with 3 updates ([#1789](https://github.com/telekom/k8s-breakglass/pull/1789))
- go: Bump the go-minor-patch group with 12 updates ([#1790](https://github.com/telekom/k8s-breakglass/pull/1790))
- npm: Bump the npm-minor-patch group across 1 directory with 4 updates ([#1788](https://github.com/telekom/k8s-breakglass/pull/1788))
- docker: Bump postgres in /config/samples ([#1774](https://github.com/telekom/k8s-breakglass/pull/1774))
- go: Bump the go-minor-patch group with 11 updates ([#1794](https://github.com/telekom/k8s-breakglass/pull/1794))
- npm: Bump eslint in /frontend in the npm-minor-patch group ([#1792](https://github.com/telekom/k8s-breakglass/pull/1792))
- security: Refresh gosec tool dependency floors ([#1796](https://github.com/telekom/k8s-breakglass/pull/1796))
- npm: Bump cross-spawn ([#1810](https://github.com/telekom/k8s-breakglass/pull/1810))

## [0.3.0-rc.20] - 2026-11-07

### Fixes

- debug: revalidate artifact read authorization on concurrent session writes ([#1597](https://github.com/telekom/k8s-breakglass/pull/1597))
- frontend: bump minimatch to 11.0.1 for GHSA-g3hv-75wg-m249 ([#1593](https://github.com/telekom/k8s-breakglass/pull/1593))
- resolve code quality findings ([#1591](https://github.com/telekom/k8s-breakglass/pull/1591))
- utils: patch musl, zlib and x/net CVEs in utility images ([#1601](https://github.com/telekom/k8s-breakglass/pull/1601))

### CI, build and tests

- fix CI on ubuntu-26.04 runners ([#1595](https://github.com/telekom/k8s-breakglass/pull/1595))
- oidc: deflake JWKS rotation after authenticator eviction ([#1589](https://github.com/telekom/k8s-breakglass/pull/1589))
- pin unpinned dependency in security workflow ([#1590](https://github.com/telekom/k8s-breakglass/pull/1590))
- deflake network-diagnostics host trace fixture ([#1596](https://github.com/telekom/k8s-breakglass/pull/1596))
- gate merges on all checks and auto-merge green dependabot PRs ([#1594](https://github.com/telekom/k8s-breakglass/pull/1594))
- shard kind E2E suites and start them right after the image build ([#1599](https://github.com/telekom/k8s-breakglass/pull/1599))

### Dependencies

- bump github/codeql-action/upload-sarif ([#1588](https://github.com/telekom/k8s-breakglass/pull/1588))
- go: bump the go-minor-patch group with 4 updates ([#1587](https://github.com/telekom/k8s-breakglass/pull/1587))
- bump golang.org/x/crypto for GO-2026-5932 ([#1592](https://github.com/telekom/k8s-breakglass/pull/1592))
- npm: bump the npm-minor-patch group across 1 directory with 5 updates ([#1600](https://github.com/telekom/k8s-breakglass/pull/1600))

## [0.3.0-rc.19] - 2026-11-05

### Fixes

- keep empty bindings and disabled configuration ready ([#1581](https://github.com/telekom/k8s-breakglass/pull/1581))
- A `DebugSessionClusterBinding` whose cluster or template selector matches
  nothing now reports `Ready=True` with `NoClustersMatched` or
  `NoTemplatesMatched` and clears its stale resolved references. Stage-
  partitioned catalogues therefore install through Helm/Flux on hubs that do
  not host every target stage. Missing explicit references, invalid selectors,
  and resolution errors still report `Ready=False`. Intentionally disabled
  `IdentityProvider`, `MailProvider`, and `AuditConfig` resources also report
  `Ready=True` with their disabled reason while remaining inactive (#1581).

## [0.3.0-rc.15] - 2026-10-23

### Upgrade notes

- Development tooling now uses Kustomize v5.8.3. Its Go 1.27 requirement is
  already satisfied by the repository's Go 1.27.3 source floor. This updates
  the Kustomize portion of the recurring tool report in issue #629 without
  changing the rendered default deployment.
- Refresh the workload-debug DNS tools to the available Alpine 3.24
  `bind-tools=9.20.30-r0` package. The repository no longer supplies the
  previously pinned revision, which prevented utility-image builds.

### Behaviour changes

- `bgctl escalation list`, `get` and `list-clusters` now provide descriptive
  help and runnable examples without requiring an authenticated context.
  This addresses the escalation-help portion of issue #544; API behavior,
  permissions and output formats are unchanged.

### Security

- Use GitHub Dependabot for all supported dependency manifests, including the
  previously missing E2E fixture directory. Tool literals, system-package
  revisions and embedded source images still require explicit manual review.
- Keep vulnerability scan findings advisory and disable automatic issue
  closure while preserving stale labels.

### Fixes

- audit: update the drop metric before the health counter ([#1548](https://github.com/telekom/k8s-breakglass/pull/1548))
- bgctl: add actionable escalation command help and examples
- ci: restore utility builds and report advisory security scans
- A queued audit sink now updates `breakglass_audit_events_dropped_total` before
  the dropped count in its health status. A reader that sees the new count also
  sees the metric. Delivery is unchanged (#1548).

### CI, build and tests

- audit: prove sink independence without scheduler timing

### Dependencies

- go: bump github.com/shopspring/decimal ([#1549](https://github.com/telekom/k8s-breakglass/pull/1549))
- update Kustomize to v5.8.3
- npm: bump jose in /frontend in the npm-minor-patch group ([#1555](https://github.com/telekom/k8s-breakglass/pull/1555))
- go: bump the go-minor-patch group across 1 directory with 2 updates ([#1554](https://github.com/telekom/k8s-breakglass/pull/1554))

## [0.3.0-rc.14] - 2026-10-21

### Upgrade notes

- `DebugSessionTemplate` has the new optional field `spec.toolbox` (`image`,
  `mountPath`), and `DebugSession` snapshots it. Apply the CRDs before the
  controller. The digest-pinned image is mounted read-only as a Kubernetes
  image volume (KEP 4639, GA in Kubernetes 1.36) at `mountPath` (default
  `/opt/breakglass/toolbox`) into workload containers, the node debug container
  and the pod-copy debugger, and `BREAKGLASS_TOOLBOX` names the path. Target
  API servers 1.31 to 1.34 with the ImageVolume gate off drop the volume, and
  the session starts without the toolbox; API servers older than 1.31 reject
  the pod, so do not set a toolbox for such clusters. Every node must be able
  to pull the image. Restricted catalogue profiles reject `spec.toolbox` (#1505).
- Typed admission recipes (default off): `DebugSessionTemplate` has the new
  optional field `spec.admissionRecipe` with the actions `policy-audit`
  (Kyverno `ValidatingPolicy` `validationActions` `Deny` to `[Audit]`) and
  `webhook-fail-open` (one webhook `failurePolicy` `Fail` to `Ignore`). The
  controller applies the change for an independently approved session on
  allowlisted targets only, refuses targets whose live labels match
  `deniedTargetLabels`, persists the original value before each write, reports
  drift without overwriting it, and reverts on terminate, failure, expiry and
  session deletion (finalizer). New audit events
  `debug_session.admission_recipe.{applied,drift,reverted}` and the metric
  `breakglass_admission_recipe_operations_total`. Apply the CRDs before the
  controller, and grant the ClusterConfig identity `get` and `update` on the
  allowlisted policies and webhook configurations (see the docs). See
  `docs/admission-recipes.md` (#1506).
- Typed platform hotfix API (default off): `DebugSessionTemplate.spec.hotfix`
  (operator profile with payload types, path allowlist, restartable units,
  static Pods, host containers, rollout and lifetime limits, and a `suspended`
  switch), the `DebugSession.spec.hotfix` stage request (plan, apply, rollback,
  reconfirm, close) and the new namespaced `HotfixRecord` CRD, whose recorded
  change is immutable. Apply the CRDs before the controller. Validation pins
  every source by digest or SHA-256, allows HTTPS sources without credentials
  only, enforces a hard path denylist, restricts sed and unified-diff patches,
  caps lifetimes and binds an apply to the plan hash of a reviewed plan. See
  `docs/hotfix.md` (#1508).
- Apply the CRDs server-side (`kubectl apply --server-side --force-conflicts`;
  Flux and Helm already do). With the hotfix fields the `DebugSession` CRD is
  larger than the 256 KiB `last-applied-configuration` annotation of a
  client-side `kubectl apply`, which the API server refuses ("metadata.annotations:
  Too long"). `make install` and `make deploy` now apply server-side (#1508).
- Typed node-maintenance network repair accepts the actions `link-cycle` and
  `restart-autonegotiation` (exact Node and interface only; neighbour, bridge,
  VLAN, VRF and `entryMAC` must be empty, and `dryRun` is rejected). The action
  enum in the CRDs changes, so apply the CRDs before the controller. The
  node-maintenance image refuses both link actions on an interface that a
  default route uses, directly or through a bond, VLAN, bridge or VRF on top of
  it, in any routing table; use an image built from this release for these
  profiles (#1510).
- `DebugSessionTemplate` has the new optional fields
  `kubectlDebug.ephemeralContainers.securityContext` and
  `kubectlDebug.podCopy.securityContext`. Apply the CRDs before the controller.
  For ephemeral containers each field set on the template replaces the
  requested value, and the result is still validated against `allowPrivileged`,
  `maxCapabilities` and `requireNonRoot`; for pod copies the security context
  is set on the added `debugger` container. Templates can set
  `readOnlyRootFilesystem: true` and then pass read-only root filesystem
  admission policies without a policy exception. Unset fields keep the previous
  behaviour. See `docs/debug-session.md#template-security-context` (#1511).
- The controller runs the `plan`, `apply` and `rollback` stages of platform
  hotfix sessions: one single-attempt executor Pod per node, canary and batch
  layout with control-plane nodes one at a time, health gates (node
  conditions, control-plane Pods, API server `/readyz`) and soak time, a
  per-cluster and per-node Lease, synchronous critical audit events, the
  `HotfixRecord` drift record and node annotations. A failed node, a failed
  gate, a suspended template or an expiring session stops the rollout. Every
  stage needs an independent approver. Use a node-maintenance image from this
  release (it adds `hotfix-action`) (#1512).
- Platform hotfix records have a lifecycle: `reconfirm` and `close` sessions,
  and a `HotfixRecord` reconciler that keeps `Expiring`, `Expired`, `Reverted`
  and `Uncovered` current (alerts only, never a rollback). New metrics
  `breakglass_hotfix_active`, `breakglass_hotfix_expires_timestamp_seconds`,
  `breakglass_hotfix_uncovered_nodes` and `breakglass_hotfix_reverted_nodes`;
  `config/samples/prometheusrule-hotfix.yaml` is an example alert rule (#1513).
- Typed node-maintenance `action: service-restart` restarts one allowlisted
  host systemd unit (`containerd.service`, `kubelet.service`, `cra.service`) on
  a cordoned and drained worker Node. The executor has no capabilities and
  reaches systemd only through its private socket (read-only `Socket`
  hostPath) with a fixed `RestartUnit` call. The controller then recreates the
  template's `restartPods` on the Node once and requires a Ready Node and Ready
  replacements before it uncordons; anything else keeps the Node cordoned with
  the advisory to replace it. The new action and its template fields need the
  updated CRDs and a node-maintenance image from this release. See
  `docs/node-maintenance-controller.md#service-restart-profiles` (#1519).
- Typed node-maintenance `action: module-load` loads one allowlisted kernel
  module (exact name, no parameters other than kernel command-line
  `module.param=` values) of the running kernel until the next
  reboot. The executor adds only `SYS_MODULE` and reads the host module tree
  from a read-only `/lib/modules` hostPath; modprobe runs with
  `--ignore-install` and an empty configuration directory (the node's own
  `modprobe.d` does not apply), and the name must resolve to the module
  itself. The action needs the updated CRDs and a node-maintenance
  image from this release (it adds `kmod`). See
  `docs/node-maintenance-controller.md#module-load-profiles` (#1520).
- Typed node-maintenance `action: sriov-reprovision` re-creates the SR-IOV
  virtual functions of one allowlisted physical function (exact PF and VF
  count) on a cordoned and drained worker Node. The executor is the
  capability-free `service-restart` Pod; the `service-action` helper runs the
  fixed host commands `netplan apply --sriov-only` and `netplan rebind <PF>`
  as transient systemd units and requires exactly the approved number of
  driver-bound VFs. The controller then recreates the template's `restartPods`
  (for example the SR-IOV device plugin) and uncordons only on success. The
  action needs the updated CRDs and a node-maintenance image from this release.
  See `docs/node-maintenance-controller.md#sr-iov-re-provision-profiles` (#1521).
- `DebugSessionClusterBinding` has the new optional field
  `maxActiveSessionsPerCluster` (escalation-config chart 0.4.7:
  `debugSessionBindings[].maxActiveSessionsPerCluster`). It limits the active
  sessions of one binding per target cluster, while `maxActiveSessionsTotal`
  and the template `maxConcurrentSessions` still count on the whole hub. Apply
  the CRDs before the controller and before setting the field. Unset keeps the
  previous behaviour. Sessions that an older controller admitted count against
  the new limit too: the quota ledger adds the per-cluster scope to their
  reservations. Like a tightened limit, this refuses new sessions on a cluster
  that already has more sessions than the limit, but does not end any of them.
  Rolling the controller back to v0.3.0-rc.13 or older strands
  sessions that are still in quota admission at that moment; delete them after
  the rollback (#1522).
- Apply the CRDs before the controller: AuditConfig webhook sinks have the new
  field `payloadFormat` (`json`, the default, or `slack`) (#1536). A `slack`
  sink posts approver notifications to a Slack or Mattermost channel and is
  advisory: required synchronous audit delivery skips it, so it neither blocks
  nor satisfies `session.termination_intent` or node-maintenance execution
  intents. See `docs/audit-config.md#chat-notifications-slack-and-mattermost`.

### Behaviour changes

- github.com/go-jose/go-jose/v4 4.1.6 (from #1530) fixes GHSA-mgcc-cww5-fp2q
  and rejects RSA JWKS keys with a modulus larger than 4096 bits, so tokens
  from an identity provider that signs with such a key no longer verify (#1530).
- A failed AuditConfig reload keeps the running audit pipeline only while
  every AuditConfig it was built from is still enabled with an unchanged spec
  (for example a broker that is down during a resync, or a new AuditConfig
  whose Secret cannot be read). A removed, disabled or changed AuditConfig is
  never kept: the pipeline is closed and auditing fails closed until a reload
  succeeds. Reloads no longer block authorization decisions; they are bounded
  to 30 seconds. New metric value
  `breakglass_audit_config_reloads_total{status="kept_previous"}`. See
  `docs/audit-config.md#reload-failures` (#1533).
- `POST /api/debugSessions/{name}/join`, `/leave` and `/renew` now return the
  updated `DebugSession`, like `/approve` and `/terminate`. They returned
  `{"message", "role"}`, `{"message"}` and
  `{"message", "newExpiresAt", "renewalCount"}` before. Read the renewed expiry
  from `status.expiresAt` and the count from `status.renewalCount`. The UI and
  `bgctl debug session join|leave|renew` already expected the session; `bgctl`
  now prints it instead of an empty object (#1537).
- Every REST error response now has the same body: `error` (text unchanged),
  `code` and `cid` (the `X-Request-ID` correlation ID), plus optional
  `details`. This adds `cid` everywhere, adds `code` to rate-limit 429s, and
  gives the debug-session artifact endpoints, the terminal recording
  `410`/`429` replies and the approval-token `404` a JSON error body where they
  sent none or no error fields. Fields such as `session`, `candidates`, `valid`
  and `authenticated` stay. `bgctl` now prints the `details` of an error. A
  unit test now fails `make test` when a handler writes an error body outside
  `pkg/apiresponses` (#1537).
- The periodic AuditConfig resync (every 10 minutes) no longer rebuilds the
  audit pipeline when the AuditConfigs and the Secrets their sinks read are
  unchanged. Before, every resync stopped the running pipeline, and events it
  was still retrying during a sink outage were dropped with reason
  `shutdown`. A real change still rebuilds the pipeline; the replaced pipeline
  now finishes the events it holds, bounded by its `queue.retryTimeoutSeconds`,
  before it closes, so a sink removed by that change can still receive events
  emitted before it. When auditing stops, the old pipeline closes at once. A
  resync no longer resets sink clients, circuit breakers or queues. New value
  `breakglass_audit_config_reloads_total{status="unchanged"}`; an unchanged
  resync no longer counts as `success`. With several enabled AuditConfigs,
  the shared ingress settings (`queue.dropOnFull`, sampling) now always come
  from the first one by name, instead of from a random one (#1541).
- `AuditConfig` `status.eventsDropped` now includes drops in the per-sink
  queues (for example `retry_exhausted`), not only in the shared ingress
  queue. The counters describe the current pipeline and restart at zero when
  it is rebuilt (#1541).
- Asynchronous audit emission no longer writes a sensitive event (for example
  `access.denied`) synchronously when the manager's ingress queue is full. The
  event is dropped and counted in
  `breakglass_audit_events_dropped_total{reason="queue_full"}`. Before, the
  authorization webhook could wait up to the five-second write timeout for a
  stalled sink, such as a Kafka broker that is down, so a SubjectAccessReview
  with a shorter webhook timeout failed closed. `queue.dropOnFull: false`
  keeps its bounded wait for queue capacity. Paths that need a delivery
  receipt still emit synchronously and fail closed. This reverses the earlier
  synchronous fallback for sensitive events on a full queue. See
  `docs/audit-config.md` (#1540; issue 1538).
- `POST /api/debugSessions` without `bindingRef` now uses the first binding
  that grants the cluster and allows the requester (visible bindings before
  hidden ones, each in namespace and then name order). Before, it used the
  first binding by name and rejected requesters that only a later binding
  allows, for example an onboarding requester when a first-line binding of the
  same template and cluster sorted first. A requester that no binding for the
  cluster allows is still rejected with 403 (#1535).

### Features

- audit: add Slack/Mattermost payload format for webhook sinks ([#1536](https://github.com/telekom/k8s-breakglass/pull/1536))
- mount a toolbox image volume into debug sessions ([#1505](https://github.com/telekom/k8s-breakglass/pull/1505))
- debug: limit sessions per target cluster on a DebugSessionClusterBinding ([#1522](https://github.com/telekom/k8s-breakglass/pull/1522))
- debug: add securityContext to kubectl-debug ephemeral and pod-copy templates ([#1511](https://github.com/telekom/k8s-breakglass/pull/1511))
- node-maintenance: allow link-cycle and restart-autonegotiation in typed profiles ([#1510](https://github.com/telekom/k8s-breakglass/pull/1510))
- node-maintenance: add a typed service-restart executor ([#1519](https://github.com/telekom/k8s-breakglass/pull/1519))
- node-maintenance: add a typed module-load executor ([#1520](https://github.com/telekom/k8s-breakglass/pull/1520))
- node-maintenance: add a typed sriov-reprovision executor ([#1521](https://github.com/telekom/k8s-breakglass/pull/1521))
- debug: typed admission recipes for policy audit and webhook fail-open ([#1506](https://github.com/telekom/k8s-breakglass/pull/1506))
- api: add typed platform hotfix API and HotfixRecord CRD ([#1508](https://github.com/telekom/k8s-breakglass/pull/1508))
- node-maintenance: add hotfix-action executor for platform hotfixes ([#1509](https://github.com/telekom/k8s-breakglass/pull/1509))
- debug: run platform hotfix plan, apply and rollback sessions ([#1512](https://github.com/telekom/k8s-breakglass/pull/1512))
- debug: platform hotfix lifecycle and Kind e2e proof ([#1513](https://github.com/telekom/k8s-breakglass/pull/1513), [#1514](https://github.com/telekom/k8s-breakglass/pull/1514))

### Security

- Build the controller, `bgctl` and the utility images with Go 1.27.3. Go
  1.27.2 is affected by GO-2026-6809 in `crypto/x509`, which is reachable
  through certificate verification (#1545).

### Fixes

- audit: keep AuditConfig reloads off the authorization path ([#1533](https://github.com/telekom/k8s-breakglass/pull/1533))
- api: use one error schema and return sessions from join/leave/renew ([#1537](https://github.com/telekom/k8s-breakglass/pull/1537))
- audit: never write synchronously from asynchronous Emit ([#1540](https://github.com/telekom/k8s-breakglass/pull/1540))
- session: require a concrete registered cluster for sessions ([#1539](https://github.com/telekom/k8s-breakglass/pull/1539))
- audit: keep the pipeline on an unchanged AuditConfig resync ([#1541](https://github.com/telekom/k8s-breakglass/pull/1541))
- debug: pick the binding that allows the requester when bindingRef is omitted ([#1535](https://github.com/telekom/k8s-breakglass/pull/1535))
- utils: refresh workload-debug ca-certificates pin ([#1543](https://github.com/telekom/k8s-breakglass/pull/1543))
- A session request for a cluster pattern (for example `*`) or for a cluster
  without a registered `ClusterConfig` is now rejected with `422`. Before, an
  escalation that allows `*` accepted a session for the literal cluster `*`,
  which could never grant access. The escalation list now returns
  `clusterOptions` with the registered clusters that a pattern matches, and
  the UI shows a cluster picker for such escalations.
  Escalations scoped only by `spec.clusterConfigRefs` now also get one UI card
  per referenced cluster instead of a card without a cluster (#1539).

### CI, build and tests

- use Go 1.27.3 to fix GO-2026-6809 in crypto/x509 ([#1545](https://github.com/telekom/k8s-breakglass/pull/1545))

### Dependencies

- npm: bump vue from 3.5.43 to 3.5.44 in /frontend in the vue-ecosystem group across 1 directory ([#1528](https://github.com/telekom/k8s-breakglass/pull/1528))
- bump github/codeql-action/upload-sarif from 4.38.3 to 4.39.0 in the actions-minor-patch group across 1 directory ([#1531](https://github.com/telekom/k8s-breakglass/pull/1531))
- go: bump the go-minor-patch group across 1 directory with 8 updates ([#1530](https://github.com/telekom/k8s-breakglass/pull/1530))
- npm: bump the npm-minor-patch group in /frontend with 8 updates ([#1542](https://github.com/telekom/k8s-breakglass/pull/1542))
- npm: bump follow-redirects from 1.16.0 to 1.16.1 in /frontend ([#1544](https://github.com/telekom/k8s-breakglass/pull/1544))
- go: bump github.com/gabriel-vasile/mimetype ([#1546](https://github.com/telekom/k8s-breakglass/pull/1546))

## [0.3.0-rc.13] - 2026-10-16

### Added

- Match kube-apiserver OIDC identities with provider and cluster username prefixes,
  arbitrary claims, and upstream Kubernetes CEL mapping and validation rules.
  Discovery, accepted audiences, and signing algorithms are configurable.
- Preserve requester ownership separately from target Kubernetes usernames,
  including identities without email and server-computed UI ownership metadata.

### Changed

- Use Kubernetes' OIDC authenticator for IdentityProvider token verification,
  replacing the custom multi-provider JWKS implementation.
- Update the Go dependency group, Vue/TypeScript and test tooling, and the pinned
  Scorecard action. Package escalation-config 0.4.6 and debug-session-catalogue
  0.2.9 with the new controller release.

### Upgrade guidance

- Apply updated CRDs first; match Kubernetes username prefixes explicitly and
  retain the standard email claim in the API bearer token for notifications.
  Existing sessions are not rewritten. See the
  [release notes](docs/releases/v0.3.0-rc.13.md) for migration and security details.

## [0.3.0-rc.12] - 2026-10-14

This section holds the changes of v0.3.0-rc.1 (2026-09-02) to v0.3.0-rc.12.
They were collected under Unreleased and not split per pre-release.

### Added

- `net-debug trace` in the network-debug image accepts `--backend kprobe-multi`,
  `--all-kmods` and `--meta`, for whole-node packet traces. Tuples then carry
  the NETNS inode of the host or Pod namespace, module skb functions are
  traced, and kprobe detach takes about a second instead of 40-70 seconds.
  `kprobe-multi` requires CAP_SYSLOG to read kallsyms and fails closed
  without it. Defaults are unchanged; the trace summary now also names the
  `backend` used.
- Optional `blockSelfApproval` on `DebugSessionTemplate` and
  `DebugSessionClusterBinding` controls whether a requester who is also a
  configured approver may approve or reject their own DebugSession. The binding
  value overrides the template value, as an escalation overrides its
  `ClusterConfig`. When both are unset, self-approval stays blocked exactly as
  before: DebugSessions deliberately do not inherit `ClusterConfig`
  `blockSelfApproval: false`, which the escalation-config chart renders
  explicitly, so upgrading does not loosen any install. Set `false` on
  non-production bindings to allow ops/platform self-approval and leave
  production unset or `true`. Node-maintenance templates reject `false` and always
  require an independent approver. See
  `docs/debug-session.md#self-approval-blockselfapproval`.
- Optional `spec.motd` (`message`, `runbookURL`) on `DebugSessionTemplate`,
  `DebugSessionClusterBinding` and `BreakglassEscalation`. The UI shows it when
  requesting and on session details; a binding MOTD replaces the template MOTD.
  Debug workload containers receive `BREAKGLASS_MOTD` and
  `BREAKGLASS_RUNBOOK_URL`, and every interactive `kubectl exec -it` shell (`sh`,
  `ash`, `dash`, `bash`) in a debug workload, node debug pod or pod-copy debugger
  prints them once on its terminal through a read-only downward API
  hook at `/etc/breakglass-motd/profile.sh`. See `docs/debug-session.md#message-of-the-day`. The
  `escalation-config` chart accepts `escalations[].motd`,
  `escalations[].annotations` and `debugSessionBindings[].motd`; the
  `debug-session-catalogue` chart accepts `profiles[].motd`.
  Kubernetes expands container environment values, so in the shell MOTD a
  `$(NAME)` reference to a variable visible to the container (template `env`,
  `envFrom` or service variables) prints that variable's value and `$$` prints
  `$`, while the UI shows the text unchanged. Avoid `$(` and `$$` in MOTD text.
- Escalation `allowed.clusterSelector` restricts cluster-name patterns by target
  ClusterConfig labels, including request/approval lookups and active discovery.
  Complementary stage selectors allow different self-approval policies for
  production and non-production targets on one hub; missing or ambiguous
  ClusterConfigs fail closed. Upgrade note: the selector restricts only the
  escalations that set it. A selector-free legacy escalation with
  `allowed.clusters: ["*"]` and `blockSelfApproval: false` still allows
  self-approval on production targets. Retire such escalations or give them a
  stage selector before relying on the stage partition. RBAC on ClusterConfig
  labels becomes a trust anchor: whoever can change those labels can move a
  target between the self-approval and the blocked escalation. See
  `docs/breakglass-escalation.md#target-cluster-label-restriction`.
- Typed node-maintenance DebugSessions (disabled by default) run one fixed,
  template-allowlisted `neighbor-replace` or `bridge-fdb-replace` action on an
  exact Node after independent approval. Each target Node is serialized by a
  per-node Lease, the Job and Pod create intents are recorded so an executor is
  never replayed, and a dedicated finalizer cleans up the Pod, Job, node Lease
  and hub connection lease when the session is deleted. Execution intent and
  result are audited through synchronous durable delivery. See
  `docs/node-maintenance-controller.md`.
- Node-maintenance templates can bind a neighbour replacement to an exact VRF
  (`allowedTargets[].vrf`) and can be published as capability-free previews
  (`nodeMaintenance.dryRun`). Both are part of the approved tuple, so a preview
  approval never executes a mutation. Maintenance templates may also declare
  required `createBefore` auxiliary resources, such as a per-session Kyverno
  PolicyException, which the controller creates before the executor and removes
  before releasing the node Lease. Their templates can bind to the approved
  Node through `.target.nodeName` and `.target.nodeUID`. Broad neighbour or FDB
  flushes remain rejected.
- Node-maintenance templates support `action: kexec-recovery` with a pinned
  `kexec` bundle (host path, kernel/initrd/cmdline SHA-256, drain timeout).
  A `dryRun` profile only validates the bundle. Execution refuses control-plane
  Nodes, records the boot ID, cordons and drains the Node through the Eviction
  API, then runs the new `kexec-recovery` helper with `SYS_BOOT` only, which
  loads the verified descriptors with `kexec_file_load` and reboots. A failure
  counts as proven only when the executor reports `kexec_loaded=0` in the
  approved boot; otherwise a new boot ID on a Ready Node counts as success (it
  proves a reboot, not which kernel booted). Anything else keeps the Node
  cordoned.
  `allowedTargets[].interface` and `entryMAC` are now optional in the schema
  and remain required by validation for network repair.
- Escalation-config chart 0.4.2 accepts `clusterConfig.labels` and
  `clusterConfig.annotations`, merging scoped metadata into plain Helm output.
  Explicit labels override matching chart defaults. Empty maps preserve current
  behavior; non-empty label changes can expand or restrict clusters matched by
  DebugSession template/binding selectors and must be reviewed as access-policy
  changes. Consumers can replace Flux-only metadata post-renderers with these
  portable values for native/manual Helm installs and upgrades.
- Optional `DebugSessionTemplate.spec.artifactCollection.uploadCABundleRef`
  selects a ConfigMap or Secret CA bundle in the collector's target namespace.
  Only the uploader mounts it read-only and appends it to image-pinned system
  roots; hostname verification remains enabled. The reference is snapshotted
  into immutable artifact reservations and supported by catalogue profiles.

### Security

- Node-debug pods created through `createNodeDebugPod` (kubectl-debug node
  mode) now set `automountServiceAccountToken: false`. The privileged debugger
  has host access and never used the Kubernetes API, so a mounted namespace
  ServiceAccount token was only an exposure. Diagnostic-artifact collector Jobs
  and node-maintenance executors already disabled token automount.

- Update MongoDB Go Driver v2 to 2.9.2 to fix CVE-2026-81521
  (`Client.BulkWrite` namespace handling) and CVE-2026-107325
  (`bson.RawArray.Validate` malformed-length panic).

- Use Go 1.27.2 for source, controller, CI and utility image builds to address
  standard-library CVE-2026-78667, CVE-2026-78669 and CVE-2026-97031.
  All Go builder images are pinned to the verified multi-platform image digest.
- Update the Go analyzers for Go 1.27 export-data compatibility and rebuild
  pwru/kubestr with `golang.org/x/net` 0.60.0 to include the HTTP/2 security fix
  in these independently built utility binaries.

### Changed

- Limit `BreakglassSession.spec.ticketSystemID` to 256 characters. The CRD
  schema, session request API (`422 Unprocessable Entity`), `bgctl session
  request --ticket-system-id` and the request dialog reject longer values. The
  reference stays optional, audit-only and otherwise unvalidated. Upgrading
  from v0.3.0-rc.10: Kubernetes 1.30+ ratchets unchanged values; on older hubs,
  updates to the main resource of sessions with a longer reference (for
  example metadata or finalizer changes) are rejected because the immutable
  spec cannot be shortened; `/status` updates are unaffected. Let such sessions
  expire or delete them before applying the CRD.
- Keep DebugSession discovery and creation independent of escalation grants.
  Optional, deprecated grant aliases can add cluster-scoped discoverability for
  configured allowlist groups, but never authorize creation or pod operations.
  Identity-authorized discovery remains available when optional grant lookup fails.
- Expose the controller-provided immutable `.session.uid` to workload and
  auxiliary-resource templates, without allowing user variables to override it.

### Fixed

- A DebugSession now keeps an explicit `false` from its template for booleans
  whose CRD default is `true`. Examples are
  `kubectlDebug.ephemeralContainers.requireNonRoot`,
  `nodeDebug.hostNamespaces.hostNetwork`/`hostPID`, the notification, audit and
  approval-reason flags, and the resource-quota enforcement flags. Before this
  fix, the status merge patch that copies the template into
  `status.resolvedTemplate` dropped the `false` (the fields use `omitempty`),
  and the API server set the field back to `true`. The status patch now sends
  these `false` values explicitly; the API types are unchanged, so clients
  that omit a field still get the documented `true` default.
  Because of that, templates with `requireNonRoot: false` rejected every
  root-with-`NET_RAW` packet-capture container.
- A DebugSession whose workload, ResourceQuota, PodDisruptionBudget or
  pod-template resource is definitively rejected on create (for example an
  admission webhook denial) no longer reports that never-created resource as a
  `CleanupFailed` residual. The session still fails with the admission denial
  in its message. Ambiguous creates (timeouts) remain tracked for cleanup.
- The storage-debug image patches kubestr so its fio child Pod runs non-root
  (UID/GID 65532, `fsGroup` 65532, RuntimeDefault seccomp, all capabilities
  dropped, no ServiceAccount token) and passes restricted Pod Security
  admission. With `STORAGE_DEBUG_OWNER_POD_NAME`/`STORAGE_DEBUG_OWNER_POD_UID`
  the runner Pod owns the generated PVC, ConfigMap and Pod, so they are
  garbage-collected when the session ends even if kubestr is killed;
  `STORAGE_DEBUG_IMAGE_PULL_SECRETS` is copied to the fio Pod.

- DebugSession activation now requeues instead of failing when the workload
  create is denied by an admission webhook within 30 seconds of the session
  creating a `kyverno.io` or `policies.kyverno.io` `PolicyException`. Kyverno
  loads new exceptions through an informer cache, so a workload created
  milliseconds later was denied and the session failed terminally even though
  the exception matched. The window is measured from the exception's first
  `createdAt` and the reconcile worker is not blocked. Other create errors and
  later denials still fail the session.
- `kubectl-debug` DebugSessions now deploy their `auxiliaryResources` when the
  session activates and clean them up on termination. Previously the resources
  were silently ignored outside workload and hybrid mode, so node-debug
  templates could not bundle a per-session admission exception. Node debug pod
  creation retries webhook denials within 30 seconds of such an exception's
  creation.
- Diagnostic artifact cleanup now deletes collector Jobs with background
  propagation. Previously the `batch/v1` legacy orphan default left each
  collector Pod behind (`Succeeded`, no owner reference) after the Job was
  removed on session termination or expiry.
- `kubectl debug` pod copies no longer inherit ephemeral containers from the
  source pod. Previously a pod copy failed with an internal error when the
  source pod had received an ephemeral debug container, because the API server
  rejects `spec.ephemeralContainers` on create.
- DebugSession lifecycle audit events emitted by the API and the reconciler
  `debug_session.started` event now carry the observed DebugSession UID in
  `target.uid` and the session request context (`sessionUID`,
  `debugSessionUID`). Previously these events identified the session by name
  only, so consumers could not correlate them by immutable UID.

- BreakglassSession `session.approved`, `session.denied` and immediate
  (non-scheduled) `session.activated` audit events now use the approver/rejector identity persisted in
  `status.approver` as `actor.user`, instead of the username claim. Previously,
  when email and username claims differed, these events named a different actor
  than the persisted session status and other lifecycle events. Scheduled
  activations are still attributed to the `system` actor.

- Accept session requests shorter than their escalation's idle timeout. Copy
  the smaller of the configured idle timeout and requested duration into the
  session, preserving admission constraints and the requested hard expiry.
  Reject negative custom durations instead of treating them as omitted.
- Allow named debug-pod GET preflights for active DebugSession owners and
  participants so `kubectl exec` and `kubectl attach` work without baseline
  pod-read RBAC. Reuse the session's live pod UID, namespace, cluster, identity,
  and expiry fences; never grant namespace-wide list/watch or unrelated pod access
  (PR #1471).
- Retry same-session auxiliary server-side apply conflicts from fresh activation
  and resource identity fences instead of failing the DebugSession. Conflicts
  do not bypass required resources, approval, expiry or replacement UID checks.
- Recognize the exact native memory-pressure toleration admitted for non-
  BestEffort workload Pods when checking debug workload identity. ReplicaSet
  templates, arbitrary tolerations, executable content and owner UID fences
  remain strict; this restores allowed-pod registration for QoS debug workloads.

- Delete tracked debug workloads and auxiliary Jobs with explicit background
  propagation, preserving UID preconditions and avoiding orphaned child pods.
- Preserve bgctl runtime initialization when commands are executed with a caller
  context, including native session drop commands.
- Select a specific eligible escalation via optional API `escalationName`,
  `bgctl session request --escalation`, and separate UI policy cards. Ambiguous
  group-only requests now return 409 with sorted eligible candidates rather than
  silently selecting the first same-group policy. The existing controller-owner
  UID approval fence remains unchanged; other policies' approvers are never
  combined. Single-policy requests remain compatible; overlapping integrations
  must select a resource name. This is distinct from GroupSync credentials
  failures with an already-correct session owner.

- Reject duplicate node-recovery preflight target, interface, confirmation and
  evidence options before inspection, including conflicting exact Node targets.
  Kexec execution remains unsupported; this hardens validation only.

- Restore DebugSession discovery/creation from authenticated identity groups and
  template/binding allowlists, without requiring an active BreakglassSession.
  This fixes the provider-aware grant prerequisite introduced by PR #1346
  (first released in v0.3.0-rc.3), and removes grant injection introduced in
  PR #1326. Provider/issuer fences, four-eyes approval, namespace protections,
  duration and pod security remain unchanged.
  **Migration:** replace synthetic escalation-group debug allowlists with
  requesters' real identity groups before upgrading, and remove debug-only
  prerequisite escalations afterwards; see
  [the migration guide](docs/debug-session.md#migration-from-escalation-grant-authorization).

- network-debug `net-debug trace` no longer fails complete pwru traces on
  real 6.x kernels, where detaching thousands of kprobes takes 40-55 seconds.
  The default `NETWORK_DEBUG_PWRU_STOP_TIMEOUT_SECONDS` grace rises from 15 to
  60 seconds (maximum 120), and a forced stop during detach after pwru reached
  its event limit is accepted only with the exact `count=<events>` marker and
  exactly that many tuples.

### Changed

- Reserve fresh Helm chart versions for v0.3.0-rc.9: escalation-config 0.4.2
  and debug-session-catalogue 0.2.5. The release workflow stamps both packaged
  charts with the release tag as `appVersion`.

- Require Go 1.27.2 or newer for CI, source builds and production image builders
  to avoid vulnerable standard-library versions.
  Update `golang.org/x/net` to 0.60.0 to include
  the corresponding HTTP/2 fixes. No controller behavior or CRD changes.

- Escalation-config chart 0.4.0 hashes names longer than 63 characters instead
  of silently truncating them. These escalations are renamed on upgrade; review
  references and remove old truncated resources before creating replacements.
  Short names retain the previous trailing-hyphen normalization.

- Secret-backed remote kubeconfigs must embed credentials and trust data.
  Exec/auth-provider plugins, token files and CA/client certificate/key file
  references are rejected, including unused cluster or user entries. Replace
  them with embedded CA/certificate/key/token data before upgrading; see the
  [ClusterConfig migration guide](docs/cluster-config.md#migrating-fileplugin-based-kubeconfigs).
  Client construction and credential eviction use `t-caas-go-library/pkg/remoteclient`,
  preserving TTLs, OIDC and live privileged-operation freshness checks.
- Report frontend npm vulnerability findings in CI summaries and PR comments
  without blocking merges; installation and scanner errors remain blocking.

- Adopt the tagged `t-caas-go-library` status SSA and optimistic patch helpers,
  preserving conflict retries, field ownership and session lifecycle fences.
- Consolidate main-resource and status ApplyConfiguration conversion without
  changing resource scope, integer precision or metadata/precondition semantics.

### Added

- Optional `DebugSessionClusterBinding.spec.kubectlDebugTargetNamespaces`
  with `ephemeralContainers` and `podCopy` namespace filters. They are
  intersected with the template's kubectl-debug filters and enforced against
  the approved binding snapshot, so a shared template can be fenced to a
  binding's own source namespaces. The escalation-config chart renders the
  field from `debugSessionBindings[].kubectlDebugTargetNamespaces`.
- Optional freeform `ticketSystemID` on BreakglassSession requests as an
  audit-only reference. It is not validated, is stored verbatim in the
  immutable session spec and audit events, and is shown in the API, UI
  (requester and approver views) and `bgctl`. See
  [Ticket system ID](docs/ticket-system-id.md).
- Optional `BreakglassEscalation.spec.displayName` (maximum 253 characters)
  for human-readable UI and CLI labels, defaulting to `metadata.name`.
  The escalation-config chart preserves the original long name as the label
  when hashing, unless an explicit display name is provided.
  UI cards retain granted-group lookup selectors and expose resource identities
  separately from their display-name headings.
  Real-backend UI and Single-Cluster E2E coverage verifies label/resource-name
  search, access requests, Kubernetes/REST round-trips, and CLI display fallback.
  The chart rejects overlong fallback labels during rendering.
- UI E2E `ui-accessibility` and `ui-layout` Playwright specs run axe-core
  (serious/critical), keyboard-only, visibility and control checks against the
  deployed UI at desktop and mobile viewports in light and dark theme.
- UI E2E `ui-keyboard-dialogs` Playwright spec verifies keyboard-only focus
  handling for every dialog (focus moves in, Tab/Shift+Tab stay trapped
  through shadow-DOM controls, Escape returns focus to the opener or the page
  heading) and the accessible names and keyboard activation of icon buttons
  and the skip link on the deployed UI.
- Screen-reader-equivalent Playwright checks (`screen-reader.a11y` mock spec
  and `ui-screen-reader` UI E2E spec) assert ARIA-tree roles, names and states
  of every dialog, disabled-button descriptions, Tab order, focus trap/restore,
  route-change focus, toast live regions and exactly one `h1` per route.

- Add opt-in diagnostic artifact collection and durable terminal recording with
  authenticated access, retention, and provider-backed storage.

- Add DebugSession idle-timeout activity fencing and explicit terminal retention
  through `idleTimeout` and `retainFor` constraints.

- Publish the generic `dump-reader` and provider-neutral `cluster-validator`
  images through the signed utility-image release matrix, with their existing
  runtime behavior gates and multi-architecture build contexts.

- Emit structured debug-session audit events for approval, renewal, activation,
  expiry, validation failure, rejection, and cleanup recovery/failure.

- The debug-session-catalogue Helm chart provides administrator-authored,
  restricted DebugSession profiles for workload, network, storage, dump-access,
  and cluster-validation diagnostics.

### Fixed

- **Frontend**: Route-change and dialog-close focus fallback now targets the visible page heading instead of the app shell's screen-reader-only brand heading, and falls back to the main content while an asynchronously loaded page has not rendered its heading yet.
- **Frontend**: Every page exposes exactly one `h1`: the app shell's
  screen-reader brand heading only renders on the login gate, and session
  approval errors and loading debug-session details render a page `h1`.
  Scheduled timeline labels on the info highlight meet AAA contrast.
- **Frontend**: Session detail info buttons now show their tooltip text; the
  tooltip was rendered empty because it used unsupported `label`/`position`
  attributes instead of Scale's `content`/`placement`.
- Bump packaged Helm chart versions so the next controller release preserves
  the immutable chart packages already published for `v0.3.0-rc.4`.

- **Frontend**: Adopt the Telekom Scale styleguide throughout: Scale
  `primary`/`secondary`/`ghost` button variants and Scale icons only, one
  token layer (`tokens.css`) for colours, shadows, spacing and typography,
  and shared `.ui-actions` rows so buttons in toolbars, card and dialog
  footers share heights and vertical centres at every viewport.
  Icon-only buttons, disabled buttons (with the reason), status tags,
  urgency chips and countdowns get Scale tooltips on hover and keyboard focus.
  Button icons that used non-existent Scale slots (`slot="icon"`) now render.
  Loading states use the shared `LoadingState` component, and dead custom CSS
  and the unused `ChipRow` component are removed. `npm run lint:styles`
  (stylelint, run in CI) rejects raw colours, px font sizes and shadows
  outside the token layer, and the `ui-audit` mock Playwright spec plus the
  `ui-alignment-tooltips` UI E2E spec check button alignment and tooltips.
- Frontend accessibility and usability pass: icon-only and Scale buttons get
  accessible names, heading order and landmarks are corrected, low-contrast
  status text uses text-safe tokens, dialogs move focus in and return it on
  close (also when the dialog renders a few frames late), the skip link is
  visible on focus in production builds, the mobile escalation card no longer
  clips its call to action, toasts no longer render a dead, unnamed link,
  and the Session Browser name filter now narrows results.
- **Frontend**: Visual polish pass at 390, 768, 1280 and 1920 px in light,
  dark and high contrast. Header: the logo, app name, nav and the
  theme/contrast/profile controls share one vertical centre, and nav labels
  are shortened (Request, Approvals, Reviews, My Requests, Sessions, Debug) so
  they never truncate. Toasts: they stack below the header with token gaps and
  Scale padding, fit the mobile width, and a failed request shows one error
  toast instead of two. Dialogs: Scale's header/footer separators span the
  full window, footers put Cancel first, and close buttons align. Filters:
  every list page uses one compact filter panel with the result count as its
  last line, with no empty space on mobile. The dev-only diagnostics toggle no
  longer covers page actions. High contrast: the brand logo, checkbox marks and
  disabled primary buttons are visible. Focus is no longer pulled back to the
  page heading when a header menu is opened right after navigation. The new
  `ui-visual` and `ui-visual-audit` mock Playwright specs guard these issues,
  plus overlaps, clipping, horizontal scroll, off-scale gaps, short separators
  and empty boxes, on every route, dialog, menu and list state.
- **Frontend**: Theme and contrast switches no longer disappear after the
  second toggle: Vue class bindings on Scale elements dropped Stencil's
  `hydrated` class, so state now uses `aria-pressed`/`data-*` attributes. The
  mobile menu marks the current page again (`aria-current`, which Scale's
  main-nav item stripped from the first link), its theme rows use the link
  colour in dark mode, wrapped filter checkboxes align in columns, the request
  card no longer repeats the reason hint in red, and the Session Browser hides
  its result count while loading or failed. Header icons are evenly spaced, and
  the mobile menu's current page carries a start bar in every theme.
- The kind e2e setup waits for escalations by their `breakglass-` prefixed
  names, removing repeated timeouts that slowed every UI E2E run.

- Preserve buffered session activity counts and the newest activity timestamp
  when concurrent webhook replicas flush status updates.

- Retry concurrent DebugSession renewal status conflicts from live state while
  revalidating expiry, deletion, authorization, and renewal limits.

- Retry DebugSession allowed-Pod publication conflicts from fresh session and
  workload identities, preserving terminal and expiry fences across replicas.

- Snapshot the target-cluster canonical Kubernetes identity for DebugSession
  owners and joined participants, preserving API identity and exact issuer-scoped
  webhook matching when username and email claims differ.

- Preserve concurrent auxiliary child evidence without resurrecting child entries
  already removed by cleanup.

- Preserve activation inventory and retriable status conflicts after integrating
  immutable binding-variable snapshots.

- Retire fresh auxiliary creation intents after explicit API validation or access
  rejection, preserving ambiguous outcomes and earlier document UID inventory.
- Preserve the IdentityProvider issuer CA for referenced cluster authentication,
  allowing TLS-verified OIDC discovery and token requests to private issuers.

- Persist failed DebugSession authority before target cleanup and refuse to
  recreate deleted auxiliary resources with already recorded UIDs.

- Recover concurrent typed workload creates without treating client-side GVK
  clearing as content drift; retain strict operation and workload-content checks.

- Preserve approved DebugSession templates and auxiliary cleanup inventory across
  activation retries; reject exception recovery without a session UID.

- Manage session-scoped Kyverno PolicyExceptions through the controller-owned
  auxiliary-resource lifecycle with explicit pre-apply and cleanup behavior.

- Honor debug-session audit opt-out for expiry and approval-timeout events even
  when the periodic cleanup routine wins the lifecycle status update (#1337).

- Retry session initialization conflicts between API creation and quota recovery
  without resetting approval deadlines or overwriting later lifecycle states.
- Refresh the workload-debug CA certificate package pin and network-debug
  Alpine runtime assertion to restore utility-image builds on both architectures.

- Release-value generation and catalogue validation now consume all seven
  canonical utility-image references, including `dump-reader` and
  `cluster-validator`, while checked-in values remain zero-digest placeholders.

- Apply captured or live audit opt-out policy consistently to controller validation events and bound cleanup evidence allocation.

- Clear terminal authorization-only cleanup bookkeeping without a cluster provider, and honor live template audit opt-out before snapshot capture.

- Preserve auxiliary retention for legacy source-less references and retain mismatched UID evidence during cleanup.

- Align cleanup retention checks for partial auxiliary and pod-template evidence across debug sessions and ClusterConfig deletion.

- Preserve per-template accounting repair intervals and metric publication order; align the built-in rejected mock session and CLI rejection test with `Rejected`.

- Align rejection API, mock, E2E, and audit contracts with `Rejected`; coalesce periodic active accounting while preserving immediate lifecycle and failure repair.

- Reconcile debug-session active counts from live state across clusters, retrying template conflicts without duplicate decrements.

- Persist DebugSession rejection as a terminal `Rejected` state across API,
  reconciliation, cleanup, CLI filters, and the frontend.
- Make terminal cleanup accounting idempotent and avoid decrementing active
  counts for sessions rejected before activation.
- Preserve unresolved cleanup create intents, merge matching durable UID outcomes, and honor debug-session audit opt-out without treating ephemeral history as leaked resources.

- Requeue cleanup from merged residual inventory, exclude confirmed retained resources, and emit cleanup audit events only after durable status writes.

- Retry final quota-admission completion after same-UID resource-version
  conflicts, while refusing terminal or replacement sessions.

- If a debug session expires after an ephemeral-container intent is persisted
  but before the target write, record the operation as Failed without touching
  the target Pod; the normal expiry reconciler retains ownership of lifecycle
  effects.

- Persist known pre-write operation failures with a bounded cancellation-independent
  context, while terminalizing unsupported legacy Prepared records as Unknown
  during cleanup without target-cluster mutation.

- Block replay of a retained `Unknown` ephemeral-container outcome for the
  same namespace, Pod UID, and container name, while preserving retries for
  confirmed `Failed` outcomes and replacements with a different Pod UID.

- Requeue terminal DebugSession cleanup when a fresh prepared kubectl-debug
  operation remains within its recovery grace period, preventing stranded
  outbox intent.

- Validate kubectl-debug operation outbox updates so prepared intent remains
  immutable, terminal evidence cannot be rewritten, and bounded history
  compaction cannot discard a newly finalized operation.

- Validate newly admitted Prepared operation intent for complete supported
  ephemeral-container identity, target, actor, digest, and timestamp fields.

- Bind ephemeral-container operation evidence to the authenticated provider identity and cap new distinct injection admissions at 256 identities, including prepared reservations, while retaining existing history and recovery evidence.

- Persist bounded `CleanupFailed` status evidence while tracked resources cannot
  be removed, and clear it after a retry confirms the inventory is gone.

- Recover tracked resources after bounded create timeouts when session and
  operation markers and requested content match the persisted object.

- Preserve numeric dotted IP addresses and image versions when redacting
  JWT-shaped diagnostic stream values.

- Repeat debug-session participant issuer and target Pod UID checks at the final
  authorization fence, failing closed when either live identity has changed.

- Enforce node debug denied names, denied labels, and required node affinity,
  including node-name field matches, at both node authorization fences; reject
  hard pod anti-affinity and topology-spread constraints that direct binding
  cannot enforce.

- Enforce explicit ephemeral-container security-context restrictions before
  recording injection intent or mutating a target Pod.

- Apply provisional quota admission checks in the shared authorization and
  token validity helpers, and preserve concurrently recorded same-name copied
  pod replacements by merging on the persisted UID with legacy fallback.

- Reject approval or rejection when the authorized session was replaced under the same name, and clear completed debug-session pod authorization references while retaining concurrent additions.

- Preserve concurrently created cleanup inventory entries when same-coordinate resources have distinct creation-operation provenance.

- Preserve live cleanup condition transition metadata when a stale recovery
  retry races with newly retained residual inventory.

- Keep interrupted create intents in cleanup inventory until their UID is
  known or the original resource is proven absent; validation-failure audit
  events are emitted once per persisted failure.

- Include the DebugSession namespace in activation audit targets and make audit
  manager helper tests drain asynchronously queued events through `Close`.

- Keep cleanup status-patch errors separate from cleanup-operation failures in
  audit events, and include the cluster in activation event details.

- Redact structured diagnostic authorization headers and remove obsolete variable-sanitization warnings; template serialization remains mandatory.

- Align template and cluster-binding duration schemas with supported week, year, and fractional sub-day values.

- Align all shared `ParseDuration` CRD fields, including debug sessions, pod-copy TTL,
  recording retention, Keycloak timeouts, and breakglass session/escalation limits,
  with the supported duration syntax.

- Report invalid terminal-recording retention once and test every catalogue utility job at the requested dispatch revision.

- Verify SLSA provenance for both published reference image and catalogue chart,
  preserve reference namespaces safely during EXIT cleanup, and keep catalogue
  integration checks on the requested workflow ref.

- Parse debug-session expiry grace periods with the shared duration parser.

- Omit disabled deployment variables from requester template discovery.

- Retry deadline synchronization quietly while tracked Jobs are waiting to start.

- Document and test conservative fractional-second flooring for Job deadlines,
  while keeping field indexes registered when controllers are disabled.
- Keep tracked debug Job deadlines aligned with the latest committed session expiry,
  including delayed starts and shorter live leases.
- Retain auxiliary-resource cleanup inventory while a UID-matched delete is held
  by a finalizer, and retire it only after the object is gone.
- Require an explicit recorded or operator-approved original UID for auxiliary
  cleanup when a create outcome did not persist; copied ownership markers cannot
  authorize a same-name replacement.

- Include diagnostic-artifact-collector in aggregate multi-platform utility builds.

- Reject malformed chart SBOMs against the SPDX 2.3 schema before release attestation.

- Retain tracked-resource cleanup inventory while the original resource remains pending finalizers.

- OCI attestation verification now rejects unsupported or duplicate image
  platforms instead of silently filtering unverified descriptors. Dump-reader
  copy limits are enforced on a single opened source descriptor, including
  growth after validation, and reference fixtures use run-scoped names and
  cleanup labels that cannot remove pre-existing resources.
- Catalogue publication verification now requires exactly one linux/amd64 and
  one linux/arm64 utility manifest after excluding attestation descriptors.
- Cluster-validator node and namespace readiness checks now follow Kubernetes
  continuation tokens instead of inspecting only the first list page.
- Unsupported terminal recording errors identify the requested
  `spec.audit.enableTerminalRecording` field and the unavailable transport.
- Cluster-validator report publication now refuses to replace an existing
  report, including when the destination appears concurrently.
- Dump-reader rejects control characters in reported filenames, preventing
  metadata output from injecting additional report fields.
- Dump-reader removes its private temporary output when a copy is interrupted,
  preventing partial artifacts from remaining in the output volume.

- Static pod overrides now serialize explicitly empty command and argument
  lists through server-side apply, so an administrator can clear a previous
  override. Job workloads retain exact owner-chain cleanup and spoke workload
  RBAC for batch resources.
- Local BuildKit OCI archives retain strict attestation checks for Statement
  v0.1/v1 and SLSA v0.2/v1 provenance forms; descriptor annotations remain
  bound to the referenced image digest. Multi-architecture validation uses a
  named non-artifact OCI export and verifies the untouched archive; subject
  normalization is not part of the production build path.
- Helm chart provenance reruns fail closed unless the pulled remote package is
  byte-identical to the package whose SBOM is being attested.
- Terminal recording requests fail closed before approval or mode selection,
  including kubectl-debug, while the terminal-byte transport remains unavailable.
- Renewing a Job-backed DebugSession now commits the session expiry and renewal
  count before synchronizing its tracked batch/v1 debug workload Job deadline;
  a target failure is retried by reconciliation without double-counting, with a
  live session and privileged cluster-configuration fence before each patch.
- Reference usage cleanup bounds every waited Kubernetes delete and makes EXIT
  cleanup explicitly nonblocking; the API reference now lists `Job` among the
  allowed `workloadType` values.
- Release-values verification no longer depends on ripgrep and its negative
  fixtures now assert the intended digest and evidence validation failures.
- Canceled kubectl-debug requests now bound post-mutation status reconciliation,
  and successful or recovered ephemeral-container operations refresh the
  allowed-Pod UID used for webhook authorization.

### Security

- Raise the frontend `shell-quote` override to 1.11.0 or later to fix command
  injection via line terminators after comment tokens (GHSA-pqg4-j6r4-53mv),
  without downgrading `concurrently`.

- Update frontend transitive dependencies `postcss-selector-parser` to 7.1.6,
  `proxy-addr` to 2.0.8, and `source-map-js` to 1.2.2 to fix selector parsing
  CPU exhaustion (GHSA-rj75-hqrm-r3gf), IPv4-mapped IPv6 trust subnet IP spoofing
  (GHSA-jqcg-44mw-7w3h), and indexed source-map denial of service
  (GHSA-68fv-2mgg-jv7q).

- Bound retained terminal kubectl-debug operation evidence while preserving all
  Prepared intents, so terminal history cannot block ClusterConfig deletion.
- Preserve serialized debug template variable values exactly, including
  multiline and Unicode content, during validation.
- Restrict webhook local-part compatibility to single-at-sign email identities and skip alias lookups for email-form requesters (PR #1326).
- Filter Breakglass grants used for DebugSession creation by the request issuer unless the grant explicitly allows IDP mismatch (PR #1326).
- Keep DebugSession creation grant matching exact to authenticated username/email claims; email local-part aliases remain limited to the issuer-scoped webhook compatibility path (PR #1326).
- Allow the webhook's issuer-scoped email alias fallback when exact sessions are expired or issuer-ineligible, while preserving eligible exact-match precedence and issuer ambiguity rejection (PR #1326).
- Use indexed BreakglassSession lookups for DebugSession grant checks while retaining a fresh-reader fallback when the cache has no eligible exact grant (PR #1326).
- Revalidate positive cached DebugSession grants through the fresh reader, rejecting revoked or deleted sessions and stale object identities (PR #1326).
- Disable trusted raw field output for a complete debug template set when Sprig
  mutation functions can modify requester-visible maps during rendering.

- Validate both device-login verification URLs before displaying or opening them.

- Use accurate generic wording for privacy-preserving plain-SMTP recipient command diagnostics.

- Recognize Kubernetes scheduling defaults on debug workload Pods, validating
  named-class additions against the spoke PriorityClass while retaining explicit
  template fields, controller UID checks, and strict ReplicaSet template matching.

- Reject unsupported audit namespace selector exclusions before replacing active
  sinks; migrate these exclusions to namespace patterns before upgrading.

- Enforce Kafka audit credential namespaces, redact webhook URL diagnostics and
  debug backend denials, hide plain-SMTP Bcc recipients, and invalidate cached
  signing keys when identity-provider trust settings change.

- Require explicit controller namespace values for AuditConfig Kafka Secret references and avoid tracking unused OIDC fallback Secrets when fallback is disabled.

- The packaged controller Deployment passes its pod namespace to the audit service namespace guard, preventing valid audit Secret references from being rejected as unconfigured.

- Track inherited OIDC fallback Secrets only when refresh fallback is enabled, while preserving cache invalidation for active primary credentials.

- Clear inherited OIDC fallback credentials when resolving new settings, including
  transitions to direct OIDC configuration.

- Keep refresh tokens stripped when browser storage fails, redact approval-page HTTP errors, and cap mock dataset scaling.

- Avoid duplicate approval-page error logging and preserve one contextual toast for unexpected approval failures.

- Preserve contextual diagnostics when debug template output validation rejects unsafe actions.

- Debug template admission now checks output actions without executing template code. Dynamic string output must end in a scalar serializer; migrate aliases and transformed expressions to `yamlQuote`. Runtime removes `env`/`expandenv` and limits serialized output to 1 MiB. Requester values are preserved; `yamlQuote` and `yamlSafe` always emit strings. Auxiliary defaults use category keys and inaccessible select defaults are omitted.

- Deduplicate notification group badges and avoid a second explicit-user email
  when that recipient is already covered by an approver group.

- Report unresolved privacy membership as notification suppression separately from
  the normal case where all recipients were filtered by configuration.

- Bound per-group notification attribution rendering while preserving the full
  membership snapshot used for privacy exclusions and hidden approver filtering.

- Restrict session notification group recipients to the configured approver
  identity providers; unresolved membership never falls back to another provider,
  including hidden and excluded groups.

- Scope session request emails to the matched escalation, suppress notifications
  when hidden or excluded group membership is unresolved, and remove hidden group
  names from email content.

- Log cluster identity-policy lookup failures and attribute issuer uniqueness errors to the configured issuer or fallback authority field.

- Explain how to recover legacy debug sessions whose auxiliary resource UIDs were not recorded.

- Reuse each provider/group membership result within one pod-security approval decision, including failed lookups, while retrying on later decisions.

- Accept configured Kubernetes default node-condition toleration durations when checking debug workload identity, and reuse one live Pod lookup per authorization request while retaining UID checks.

- Use indexed advisory quota prechecks when durable admission is enabled, retaining authoritative enforcement before session success.

- Reuse provider-bound approver group resolvers after reloading provider configuration and credentials; unchanged providers retain the configured membership-cache TTL.

- Reject missing, empty, or multiple issuer extras explicitly for ephemeral-container subresource requests, including updates that add no containers; valid issuer provenance and an active session are required before inspecting additions. Resolve debug constraints into independent snapshots so returned values cannot mutate template or binding configuration.

- Quota admission rejects ambiguous escalation ownership and reclaims durable reservations only under quota or storage pressure, reducing unrelated API reads while preserving exact-UID checks.
- Fail writing-role startup when the durable quota namespace is empty, with actionable flag and environment-variable guidance; read-only instances may omit it.
- Saturated quota cleanup continues checking other reservations after an unreadable UID while retaining that slot and failing closed when capacity remains unproven.
- Retry debug-session quota admission after the reconciler advances the resource
  version, rechecking the original UID and spec; API creation is never repeated
  and replacement or terminal objects fail closed.

- Update the frontend development dependency `qs` to 6.16.0 to fix query parsing and serialization denial-of-service advisories.

- Update vulnerable Go crypto and frontend humanfs dependencies. Trivy filesystem findings now produce visible warnings and retained reports on pull requests; main, scheduled, and manual scans still fail on findings.

- Bind session owner and debug participant operations to their authenticated identity provider and issuer, enforce cluster identity-provider allowlists, and retain approver provider provenance. Unbound legacy identities are accepted only in an explicitly resolved single-provider configuration; multi-provider deployments must migrate ambiguous legacy sessions. Spoke debug authorization and ephemeral admission require issuer propagation.

- Preserve the original session resource version on status writes so concurrent cancellation or withdrawal cannot be overwritten by stale approval.

- Pod security policy honors inherited root identity, present label keys, valid namespace filters, and exact escalation ownership. Additional approvals use each recorded approver's identity provider for explicit-user restrictions and group membership; explicit approver email matching is case-insensitive. Unknown legacy group provenance fails closed; debug admission retains issuer-bound owner/participant checks and spoke namespace labels.
- Session quota reservations persist across replicas and crashes while preserving provider-bound identity and approval history. Debug lifecycle and workload deployment stop on unresolved binding policy.
- The packaged controller Deployment passes its pod namespace as the durable quota and breakglass resource namespace, so API admission can create the shared reservation ledger.
- **DebugSession authoring guidance**: Added provider-neutral documentation for
  digest-pinned utility templates, namespaced RBAC, isolation, lifecycle
  cleanup, and downstream admission boundaries.
### Changed

- Adopt public `t-caas-go-library` certificate setup and audit URL redaction
  while preserving certificate/leadership and HTTP response contracts. Hide
  opaque URL diagnostics without changing domain readiness decisions.

- Simplify internal backend/frontend helpers and E2E setup without changing
  matching, normalization, session actions, or retry behavior; reuse one
  port-forward lifecycle helper and Vite's native literal dynamic imports
  (PR #1414).

- Clarified privileged CR writers, browser token storage, and the gateway/network
  authentication required for both SAR webhook routes (PR #1311).

- Refresh embedded Kubernetes CRD schemas and the certificate-manager test recorder for the Kubernetes/controller-runtime dependency update.

- **Frontend Node.js engine baseline**: Raised the frontend package, lockfile,
  documentation, and all `setup-node` CI pins to Node.js 24.15.0, the minimum
  Node 24 release line required by the existing dependency graph (including
  the `abbrev` and `nopt` versions brought in by Dependabot #1288). The
  supported engine range is `^24.15.0 || >=26.0.0`, and a contract test keeps
  dependency engines and CI pins aligned without admitting Node 25.

- Preserve independently managed escalation validation and group-sync status fields during concurrent updates.

- Keep debug session CRUD fixtures in the hub namespace while using the default
  `breakglass-debug` target, and use valid exact node names in Helm scheduling
  fixtures.

- **OIDC credential and issuer boundaries**: Refuse discovery and token-endpoint
  redirects, preserve explicit issuer bindings in runtime selection and admission,
  and invalidate cluster credentials
  when an inherited IdentityProvider client Secret changes. An escalation with an
  updated specification remains unavailable until its Ready condition reflects
  the current generation.

- Hardened bgctl OAuth endpoint and redirect handling, device timing, bounded response reads, terminal output, token-cache isolation, config redaction, and Windows private-file creation. Existing token caches require reauthentication; see [CLI security safeguards](docs/security-defender-cli.md).

- Preserve healthy, known-empty, and provider-scoped privacy group snapshots for
  restricted session notifications without changing approver readiness.

- Refresh workload-debug Alpine bind-tools, curl and jq pins and the node-maintenance flock pin so image validation can build against the current Alpine 3.24 repositories.

- Reject ambiguous normalized IdentityProvider issuers at authentication and
  duplicate effective issuers at admission. An explicit `spec.issuer` now takes
  precedence over `oidc.authority`; configure it to match the token issuer.

- Prevent debug bindings from widening template duration and renewal limits,
  including the default renewal cap, and ignore legacy empty cluster selectors.

- Reject nonfinite numeric variables and overflowing extended durations, and
  avoid disclosing restricted extra-deploy options in validation errors.

- Recheck debug-session state and participant authority before spoke mutations,
  retain late ephemeral-injection evidence, and compensate copied/node pods with
  UID-guarded deletion. Cross-cluster revocation remains non-atomic.

- Enforce resolved node affinity and legacy target namespaces, preserve empty
  affinity restrictions, and deny approver reads when a recorded binding is missing.

- Resolve debug-notification excluded group members before filtering mailboxes,
  and preserve historical participant leave timestamps across repeated requests.

- Bind debug resource cleanup, readiness, and pod access to original UIDs; retain cleanup inventory when cluster access is unavailable. Legacy sessions have an explicit operator recovery path. Reject unsupported denied-node globs at admission instead of silently ignoring them; migrate these entries to exact node names or denied node labels before upgrading.
- **Authorization webhook session selection**: Register shared BreakglassSession
  field indexes even when reconcilers are disabled, so approved sessions remain
  discoverable by the SubjectAccessReview path (PR #1297).
- **`bgctl session drop` empty requests**: Omit the JSON `Content-Type` header
  for empty drop requests, matching the API's empty-body contract (PR #1298).
- **Authorization webhook cache consistency**: Refresh session selection from
  the live API reader when an indexed cache lookup has no currently eligible
  session, avoiding transient denials after approval or cache lag (PR #1300).
- **Node-maintenance recovery verification outcome**: Recovery evidence now
  distinguishes a verified-file digest mismatch from failure to capture, read,
  or parse a digest. Both outcomes fail closed without executing kexec, while
  preserving the truthful outcome for incident handling.
### Changed

- Static pod overrides now apply the same validated container command and
  argument fields as templated overrides.
- Catalogue utility integration now includes a multi-architecture and real-kind
  proof for the diagnostic artifact collector.
- Release automation now builds, publishes, signs, and attests every catalogue
  utility image before resolving immutable release references.
- Cluster-validator pod checks now exclude only the exact in-cluster validator
  pod when both Downward API identity values match; incomplete identity fails
  safe by excluding nothing.
- Cluster-validator pod readiness excludes both Succeeded and Failed terminal
  pods, uses bounded continuation-token pages, and
  stops at the first unhealthy active pod, while preserving exact validator
  self-pod exclusion and fail-closed list errors.
- Pod-template cleanup now migrates pre-UID auxiliary resources only when their
  legacy session name and source-session markers both identify the terminating
  session; partial or mismatched markers remain protected.
- Network-debug integration now requires the pwru proof in CI, allows a bounded
  BPF-detach window after SIGINT, and deletes only resources carrying this run's
  exact ownership label after daemon-reachable checks.
- Cluster-validator reports now reject traversal and symlink escapes, use
  owner-only report permissions, and preserve post-upgrade diagnostics in a
  credential-free CI artifact on failure.
- Security CI now fails closed on malformed or incomplete gosec SARIF output
  and reports analyzer/load errors instead of treating skipped packages as a
  clean scan.
- **Network debug image**: Rebased the runtime on the immutable netshoot v0.16
  multi-architecture manifest. The inherited netshoot toolset now supplies all
  overlapping network commands; the image retains only its bounded helpers,
  pinned `pwru` addition, and signed SBOM/provenance workflow. Tool
  inventory normalizes upstream version-banner formats while the integration
  proof exercises the network image's connectivity, packet-capture, and
  kernel-tracing operations.
- The standalone debug-session catalogue now uses an ordered, extensible
  profile list with DNS-safe names and stable generic intent names. Existing
  map-shaped profile values must be converted before upgrading; the chart
  rejects duplicate/invalid names, unresolved image references, and missing
  explicit elevated opt-in.

### Security

- Require every debug resource create intent to carry and recover by an exact
  operation identity, preventing same-session same-name objects from being adopted.

- Disable trusted raw field output for a complete debug template set when Sprig
  mutation functions can modify requester-visible maps during rendering.

- Validate both device-login verification URLs before displaying or opening them.

- Use accurate generic wording for privacy-preserving plain-SMTP recipient command diagnostics.

- Recognize Kubernetes scheduling defaults on debug workload Pods, validating
  named-class additions against the spoke PriorityClass while retaining explicit
  template fields, controller UID checks, and strict ReplicaSet template matching.

- Reject unsupported audit namespace selector exclusions before replacing active
  sinks; migrate these exclusions to namespace patterns before upgrading.

- Enforce Kafka audit credential namespaces, redact webhook URL diagnostics and
  debug backend denials, hide plain-SMTP Bcc recipients, and invalidate cached
  signing keys when identity-provider trust settings change.

- Require explicit controller namespace values for AuditConfig Kafka Secret references and avoid tracking unused OIDC fallback Secrets when fallback is disabled.

- The packaged controller Deployment passes its pod namespace to the audit service namespace guard, preventing valid audit Secret references from being rejected as unconfigured.

- Track inherited OIDC fallback Secrets only when refresh fallback is enabled, while preserving cache invalidation for active primary credentials.

- Clear inherited OIDC fallback credentials when resolving new settings, including
  transitions to direct OIDC configuration.

- Keep refresh tokens stripped when browser storage fails, redact approval-page HTTP errors, and cap mock dataset scaling.

- Disable automatic silent renewal and iframe-based session extension for frontend OIDC sessions. Production uses session storage or an in-memory fallback when browser storage is unavailable, resets stale persistent preferences, and makes a best-effort purge of legacy persistent OIDC artifacts; development-only persistent local storage remains an explicit opt-in.

- Avoid duplicate approval-page error logging and preserve one contextual toast for unexpected approval failures.

- Preserve contextual diagnostics when debug template output validation rejects unsafe actions.

- Debug template admission now checks output actions without executing template code. Dynamic string output must end in a scalar serializer; migrate aliases and transformed expressions to `yamlQuote`. Runtime removes `env`/`expandenv` and limits serialized output to 1 MiB. Requester values are preserved; `yamlQuote` and `yamlSafe` always emit strings. Auxiliary defaults use category keys and inaccessible select defaults are omitted.

- Deduplicate notification group badges and avoid a second explicit-user email
  when that recipient is already covered by an approver group.

- Report unresolved privacy membership as notification suppression separately from
  the normal case where all recipients were filtered by configuration.

- Bound per-group notification attribution rendering while preserving the full
  membership snapshot used for privacy exclusions and hidden approver filtering.

- Restrict session notification group recipients to the configured approver
  identity providers; unresolved membership never falls back to another provider,
  including hidden and excluded groups.

- Scope session request emails to the matched escalation, suppress notifications
  when hidden or excluded group membership is unresolved, and remove hidden group
  names from email content.

- Log cluster identity-policy lookup failures and attribute issuer uniqueness errors to the configured issuer or fallback authority field.

- Explain how to recover legacy debug sessions whose auxiliary resource UIDs were not recorded.

- Reuse each provider/group membership result within one pod-security approval decision, including failed lookups, while retrying on later decisions.

- Accept configured Kubernetes default node-condition toleration durations when checking debug workload identity, and reuse one live Pod lookup per authorization request while retaining UID checks.

- Use indexed advisory quota prechecks when durable admission is enabled, retaining authoritative enforcement before session success.

- Reuse provider-bound approver group resolvers after reloading provider configuration and credentials; unchanged providers retain the configured membership-cache TTL.

- Reject missing, empty, or multiple issuer extras explicitly for ephemeral-container subresource requests, including updates that add no containers; valid issuer provenance and an active session are required before inspecting additions. Resolve debug constraints into independent snapshots so returned values cannot mutate template or binding configuration.

- Quota admission rejects ambiguous escalation ownership and reclaims durable reservations only under quota or storage pressure, reducing unrelated API reads while preserving exact-UID checks.
- Fail writing-role startup when the durable quota namespace is empty, with actionable flag and environment-variable guidance; read-only instances may omit it.
- Saturated quota cleanup continues checking other reservations after an unreadable UID while retaining that slot and failing closed when capacity remains unproven.
- Retry debug-session quota admission after the reconciler advances the resource
  version, rechecking the original UID and spec; API creation is never repeated
  and replacement or terminal objects fail closed.

- Update the frontend development dependency `qs` to 6.16.0 to fix query parsing and serialization denial-of-service advisories.

- Update vulnerable Go crypto and frontend humanfs dependencies. Trivy filesystem findings now produce visible warnings and retained reports on pull requests; main, scheduled, and manual scans still fail on findings.

- Bind session owner and debug participant operations to their authenticated identity provider and issuer, enforce cluster identity-provider allowlists, and retain approver provider provenance. Unbound legacy identities are accepted only in an explicitly resolved single-provider configuration; multi-provider deployments must migrate ambiguous legacy sessions. Spoke debug authorization and ephemeral admission require issuer propagation.

- Preserve the original session resource version on status writes so concurrent cancellation or withdrawal cannot be overwritten by stale approval.

- Pod security policy honors inherited root identity, present label keys, valid namespace filters, and exact escalation ownership. Additional approvals use each recorded approver's identity provider for explicit-user restrictions and group membership; explicit approver email matching is case-insensitive. Unknown legacy group provenance fails closed; debug admission retains issuer-bound owner/participant checks and spoke namespace labels.

- Session quota reservations persist across replicas and crashes while preserving provider-bound identity and approval history. Debug lifecycle and workload deployment stop on unresolved binding policy.
- The packaged controller Deployment passes its pod namespace as the durable quota and breakglass resource namespace, so API admission can create the shared reservation ledger.

### Added

- **DebugSession authoring guidance**: Added provider-neutral documentation for
  digest-pinned utility templates, namespaced RBAC, isolation, lifecycle
  cleanup, and downstream admission boundaries.
- **Diagnostic artifact collector utility image**: Added the bounded,
  immutable `diagnostic-artifact-collector` image for reviewed system-summary
  and crashdump collection recipes, with private archive hand-off and a
  controller-issued upload boundary.
- **Network-debug utility image**: Added the generic, digest-pinned
  `network-debug` intent image with bounded network capture, selected-Pod
  EphemeralContainer capture, host packet tracing, runbooks, and behavioral
  CI proofs.
- **OCI runbook bundle contract**: Documented the generic, additive contract for
  mounting signed, digest-pinned documentation bundles into approved debug
  templates through Kubernetes image volumes. The controller continues to use
  the built-in runbooks when an optional bundle is absent and leaves capability,
  signature, and provenance enforcement to the platform admission pipeline.
- **Storage diagnostics utility image**: Added the bounded `storage-debug`
  image with mounted-volume fio/ioping checks and controller-owned kubestr
  storage workflows.
- **Standalone debug-session catalogue**: Added the OCI-ready
  `debug-session-catalogue` Helm chart with neutral workload, network,
  storage, dump-access, network-repair, node-recovery, and cluster-validation
  profiles. Requesters, approvers, targets, images, and the target namespace are
  configurable; elevated profiles are disabled and require explicit opt-in.
- **Node-maintenance utility image**: Added the generic, digest-pinnable
  `node-maintenance` intent image with read-only node recovery evidence, exact
  controller-approved link, auto-negotiation, neighbor, and bridge-FDB repair,
  and fixed-provider recovery-input validation that never executes kexec. Its
  runbooks, MOTD, bounded evidence bundles, controller-bound approval tuple,
  node-level operation lock, and cleanup/expiry integration define the
  supported operational boundary.

### Fixed

- **Kubectl-debug operation outcome retention**: Reconciler cleanup now uses
  live status reads, preserves and monotonically merges concurrent operation
  evidence, records deterministic target authorization/validation/conflict
  failures as `Failed`, and retains all inventory and operation states unchanged
  when their ClusterConfig is deleted. Recovery waits through the full API mutation
  timeout so slow requests cannot be finalized by a concurrent reconcile.
- **DebugSession cleanup identity fencing**: Kubectl-debug outcome and cleanup
  status writes now require the original DebugSession UID, captured no-binding
  decisions remain immutable through status admission, and cleanup retries
  instead of reporting success when tracked spoke resources cannot be reached
  because the cluster client provider is unavailable.
- **DebugSession cluster-deletion and approval-read fencing**: DebugSession
  deployment now establishes pod-template auxiliary resources with create-first
  ownership checks that avoid adopting foreign same-name objects, failed
  sessions with tracked spoke resources block ClusterConfig finalizer removal,
  and reconciler setup restores uncached approval reads plus audit Secret
  namespace wiring.
- **ClusterConfig cleanup inventory fencing**: ClusterConfig finalizers now
  remain until retained inventory is gone for every DebugSession state,
  including sessions terminalized during the same reconciliation. Cleanup also
  preserves concurrently recorded auxiliary child-document UIDs.
- **Auxiliary cleanup retries**: Additional resources are retried after their
  primary document has already been deleted, and completed auxiliary history no
  longer keeps ClusterConfig deletion blocked.
- **Failed-session cleanup completion**: Fully deleted auxiliary history no
  longer causes a Failed DebugSession to requeue forever.
- **Allowed pod identity tracking**: DebugSession status now records each
  allowed Pod UID, including Pods created by API-mediated debug operations, so
  webhook authorization remains bound to the original Pod after same-name
  replacement; refreshes accept a new UID only for a Pod proven to belong to
  the session's recorded workload.
- **DebugSession authorization discovery**: Webhook authorization now retries
  live DebugSession discovery when the informer cache has not observed a newly
  active session. The fallback is scoped to the selected ClusterConfig
  namespace and session cluster label with bounded pagination while retaining
  the live expiry, participant, and Pod UID fences before allowing pod
  operations.
- **DebugSession participant identity**: Active owner participants now retain
  the requesting session's identity-provider name and issuer so webhook pod
  authorization preserves issuer provenance in multi-provider deployments.
- **Hard-expiry CI diagnostics**: Diagnostic redaction now covers compact JWTs
  with short segments, and the hard-expiry port-forward lane records only a
  candidate proven to be available. SSA coverage also verifies immutable debug
  authorization snapshots.
- **DebugSession quota admission ordering**: The lifecycle reconciler now
  completes durable quota admission before resolving or activating a
  DebugSession, and API completion retries resource-version conflicts against
  fresh same-UID objects without duplicating ledger reservations.
- **DebugSession API mutation identity matching**: Mutating kubectl-debug
  operations now authorize requester and participant identities using the same
  provider-aware username/email matching used by read authorization, preventing
  valid API-mediated ephemeral-container requests from being denied when the
  username claim differs from the recorded user identifier.
- **Durable kubectl-debug operation outcomes (PR #1278)**: Ephemeral-container
  intent is persisted before the target mutation, with exact target/request
  matching during recovery and terminal evidence retained through cleanup.
- **Hard expiry and authorization caching**: Authorization now fails closed
  at the exact `expiresAt` boundary, cannot be resurrected by stale writes or
  cached decisions, and shipped Kubernetes 1.34+ examples disable both
  positive and negative webhook decision caches.

### Removed

- **Broad `flush-neighbors` network action (breaking)**: Removed the prior
  broad neighbor-flush interface. It is superseded by independently approved,
  intent-specific `neighbor-replace` for one exact neighbor tuple,
  `bridge-fdb-replace` for one exact FDB tuple, and read-only `node-recovery`
  evidence when mutation is not required.

### Changed

- Clarified privileged CR writers, browser token storage, and the gateway/network
  authentication required for both SAR webhook routes (PR #1311).

- Refresh embedded Kubernetes CRD schemas and the certificate-manager test recorder for the Kubernetes/controller-runtime dependency update.

- **Frontend Node.js engine baseline**: Raised the frontend package, lockfile,
  documentation, and all `setup-node` CI pins to Node.js 24.15.0, the minimum
  Node 24 release line required by the existing dependency graph (including
  the `abbrev` and `nopt` versions brought in by Dependabot #1288). The
  supported engine range is `^24.15.0 || >=26.0.0`, and a contract test keeps
  dependency engines and CI pins aligned without admitting Node 25.

### Fixed

- Static pod overrides now serialize explicitly empty command and argument lists through server-side apply, so an administrator can clear a previous override. Job workloads retain exact owner-chain cleanup and spoke workload RBAC for batch resources.
- Helm chart provenance reruns use the canonical package digest, preserving deterministic release identity across archive timestamps.

- Hardened catalogue release verification and debug workload rendering: exact
  OCI attestation links, byte-identical chart reruns, strict release tags,
  complete workload selectors, and rejected unknown pod overrides. (#1256)
- Debug-session pod-template cleanup now preserves live unmarked resources
  whose names were reused, requiring exact original UID ownership; legacy
  sessions require explicit operator recovery before cleanup.

- Preserve independently managed escalation validation and group-sync status fields during concurrent updates.

- Keep debug session CRUD fixtures in the hub namespace while using the default
  `breakglass-debug` target, and use valid exact node names in Helm scheduling
  fixtures.

- **OIDC credential and issuer boundaries**: Refuse discovery and token-endpoint
  redirects, preserve explicit issuer bindings in runtime selection and admission,
  and invalidate cluster credentials
  when an inherited IdentityProvider client Secret changes. An escalation with an
  updated specification remains unavailable until its Ready condition reflects
  the current generation.

- Hardened bgctl OAuth endpoint and redirect handling, device timing, bounded response reads, terminal output, token-cache isolation, config redaction, and Windows private-file creation. Existing token caches require reauthentication; see [CLI security safeguards](docs/security-defender-cli.md).

- Preserve healthy, known-empty, and provider-scoped privacy group snapshots for
  restricted session notifications without changing approver readiness.

- Refresh workload-debug Alpine bind-tools, curl and jq pins and the node-maintenance flock pin so image validation can build against the current Alpine 3.24 repositories.

- Reject ambiguous normalized IdentityProvider issuers at authentication and
  duplicate effective issuers at admission. An explicit `spec.issuer` now takes
  precedence over `oidc.authority`; configure it to match the token issuer.

- Prevent debug bindings from widening template duration and renewal limits,
  including the default renewal cap, and ignore legacy empty cluster selectors.

- Reject nonfinite numeric variables and overflowing extended durations, and
  avoid disclosing restricted extra-deploy options in validation errors.

- Recheck debug-session state and participant authority before spoke mutations,
  retain late ephemeral-injection evidence, and compensate copied/node pods with
  UID-guarded deletion. Cross-cluster revocation remains non-atomic.

- Enforce resolved node affinity and legacy target namespaces, preserve empty
  affinity restrictions, and deny approver reads when a recorded binding is missing.

- Resolve debug-notification excluded group members before filtering mailboxes,
  and preserve historical participant leave timestamps across repeated requests.

- Bind debug resource cleanup, readiness, and pod access to original UIDs; retain cleanup inventory when cluster access is unavailable. Legacy sessions have an explicit operator recovery path. Reject unsupported denied-node globs at admission instead of silently ignoring them; migrate these entries to exact node names or denied node labels before upgrading.

- **Authorization webhook session selection**: Register shared BreakglassSession
  field indexes even when reconcilers are disabled, so approved sessions remain
  discoverable by the SubjectAccessReview path (PR #1297).
- **`bgctl session drop` empty requests**: Omit the JSON `Content-Type` header
  for empty drop requests, matching the API's empty-body contract (PR #1298).
- **Authorization webhook cache consistency**: Refresh session selection from
  the live API reader when an indexed cache lookup has no currently eligible
  session, avoiding transient denials after approval or cache lag (PR #1300).
- **Diagnostic collector traversal bound**: Crashdump enumeration now uses
  bounded NUL spools and fixed directory/regular-file filters while retaining
  the 30-second process-group deadline, exact entry/candidate diagnostics, and
  copy-time no-follow validation. A wrapper-forked traversal descendant is
  terminated and verified absent before any spool is consumed. Expired
  controller upload responses are terminal and are not retried. A concurrent
  enumeration deadline deterministically retains its timeout diagnostic.
- **Network-debug script guard checks**: Replaced ambiguous shell guard chains
  with explicit conditionals to keep static checks and runtime behavior aligned.
- **Network-debug Docker collision diagnostics**: Distinguish foreign or
  occupied resources from Docker inspection failures during integration
  preflight, so only a proven-absent name can be claimed and collision cleanup
  remains fail-closed.
- **Storage image behavior CI cleanup**: The storage-debug integration cleanup
  now tolerates auto-removed Docker containers recorded in cidfiles while still
  refusing to delete foreign, still-existing containers.
- **Storage image behavior Kind image resolution**: The Kind integration proof
  now accepts both explicit and implicit `:latest` containerd references and
  deduplicates by manifest digest before creating the immutable local image
  reference.
- Debug-session workload rendering now applies selector ownership labels to
  DaemonSet pod templates, matching Deployment and Job behavior and preserving
  Kubernetes selector validity.
- `debug-kube-api` now writes a valid bearer Authorization header and workload-
  debug helper tests validate authenticated calls without leaking credentials.
- Workload-debug integration diagnostics now always use the fixture kubeconfig,
  preventing accidental fallback to a developer's ambient cluster context.
- Debug-session catalogue chart docs now show valid list-based profile override
  patterns and point to complete fixture values for Helm rendering.
- Debug-session docs now include `workloadType: Job` behavior and bounded
  one-shot execution semantics.
- Debug-session catalogue schema now uses the same grouped duration grammar as
  the CRD (`^([0-9]+(ns|us|ms|s|m|h|d))+$`) for `defaultDuration` and
  `maxDuration`.
- Catalogue utility integration now runs storage image mounted-volume checks
  through the `storage-diagnostics` dispatcher and removes a stale network job
  build reference to a non-existent kubestr fixture path.

## [0.1.0-rc.8] - 2026-08-22

### Added

- **User-flow recordings**: Added reproducible, narrated and paced E2E API/webhook, `bgctl`/`kubectl`, standalone browser/console, and synchronized browser-plus-console recordings covering denial, approval, Kubernetes identity/API access, deny-policy precedence, DebugSession creation, and debug-pod `tcpdump` usage.

### Fixed

- Persist empty approver-group membership as `[]` instead of invalid `null`, and
  avoid repeated warning logs for an unchanged expected-empty group state. (#1244)

## [0.1.0-rc.7] - 2026-08-12

### Changed

- Updated the frontend minifier to Terser 5.50.0 after completing the dependency audit.

### Fixed

- Bumped `escalation-config` to chart version `0.3.4` so the release can publish a unique OCI chart artifact.

## [0.1.0-rc.6] - 2026-08-11

### Fixed

- **Helm chart release version**: Bumped `escalation-config` to chart version `0.3.3` so the next release can be published without colliding with the existing GHCR package version `0.3.2`.
- Frontend error banners now explicitly open their Scale notification and place details and retry actions in its visible text slot.

## [0.1.0-rc.5] - 2026-08-11

### Fixed

- Disabled IdentityProviders now report `Ready=False` with reason `Disabled`, clear stale group-sync health, and emit an unavailable event instead of claiming a successful configuration reload.
- **Group-less JWT tokens could trigger an unintended cluster-based group lookup fallback** (security): the JWT auth middleware only set the request `groups` context key when the token's `groups`/`realm_access` claim resolved to a non-empty list, so a token that legitimately asserted "user belongs to zero groups" was indistinguishable from a token that carried no group claim at all. `GET /api/breakglassEscalations` and `POST /api/breakglassSessions` used this ambiguous empty state as their trigger to fall back to a live cluster-based group lookup (impersonated `SelfSubjectReview`), silently replacing the token's explicit "no groups" assertion with whatever groups the cluster happened to report for the user, which could surface or authorize escalations the token itself did not grant. The middleware now always sets the `groups` context key (with an empty slice) whenever the token carries a `groups`/`realm_access` claim, and both consumers now key their cluster fallback on context-key presence rather than list length, so an empty-but-present token claim is honored as-is.
- **AD/Keycloak approver group reporting**: Existing empty groups are reported as `GroupMembersEmpty`, while missing groups return an explicit sync failure, remove stale cached approvers, and emit a `GroupNotFound` warning instead of being treated as successful empty groups. (#1224)
- Preserve notification exclusions and hidden approver filtering when a follow-up group resolver is unavailable by reusing request-resolved group memberships.

## [0.1.0-rc.4] - 2026-08-05

### Fixed

- **TOFU CA pinning was silently ineffective** (security): the TOFU-captured spoke CA was written to Secret key `ca.crt` but read back from `value`, so with `allowTOFU: true` and `caSecretRef.key` omitted the persisted trust anchor was never re-read and TOFU re-bootstrapped trust on every controller restart or reschedule — turning the documented "MITM possible on first connect only" guarantee into "MITM possible on every restart, undetected". The pre-flight `ClusterConfig` checker saw the Secret present and stayed silent. All secret-key defaults are now defined once in `api/v1alpha1/secretref_defaults.go` and shared by every read, write and admission path; a CA found only under the legacy key `value` is still honoured, warned about via a `ClusterCASecretLegacyKey` event, and migrated on the next write; and a CA that contradicts the persisted pin is now a hard `TOFU CA pin mismatch` failure instead of a silent re-pin. See [Upgrade impact](docs/keycloak-configuration.md#upgrade-impact--tofu-ca-pinning-and-secret-key-defaults).
- **Rotated refresh token could overwrite the seed token** (security): admission validated `rotatedRefreshTokenKey` against the CRD default `value` while the runtime resolves an omitted `refreshTokenSecretRef.key` to `token`, so `rotatedRefreshTokenKey: token` was accepted as a distinct key and then aliased onto the seed token at runtime — risking permanent loss of spoke access. Admission now rejects any `rotatedRefreshTokenKey` that a refresh-token read could resolve to.
- **Impersonation no longer leaks onto the shared cached spoke REST config**: `createImpersonatedClient`
  wrote `Impersonate` directly onto the `*rest.Config` returned by `ClientProvider.GetRESTConfig`,
  which is the shared cached pointer for that spoke. The impersonated ServiceAccount identity
  persisted on the cache entry, so subsequent unrelated consumers of the same spoke config (the
  authorization webhook's SAR checks, session cleanup, workload deployment, cached clientsets)
  silently acted as that ServiceAccount until the TTL expired, and concurrent reconciles raced on
  one struct. The config is now copied with `rest.CopyConfig` before any mutation, matching the
  existing pattern in `group_checker.go` and `session_controller_approval_utils.go`. `GetRESTConfig`
  now documents the read-only ownership contract for its return value.
- **DebugSession no longer activates without approval when an explicit `bindingRef` is unresolvable**:
  a failed `DebugSessionClusterBinding` lookup was only logged as a warning before falling through
  to auto-discovery. Since the binding carries the approver configuration, a transient API error
  made `requiresApproval` see no approvers and the session activated with no approval at all. An
  unresolvable explicit `spec.bindingRef` is now treated as *indeterminate*: the session state is
  left untouched (no access granted, nothing terminally failed), the reconcile is requeued with
  backoff, and the condition is surfaced via an Error log, the new
  `debug_session.binding_unresolved` audit event and the new
  `breakglass_debug_session_binding_unresolved_total` metric. Sessions without a `bindingRef` still
  auto-discover exactly as before.
- **DenyPolicy risk scoring now inspects ephemeral containers**: `detectRiskFactors`,
  `calculateRiskScore` and `isHostPathWritable` each built their container list from
  `spec.containers` plus `spec.initContainers` only, so `spec.ephemeralContainers` — the primary
  debug primitive this operator injects — was exempt from the guardrail meant to police it. All
  three now evaluate ephemeral containers as well. **This tightens enforcement:** see
  [Upgrade impact](#upgrade-impact-denypolicy-ephemeral-containers) below.
- **`ClientProvider.GetAcrossAllNamespaces` is deterministic and fails closed on ambiguity**: it
  returned the first Go map-iteration / list match on cluster name, so when two namespaces held a
  `ClusterConfig` with the same `metadata.name` the same cluster name could resolve to a different
  spoke cluster across calls — and this path is reached from the authorization webhook. It now
  errors on ambiguity, matching the semantics its unexported `getAcrossAllNamespacesLocked` twin
  already had. Single-match and not-found behaviour are unchanged. `ensureClusterWideUniqueName`
  admission validation already prevented duplicates, so this is defence in depth. The fail-closed
  path is observable: the cache-hit ambiguity branch now still counts the lookup in
  `breakglass_cluster_cache_hits_total` and both branches increment the new
  `breakglass_cluster_cache_ambiguous_total{cluster,source}`, so repeated ambiguity errors are
  visible in monitoring instead of only in logs.
- **OIDC proxy CORS header**: API CORS preflight responses now allow `X-OIDC-Authority` for browser-based multi-IDP OIDC proxy flows. (#1130)
- **Audit Kafka requiredAcks**: Kafka audit sinks now preserve an explicit `requiredAcks: 0` no-ack configuration instead of treating it as unset and defaulting to all replicas.
- **BreakglassSession list filters**: Session status listing now pushes exact state filters through the cache index and deduplicates multi-state results before applying cluster, user, or group filters.
- **Frontend My Sessions history**: My Sessions now includes expired and idle-expired breakglass sessions without duplicating sessions returned by multiple state queries.
- **bgctl update archive downloads**: Release archive downloads are now capped before extraction, with bounded error-body reads for failed download responses.
- **Frontend auto-logout warning**: Session-expiry warnings now read OIDC users from session storage, tolerate blocked browser storage, and hide when stored user data disappears.
- **bgctl OIDC device login bounds**: Device-code login polling now honors context cancellation promptly and bounds OIDC response body reads.
- **Frontend direct approval route refresh**: Direct approval pages now reload session details when navigating between `/session/{name}/approve` links within the same mounted view.
- **Frontend debug refresh accessibility**: The Debug Sessions refresh icon button now exposes a screen-reader label through Scale's `inner-aria-label`.
- **BreakglassSession ownership filters**: `mine=true` and `approvedByMe=true` no longer implicitly include sessions where the caller is only an approver unless `approver=true` is also requested.
- **Scheduled activation stale-state guard**: Scheduled activation now re-reads each waiting session before granting access and skips sessions that already left `WaitingForScheduledTime`, preserving concurrent terminal transitions.
- **Cleanup cancellation propagation**: Background cleanup now threads cancellation through scheduled activation and session-expiry passes so shutdown and timeout signals stop the whole pass promptly.
- **DebugSession operation authorization**: Usernames loaded from request context are trimmed before debug-session read and kubectl-debug authorization checks, and viewer participants now receive `403 Forbidden` for mutating kubectl-debug endpoints.
- **BreakglassSession state filters**: `GET /api/breakglassSessions` now returns `400 Bad Request` for unknown non-empty `state` filter tokens.
- **DebugSession reconciler audit and failure mail wiring**: Lifecycle audit events and requester failure emails now use the configured audit and mail services, while invalid failure-mail recipients are rejected before enqueueing.
- **Audit webhook sink auth and TLS**: Webhook audit sinks now apply `authSecretRef` bearer/basic credentials and `tls.caSecretRef`/`insecureSkipVerify` settings when constructing the outbound HTTP client, while preserving explicitly configured `Authorization` headers. (#1141)
- **Audit filtering enforcement**: Global `AuditConfig.spec.filtering` event-type filters now run before manager queueing and synchronous writes, and configured user, namespace, resource, event-type, and sink severity filters are enforced before events reach audit sinks. (PR #1143)
- **BreakglassSession duplicate cleanup live guard**: Duplicate-session cleanup now revalidates live session state before terminating duplicates, preserving concurrent rejection, withdrawal, expiry, or activity transitions.
- Added `maxItems` limit to `PodSecurityScope.Subresources`.
- **Frontend modal dismissal**: Approval, review, and withdraw modals now keep destructive actions mounted while requests are in flight, and support Escape or modal-close dismissal only when closing is safe.
- **Frontend: review owner actions**: Session review cards now match owners from profile email and preferred username claims so owners see the correct Drop/Cancel actions. (#859)
- **Frontend debug-session creation**: Scheduling options now only affect pod placement, and the create form no longer submits delayed-start fields unsupported by the DebugSession API.
- Prevent unbound growth of BreakglassSession status conditions by deduplicating updates.

- Fixed single resource table formatting in `bgctl` commands.

- Fixed duplicate session error when status initialization fails.

### Added

- **`breakglass_cluster_cache_ambiguous_total{cluster,source}` metric**, incremented when a
  cluster-name lookup is rejected because the name resolved to multiple `ClusterConfig` objects
  (`source` is `cache` or `list`). Alert on any non-zero value: cluster-wide name uniqueness has
  been violated and name-based lookups — including the authorization webhook path — are failing
  closed.
- **`debug_session.binding_unresolved` audit event** (severity `warning`, classified sensitive so it
  is never sampled or dropped) and **`breakglass_debug_session_binding_unresolved_total{cluster,reason}`
  metric**, emitted when a `DebugSession` names an explicit `spec.bindingRef` that cannot be
  resolved. `reason` is `binding_not_found` or `binding_lookup_failed`.

### Upgrade impact: DenyPolicy ephemeral containers

<a id="upgrade-impact-denypolicy-ephemeral-containers"></a>

DenyPolicy risk scoring now evaluates `spec.ephemeralContainers` in addition to `spec.containers`
and `spec.initContainers`. This **tightens** enforcement and is a behaviour change.

**Config shape whose meaning changes** — any `DenyPolicy` with `spec.podSecurityRules`:

```yaml
apiVersion: breakglass.t-caas.telekom.com/v1alpha1
kind: DenyPolicy
spec:
  podSecurityRules:
    riskFactors:            # <- these weights now also apply to ephemeral containers
      privilegedContainer: 50
      runAsRoot: 20
      hostPathWritable: 25
      capabilities:
        SYS_ADMIN: 40
    thresholds:             # <- an unchanged threshold may now be crossed
      - maxScore: 40
        action: allow
      - maxScore: 100
        action: deny
```

No field was added, removed or renamed, and no field's syntax changed. What changes is the computed
`score`: a pod whose only risky container is an *ephemeral* one previously scored 0 for that
container and could fall in an `allow` band; it now scores the configured weights and may cross a
`warn` or `deny` threshold.

- **Who is affected:** clusters that run a `DenyPolicy` with `podSecurityRules` **and** whose debug
  sessions inject privileged / root / capability-granting / writable-`hostPath` ephemeral containers.
  If your DenyPolicy has no `podSecurityRules`, or your debug templates inject only unprivileged
  ephemeral containers, nothing changes.
- **Direction of change:** allow → warn/deny only. Nothing that was previously denied becomes
  allowed.
- **Before upgrading:** review `breakglass_pod_security_risk_score` and your `thresholds`. If you
  had (unknowingly) relied on the under-scoring, raise the relevant `maxScore` bands, or add the
  affected factors to `podSecurityOverrides.exemptFactors` for the escalations that legitimately
  need them.
- **Detection after upgrade:** a step change in `breakglass_pod_security_denied_total` or
  `breakglass_pod_security_warnings_total` for a given `policy` label.

The other three fixes in this release are pure correctness fixes with no behaviour change in the
non-buggy case:

- The impersonation copy and the `GetAcrossAllNamespaces` determinism fix are behaviour-identical
  whenever the buggy condition is absent (no impersonation configured; exactly one `ClusterConfig`
  per cluster name — which admission validation already enforces).
- The `bindingRef` fix is scoped strictly to "explicit `spec.bindingRef` that failed to resolve".
  Sessions without a `bindingRef`, and sessions whose `bindingRef` resolves, behave exactly as
  before. It introduces **no new lockout path**: the session state is left untouched rather than
  being set to the terminal `Failed` state, so a transient error resolves on the next reconcile and
  no operator is locked out mid-incident.

### Security

- **DebugSession `extraDeployValues` YAML injection**: End-user supplied values are now escaped where they enter the template render context (`buildVarsFromSession`), instead of relying on template authors remembering the opt-in `yamlQuote`/`yamlSafe` helpers — which the auxiliary-resource renderer did not even expose. A value containing a line terminator (LF, CR, CRLF, NEL, U+2028, U+2029) could previously close the scalar it was substituted into and inject **sibling YAML keys**; via `podOverridesTemplate` this let an unprivileged requester set `hostNetwork`, `hostPID` or `hostIPC` on the debug pod, which `applyPodOverridesStruct` applied verbatim. Line terminators are now collapsed to a single space and leading `---`/`...` document markers are defused. Values are escaped rather than rejected, and altered variables are logged. **Upgrade impact**: a template that deliberately relied on a multi-line variable to inject YAML structure will no longer do so — inline structural interpolation must be expressed in the template itself (or via `nindent`), not smuggled through a user-supplied value.
- **DebugSession approval with an empty approver set**: An absent or empty `approvers` set (`nil`, `{}`, or `users: [] / groups: []`) no longer authorizes every authenticated user to approve or reject a session. The read authorizer already required a configured approver set via `debugSessionApproversConfigured`; the approve/reject path now applies the same predicate, so the two agree. Self-approval remains blocked. **Upgrade impact**: none in practice — `requiresApproval()` uses the same predicate, so sessions with an empty approver set are auto-approved and never enter `PendingApproval`, and both endpoints reject sessions that are not in that state. No session that was approvable before is unapprovable now. Operators who intended four-eyes control must name approvers explicitly; an empty set gates nothing and never did.
- **Required IdentityProvider JWT audience validation**: `IdentityProvider.spec.oidc.expectedAudience` is now required and CRD-backed auth refuses providers without it. Existing IdentityProvider resources must be updated with an expected audience and the OIDC provider must issue tokens whose `aud` claim contains that value before upgrading.
- **DebugSession denial and HTTP log redaction**: Frontend HTTP error logging and unauthorized DebugSession cluster-denial responses now avoid exposing bearer tokens or template cluster patterns.
- **bgctl self-update checksum enforcement**: `bgctl update` now refuses to install
  release archives when the matching `.sha256` asset is missing or cannot be
  downloaded, instead of proceeding without verification.
- **BreakglassEscalation admission validation**: Escalation duration fields now reject non-positive or malformed values consistently, `idleTimeout` and `approvalTimeout` are checked against the effective `maxValidFor`, and invalid cluster glob patterns are rejected before they can affect session admission.
- **OIDC upstream response handling**: OIDC discovery, JWKS, userinfo, token, and Keycloak API reads now enforce bounded response bodies, preventing oversized identity-provider responses from exhausting controller memory. (#1131)
- **BreakglassSession approver IDP enforcement**: Approval and rejection requests now enforce `BreakglassEscalation.spec.allowedIdentityProvidersForApprovers`, denying approvers whose authenticated IdentityProvider is missing or not allowed.
- **Frontend debug logging hardening**: Production builds no longer enable verbose debug logging from URL or localStorage flags, group and claim refresh diagnostics log only counts and claim keys instead of sensitive group memberships or full profile claims, and stale OIDC refresh tokens are removed from browser session state when users are loaded.
- **BreakglassSession approval safety**: Classic session approval now rejects pending sessions whose approval timeout has already elapsed, scopes approval authorization to the `BreakglassEscalation` that owns the session when an owner reference is present, and checks approval/rejection authorization before body validation or state-specific errors so unrelated callers cannot infer session details.
- **DebugSession leave access revocation**: Debug session participant indexes, webhook pod-operation authorization, and kubectl-debug active-session lookup now ignore participants after `status.participants[].leftAt` is set, ensuring leaving a session revokes debug pod access immediately.
- **DebugSession renewal authorization**: Debug session renewals now require the requester or an active `owner`/`participant` status entry; `viewer` entries and participants with `leftAt` set can no longer extend session lifetime.
- **No-body action request validation**: Classic session `withdraw`, `drop`, and `cancel`, plus debug session `join`, `leave`, and `terminate`, now reject non-empty request bodies instead of silently ignoring unexpected payloads. Frontend and `bgctl` clients now send these lifecycle actions without placeholder JSON bodies.
- **BreakglassSession approver group cache isolation**: Approval authorization now caches approver group membership per target cluster and user, uses resolved escalation approver group members when available, falls back to target-cluster groups while resolved approver membership is missing, and only falls back to authenticated request-token groups when the target lookup fails or returns only Kubernetes `system:*` groups. This prevents group membership resolved for one cluster from authorizing approval checks for another cluster during the same request context without breaking identity-provider approver groups that are not visible through Kubernetes SelfSubjectReview.
- **Cluster approval policy lookup**: Breakglass session approval checks now resolve cluster-level `blockSelfApproval` and `allowedApproverDomains` from the unique `ClusterConfig` name, so platform-namespace cluster safeguards apply to tenant-namespace escalations unless the escalation explicitly overrides them. Ambiguous duplicate `ClusterConfig` names now fail closed instead of falling back to permissive defaults. (#858)
- **BreakglassSession approval-link metadata authorization**: `GET /api/breakglassSessions?token=<session-name>` now applies the same requester, approver, and historical-approver read authorization as named session reads before returning `valid`, `canApprove`, or `alreadyActive` metadata.
- **BreakglassSession approval body validation**: Classic session approve and reject endpoints now reject malformed optional approver bodies, unknown JSON fields, and trailing JSON values instead of approving or rejecting with silently discarded payloads.
- **DebugSession API request body validation**: Debug session create, join, renew, approve, reject, and kubectl-debug operation endpoints now reject unknown JSON fields, trailing JSON values, and malformed optional bodies instead of silently ignoring client typos or invalid payloads.
- **DebugSession cluster authorization precedence**: Debug session creation now checks template or binding access before returning ClusterConfig readiness, missing-cluster, or tenant-alias errors, preventing unauthorized callers from probing cluster state through error messages.
- **Debug session read authorization**: `GET /api/v1/debugSessions` now returns only sessions visible to the authenticated caller, and `GET /api/v1/debugSessions/{name}` rejects unrelated authenticated users with `403 Forbidden` instead of exposing debug session spec/status details.
- **DebugSession binding label hardening**: `DebugSessionClusterBinding.spec.labels` can no longer overwrite controller-owned DebugSession identity labels, preserving name-based lookup, template/cluster attribution, and audit correlation while still propagating ordinary custom labels.
- **DebugSession self-approval identity matching**: Debug session approve/reject authorization now blocks requester self-approval when either the authenticated username or email matches `spec.requestedBy` or `spec.requestedByEmail`, preventing requester email aliases from approving their own pending sessions through approver groups.
- **DebugSession binding-scoped approvers**: Debug sessions created through a `DebugSessionClusterBinding` now authorize approve/reject actions only against the recorded binding's approvers, preventing sibling bindings for the same template and cluster from granting approval.
- **DebugSession namespace constraint enforcement**: `DebugSessionClusterBinding.spec.namespaceConstraints` can no longer widen template namespace boundaries. Bindings cannot enable user-selected namespaces when the template disables them, requested namespaces must satisfy both template and binding allow filters, and binding denied namespaces are added without removing template denies.
- **Reason policy enforcement**: Debug session request, approval, and rejection endpoints now enforce the effective template or cluster-binding reason policy, including mandatory and minimum-length rules. Breakglass session approval/rejection endpoints now enforce the session's stored mandatory approval reason policy instead of relying on UI-only validation.
- **DebugSession scheduling option ACL enforcement**: `DebugSessionTemplate` and `DebugSessionClusterBinding` scheduling option `allowedUsers` and `allowedGroups` are now enforced at session creation for selected options and required defaults. Unauthorized requests receive `403 Forbidden` instead of creating a debug session with restricted scheduling constraints.
- **DebugSession implicit binding ACL enforcement**: Debug session creation now authorizes the requester against the selected `DebugSessionClusterBinding.spec.allowed` when a matching binding is applied implicitly, preventing template-allowed users from receiving binding-scoped constraints or privileges that the binding does not grant them.
- **OIDC group path matching hardening**: JWT group claims now preserve hierarchical group paths such as `/tenant/admin` instead of collapsing them to the leaf name `admin`, keeping `BreakglassEscalation` group matching exact and preventing same-leaf group collisions across OIDC hierarchies.
- **DenyPolicy webhook evaluation now fails closed**: Authorization requests are denied when DenyPolicy listing/evaluation fails or when namespace labels required for selector-based DenyPolicy rules cannot be loaded, preventing policy bypass during cache or spoke-cluster lookup errors.
- **Breakglass session detail authorization**: `GET /api/breakglassSessions/{name}` now only returns session details to the requester, an authorized approver, or a recorded historical approver. Requester/self-approval comparisons consistently match email, preferred username, or subject claims. Other authenticated users receive `403 Forbidden` instead of the session spec/status.
- **bgctl local secret file permissions**: `bgctl` now tightens existing config and file-backed token cache files to owner-only permissions (`0600`) before writing inline OIDC client secrets or cached tokens, preventing permissive pre-created files from remaining group/world-readable. Existing writable files in non-writable directories continue to be updated through a secure in-place fallback.
- **Production RBAC least privilege**: The production `config/base` render no longer includes the broad auth-checker impersonation helper that granted the manager ServiceAccount unrestricted `users` and `groups` impersonation. Debug-session impersonation remains an explicit opt-in grant for named ServiceAccounts.
- **Scheduled breakglass session slot accounting**: `WaitingForScheduledTime` sessions now block duplicate requests and count against per-user and per-escalation session limits while they wait for their scheduled start, without granting access before activation.
- **Breakglass session expiry race guard**: Approved-session time expiry and pending-session approval timeout now re-check the live session state with conflict retries before writing terminal status, preventing cleanup from overwriting concurrent withdraw/reject/drop transitions. Approval-timeout sessions now also set `status.reasonEnded=approvalTimeout`.
- **Debug session authorization hardening**: Debug session creation now enforces `DebugSessionTemplate`/`DebugSessionClusterBinding` requester allowlists, validates explicit `bindingRef` values against the selected template and cluster, requires invited users plus enabled terminal sharing for join requests, prevents join callers from self-selecting the privileged `participant` role, and ignores stale `Active` debug sessions after `status.expiresAt` for renewals, leave/terminate requests, and pod-operation authorization.
- **Debug session kubectl-debug operation hardening**: Ephemeral-container injection, pod-copy creation, and node-debug pod creation now reject stale `Active` debug sessions after `status.expiresAt` instead of allowing mutations until cleanup flips the session state. Ephemeral-container namespace selector policies now evaluate live namespace labels and fail closed when labels cannot be fetched, `allowPrivileged: false` rejects privileged ephemeral-container requests, `allowedImages` entries are treated as exact references or explicit glob patterns instead of implicit prefixes, and node-debug pods use the session's resolved `targetNamespace`. Kubectl-debug policy or request failures, including missing pod targets for ephemeral-container injection, now return 4xx responses instead of generic internal errors.
- **Frontend dependency audit fixes**: Updated vulnerable Babel and brace-expansion transitive dependencies in the frontend lockfile, deduplicated Babel parser/types resolutions, and raised the frontend Node.js minimum plus CI runtime baseline to 24.11.0.
- **IdentityProvider TLS hardening**: Admission, JWT/JWKS validation, the OIDC proxy, and Keycloak group sync now fail closed when `spec.oidc.insecureSkipVerify` or `spec.keycloak.insecureSkipVerify` is enabled. Configure `certificateAuthority` for private or self-signed identity provider certificates. The single-cluster E2E setup now injects the generated Keycloak CA instead of disabling TLS verification, and TOFU handshakes are bounded by a fallback deadline.
- **OIDC proxy multi-IDP TLS selection**: Requests that use `X-OIDC-Authority` now build their upstream TLS trust from the selected enabled `IdentityProvider` instead of falling back to the default provider. Missing, disabled, or unlisted authorities fail closed.
- **Per-user rate limiting on session creation**: `POST /api/breakglassSessions` now enforces a per-user rate limit (10 requests/minute, burst of 1) keyed on the authenticated user's email. Requests exceeding the limit receive `429 Too Many Requests` with a `Retry-After` header indicating when to retry. A valid `email` claim is required; requests without one are rejected.

### Added

- **Helm ValidatingAdmissionPolicy opt-in**: The `escalation-config` chart can optionally render phase-1 ValidatingAdmissionPolicy and binding resources with Kubernetes 1.30+ server-side validation coverage.
- **`--disable-session-rate-limit` flag**: New CLI flag (`BREAKGLASS_DISABLE_SESSION_RATE_LIMIT` env var) replaces the strict session-creation rate limiter with a permissive one (1000 req/s, burst 10000). Intended for E2E testing and development environments only. Do not use in production.

### Fixed
- **Deployment topologies**: Added `--enable-controllers` (`ENABLE_CONTROLLERS`) to isolate backend reconcilers, controller field indexes, cache invalidation handlers, and status updaters from component-specific pods. Lease creation is skipped whenever the effective role configuration does not need leader election, reducing RBAC requirements for webhook-only or frontend-only deployments.
- **BreakglassSession validation**: `BreakglassSession` objects with whitespace-only `cluster`, `user`, or `grantedGroup` fields are now rejected during validation.
- **DebugSessionClusterBinding collision admission**: Duplicate effective binding display names for the same template and cluster are now checked with a live API reader during admission, preventing cache lag from allowing conflicting bindings immediately after another binding is created.

- **Audit sink circuit breaker implementation**: The audit Kafka/webhook sink circuit breaker now uses the maintained `github.com/sony/gobreaker/v2` state machine instead of a custom in-house implementation while preserving the existing sink metrics, state reporting, force-open/close controls, and half-open probe limits.

- **Frontend: share Multi-IDP contract types across model and service layers**: `frontend/src/services/multiIDP.ts` now imports and re-exports the canonical `IDPInfo` and `MultiIDPConfig` definitions from `frontend/src/model/multiIDP.ts`, and the frontend multi-IDP tests now exercise the real shared service/model contract instead of duplicating local interfaces.
- **BreakglassEscalation reconciliation and events**: Escalation reconciliation now reacts to all spec generation changes and deletion timestamp updates, and Kubernetes Events emitted through the breakglass recorder retain a valid involved-object namespace when the scheme reference omits one.
- **DebugSession allowed pod refresh preserves live status**: The DebugSession reconciler now updates `status.allowedPods` with a field-scoped status merge patch, preventing a stale active-session reconcile from overwriting newer API-side participants, renewal count, or expiration updates while refreshing the pod list.
- **Debug session hidden binding discovery**: The template cluster-options API now omits `DebugSessionClusterBinding` resources with `spec.hidden: true` from UI discovery responses while preserving explicit `bindingRef` API usage for callers that already know the hidden binding.
- **Audit sampling selectors**: `AuditConfig.spec.sampling.highVolumeEventTypes` and `alwaysCaptureEventTypes` are now honored at runtime, and an explicit `sampleRate: "0.0"` drops every eligible sampled event while always-capture selectors remain exempt.
- **Frontend: debug session create wizard focus**: The debug session create flow now moves keyboard focus to the cluster configuration step after advancing from template selection, keeping keyboard and screen-reader users in the newly rendered workflow context.
- **E2E session approval races**: Audit logging and multi-cluster spoke-hub authorization E2E tests now wait for newly created Breakglass sessions to reach `Pending` through the API before approving them, avoiding status-subresource races where the approval API rejected a session whose persisted status was still empty.
- **Scheduled session expiry before activation**: Scheduled `BreakglassSession` objects whose `expiresAt` has already elapsed when cleanup reaches their `scheduledStartTime` are now marked `Expired` instead of being activated after their validity window.
- **Frontend: prevent mobile horizontal overflow on debug-session views**: Screen-reader-only toolbar labels no longer contribute to narrow viewport scroll width, and DebugSession detail cards now shrink/wrap correctly on mobile while preserving scrollable command snippets.
- **CI: pin ORT scan image**: The ORT workflow now uses a digest-pinned `ghcr.io/oss-review-toolkit/ort:89.2.0` image instead of the moving `latest` tag, avoiding transient ORT CLI startup failures from mutable container image updates.
- **Frontend: hide review actions for scheduled sessions**: Session review cards and direct review modals no longer expose approve/reject controls for `WaitingForScheduledTime` sessions, which are already approved and waiting for their scheduled start.
- **Debug session namespace semantics**: `POST /api/debugSessions` now treats legacy body `namespace` as a deprecated alias for `targetNamespace` and rejects conflicting values. DebugSession objects are always created in the matching `ClusterConfig` namespace, and named debug-session routes honor an explicit `?namespace=` hint strictly instead of falling back to another namespace.
- **DebugSession cluster binding ClusterConfig lookup**: `DebugSessionClusterBinding.spec.clusters`, DebugSession creation, DebugSession template cluster listings, and `GET /api/clusterBindings/forCluster/{cluster}` now resolve `ClusterConfig` resources by name across namespaces, while duplicate names remain ambiguous and fail closed with `409 Conflict` during debug session creation and direct cluster-binding lookups.
- **Session drop preserves scheduled approval history**: Owner `POST /api/breakglassSessions/{name}/drop` now treats approved sessions waiting for their scheduled start like active approved sessions, expiring them while preserving `approvedAt`, `approver`, `approvers`, and `approvalReason` audit metadata.
- **Breakglass approval timeout metadata**: Approval-link token validation and session detail approval metadata now fail closed for pending sessions whose `timeoutAt` has elapsed, keeping them readable to approvers but disabling approve/reject actions until cleanup records the terminal `ApprovalTimeout` state.
- **Session drop preserves terminal audit history**: Owner `POST /api/breakglassSessions/{name}/drop` now rejects sessions that are already in a terminal state instead of rewriting Rejected, Expired, IdleExpired, Withdrawn, or ApprovalTimeout sessions to `Withdrawn`.
- **Session retention is terminal-state only**: `RetainedUntil` is no longer set while sessions are pending, active, or waiting for a scheduled start. Cleanup and webhook session filtering now ignore stale retained-until timestamps on live sessions, and automatic time/idle expiry stamps retention only after the session enters a terminal state.
- **Breakglass session active filters**: `GET /api/breakglassSessions?activeOnly=true` and `state=active` now return only approved sessions that are currently granting access, excluding pending approval requests that still count toward internal session limits.
- **Debug session renewal max duration enforcement**: Renewing a debug session now rejects extensions that would move `status.expiresAt` past `status.startsAt + maxDuration`, closing a gap where near-limit sessions could be extended beyond the configured maximum total duration.
- **Debug session kubectl-debug status updates preserve live state**: Ephemeral container injection, pod copy, node debug pod creation, and kubectl-debug cleanup now merge their status changes into the latest `DebugSession` status, preserving concurrent renewals, participant changes, and other live lifecycle fields.
- **Operator runbook command accuracy**: Updated installation, upgrade, troubleshooting, deployment-targets, and leader-election documentation to use the rendered `breakglass-manager` deployment, current `app=breakglass` pod label, complete Breakglass CR backup/restore set, and current split release manifest assets instead of stale controller names or non-deployable raw directories.
- **Audit sink circuit breaker probe handling**: Half-open audit sink probes now count the request that transitions from open to half-open as in flight, release probe slots after success or failure, and retain the latest sink error without panicking when different concrete error types are observed.
- **Frontend: prevent debug panel from overlapping application modals**: The developer debug panel now closes and disables its toggle while any Scale modal is open, avoiding stacked dialogs during request, approval, and debug-session workflows.
- **Frontend: hide unauthorized debug approval actions**: Debug session list and detail APIs now return `canApprove`/`canReject` for the current caller, and the UI only renders pending-session approve/reject controls when those flags are true.
- **Frontend: enforce mandatory approval notes on direct approval links**: The dedicated session approval page now blocks approve/reject actions until a required approver note is entered, matching the pending approvals modal and backend validation policy.
- **bgctl session approver filter**: `bgctl session list --approver=false` and `bgctl session watch --approver=false` now send `approver=false` to the API instead of falling back to the server default that includes approvable sessions.
- **API request correlation compatibility**: API request tracing now accepts a valid `X-Correlation-ID` header as a compatibility alias when `X-Request-ID` is absent or invalid, keeping released `bgctl` and E2E clients correlated with server logs while continuing to return canonical `X-Request-ID` responses.
- **bgctl usage errors now exit consistently**: Nested unknown subcommands and argument/flag usage errors now return exit code `2` instead of printing parent help with success or collapsing into the generic error code.
- **ClusterConfig readiness enforced for escalation sessions**: The Escalation API now hides active escalations for registered clusters whose `ClusterConfig` has `Ready=False` or an ambiguous duplicate name, and normal breakglass session creation rejects requests for those unready or ambiguous clusters instead of relying only on the escalation object's own `Ready` condition.
- **DenyPolicy precedence is now honored during evaluation**: Multiple matching `DenyPolicy` resources are now evaluated in stable ascending `spec.precedence` order, with unset precedence defaulting to `100`, matching the documented policy semantics.
- **Debug session cluster readiness enforcement**: Debug session template and cluster-selection APIs now require matching `ClusterConfig` resources to report `Ready=True`, and debug session creation rejects requests targeting clusters that are not ready.
- **Debug session duration constraints are enforced at creation**: Debug session requests now reject non-positive requested durations and reject requested durations that exceed the effective template or cluster-binding `maxDuration`, instead of accepting them for later clamping. Direct `DebugSession` CR admission now also rejects non-positive `requestedDuration` values.
- **DebugSession binding session limits**: `maxActiveSessionsPerUser` now keys limits by requester username when an email claim is absent and ignores active sessions whose `status.expiresAt` is already in the past, preventing unrelated no-email users or stale sessions from consuming binding capacity.
- **Frontend: persistent API error states**: Request access, session search, pending approvals, and debug-session pages now show persistent error states with retry actions when primary API loads fail instead of rendering misleading empty-state messages.
- **Release: checksum all payload artifacts**: GitHub Releases now attach a release-wide SHA-256 checksum file covering manifests, the Helm chart package, `bgctl` archives, and the SPDX SBOM instead of checksumming only `bgctl` archives.
- **UI screenshot workflow failures are now visible**: The UI screenshot GitHub Actions workflow still uploads the screenshot gallery and Playwright report when screenshot generation fails, but now marks the job failed after diagnostics are available instead of allowing a green run with stale or missing screenshots.
- **Frontend: block invalid debug session create submissions**: The debug session create flow now keeps submission disabled while namespace constraints or extra deploy variable validation errors are present, preventing invalid `targetNamespace` or `extraDeployValues` payloads from being sent after inline validation marks the fields invalid.
- **Frontend: hide authenticated mobile navigation before login**: The mobile header now hides the hamburger navigation while signed out and gives the signed-in profile menu a 44px touch target on mobile and tablet viewports.
- **Release: classify stable and prerelease tags consistently**: Release image assembly now publishes the `latest` image tag only for stable `vX.Y.Z` tags, GitHub Releases for prerelease tags are marked as prereleases and cannot become the repository's Latest release, and `+build` metadata tags are rejected before Docker tag publication.
- **Frontend: restored persisted theme selection in the app header**: The accessibility remediation now keeps both theme and high-contrast controls available, persists manual light/dark selection, preserves the forced dark canvas while high-contrast mode is enabled, and avoids duplicate modal form-control IDs in debug session cards.
- **Orphaned session cleanup now restricted to terminal states**: `markCleanupExpiredSession` previously deleted orphaned `BreakglassSession` objects in any non-Pending state, including active `Approved` and `WaitingForScheduledTime` sessions that had no `RetainedUntil` set. The predicate is now an explicit allowlist of terminal states (`Expired`, `IdleExpired`, `Rejected`, `Withdrawn`, `ApprovalTimeout`) — active sessions are never deleted by the orphan cleanup path.

### Changed

- **CI/release security feedback**: Security CI now fails on enforced Go, filesystem, image, and Helm chart findings while still uploading SARIF/results for review. Tag-based releases now require strict semver tag refs and attach SBOM artifacts to release output.
- **Strict Readiness Enforcement for Escalations**: Enforced strict cluster readiness constraints across the API and session management workflows. Escalations API now defaults `activeOnly=true`, hiding unready escalations by default. Session creation logic now skips escalations that are not in a `Ready` state. Added `Ready` condition to `BreakglassEscalation` status, populated by the escalation reconciler based on validation results. `IsReady()` helper added to `BreakglassEscalation` CRD for centralized readiness checks.
- **Frontend: align UI with Telekom Scale design tokens**: Refined the Scale-based interface across cards, forms, debug-session views, error states, and session views with tokenized spacing, color, focus, and contrast updates for a more consistent accessible experience.
- **Frontend: upgrade Vite 7 → 8 and @vitejs/plugin-legacy 7 → 8** (PR #562): Major version bumps — Vite 8 replaces Rollup with Rolldown and removes esbuild in favor of Oxc. `@vitejs/plugin-vue` patch bumped to 6.0.5. No breaking changes to the frontend build configuration.
- **Frontend: upgrade TypeScript 5.9 → 6.0** (PR #596): Major version bump — TypeScript 6.0 introduces stricter inference and removes some deprecated compiler options. This PR updates the compiler version to `~6.0.2` and `@typescript-eslint/*` to 8.58.0; no source changes were required. The lockfile also updates transitive resolutions for Vite, Vitest, and Rolldown.
- **Release workflow: publish escalation Helm chart**: Tag-based releases now package `charts/escalation-config`, publish it to GHCR Helm OCI (`oci://ghcr.io/telekom/k8s-breakglass/charts/escalation-config`), and attach the chart `.tgz` to the GitHub Release assets.
- **CLI usability improvements (part 1)** ([#544](https://github.com/telekom/k8s-breakglass/issues/544)): Unsupported `-o/--output` format errors now include supported choices across `session`, `debug`, and `escalation` commands (including direct object subcommands), using the wording "unsupported output format" to distinguish known-but-unsupported formats from truly unknown values; root `--output` help text now documents `wide` and command-dependent support; `watch --interval` help text now documents Go duration syntax (`2s`, `1m`); debug `--state` flag now accepts comma-separated state values (e.g. `Active,Pending`) — the client splits on commas and sends repeated `state=` query params which the server filters case-insensitively; `bgctl config delete-context` now suggests `bgctl config get-contexts` when a context is missing.; `debug watch --show-full` now respects the `-o/--output` flag (previously always output JSON regardless of the requested format); the debug sessions list API endpoint now returns HTTP 400 for unrecognized `state=` filter values instead of silently ignoring them.
- **Frontend: UI/UX Refactoring for Theme and Contrast Toggles**: Relocated theme and high-contrast toggles to a dedicated "utilities" area in the application header for better visibility and accessibility. Added a standard icon for High Contrast mode (eye icon) and improved toggle interaction states with premium animations. Integrated theme and contrast controls into the mobile flyout menu to ensure full functionality across all device sizes. Refined layout spacing and added visual dividers for a more professional aesthetic.

### Added

- **Frontend: comprehensive accessibility improvements (WCAG 2.1 AA + AAA)**: Fixed duplicate `<main>` landmarks across all views, added ARIA roles and labels to interactive components (timers, loading spinners, action buttons, navigation), implemented route-change focus management, replaced opacity-based muted text with explicit color tokens for WCAG AA contrast compliance, added a user-facing High Contrast mode toggle (persisted to localStorage) with dedicated CSS custom property overrides achieving WCAG AAA 7:1 contrast ratios for both light and dark themes, enforced WCAG AAA 44×44px minimum touch/click target sizes on interactive elements in High Contrast mode (`[data-high-contrast="true"]`), expanded `@media (forced-colors: active)` support for Windows High Contrast Mode, added high-contrast mode to CI screenshot tests alongside light and dark themes, and added automated accessibility regression testing in CI (`eslint-plugin-vuejs-accessibility` for lint-time checks, `@axe-core/playwright` E2E tests validating 6 pages + 3 error pages + 4 modals across 4 theme modes against WCAG 2.1 AA + AAA rules). Primary buttons retain Telekom Magenta (`#e20074`, AA-level 4.68:1 contrast) per brand guidelines; all other interactive elements meet AAA contrast. Scale shadow-DOM issues outside our control are suppressed via rule disabling and node filtering. See `frontend/SCALE_DEVIATIONS.md` for full contrast deviation rationale (PR #616).

- **Frontend: UX improvements**: Replaced heavy `<scale-divider>` section separators in cards with lighter CSS-only lines, replaced redundant static eyebrow text with contextual info (cluster name on escalation cards, cluster label on session cards), added missing `--space-2xs` design token used across 9 files, toned down the background gradient for improved readability, refactored Session Review page to use shared `PageHeader`/`LoadingState`/`EmptyState` components for consistency, removed duplicate deadline info from My Pending Requests footer (already displayed in the meta grid with countdown timers), and increased the header app-name font size to meet WCAG AAA contrast-enhanced large text thresholds while preserving the Telekom Magenta brand color.

- **Frontend: dark mode contrast and spacing fixes**: Fixed poor text-on-background contrast for all four semantic tone chips in dark mode (info, success, warning, danger) by replacing low-contrast text colors with AAA-compliant values in `base.css`. Replaced Telekom Magenta accent color on status details, session subtitles, and countdown timers with accessible text tokens that meet WCAG AAA on dark surfaces. Widened button/action gaps from 4 px to 8 px in `BreakglassCard`, `SessionBrowser`, and `PendingApprovalsView` to eliminate touch-target collisions. Increased approval card shell padding from 2 px to 8 px. Added explicit tone text colors to `ApprovalModalContent` info and warning blocks. Replaced all hardcoded `rem`/`rgba()` CSS values in `SessionApprovalView` with design tokens. Added responsive mobile fallback for the session timeline grid to prevent narrow-width column collisions.

- **Webhook SAR metrics: removed high-cardinality `group` label** ([#527](https://github.com/telekom/k8s-breakglass/issues/527)): Removed unbounded `group` label from `breakglass_webhook_session_sar_{allowed,denied,errors}_total` metrics to prevent time-series explosion in Prometheus
- **JWT and JWKS metrics label renamed from `issuer` to `identity_provider`** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): Prometheus metrics `breakglass_jwt_validation_*` and `breakglass_jwks_cache_{hits,misses}_total` now use the `identity_provider` label (resolved IDP name) instead of `issuer` (raw URL) to prevent unbounded cardinality from attacker-controlled issuer claims. Dashboards/alerts referencing the old `issuer` label on these metrics must be updated.

### Security

- **Debug log redaction for sensitive data (F8)**: Log statements at all levels no longer emit raw OIDC group name arrays, member email/username lists, session approval tokens, or JWT token group lists. Where group lists previously appeared, only counts are logged (`groupCount`, `userGroupCount`, `approverGroupCount`, `finalGroupCount`, etc.) — raw group-name arrays and member email/username lists are removed. Approval tokens are logged only as their byte length (`tokenLen`), and JWT `rawTokenGroups` fields are omitted — only the count is logged. Per-group and per-escalation name context keys (e.g. `"group"`, `"escalation"`) are retained for operational traceability. Group name hints in log fields use a partial mask (first 3 chars + `***` for longer names; fully masked for ≤4 chars) — access controls on log aggregation systems remain necessary for full protection. Affected files span the entire session, escalation, webhook, mail queue, and debug subsystems: `group_checker.go`, `escalation.go`, `escalation_manager.go`, `escalation_controller.go`, `escalation_status_updater.go`, `session_controller_actions.go`, `session_controller_approval_utils.go`, `debug_session_api.go`, `webhook/`, and `logging.go`.
- **JWT issuer format validation (SEC-003)** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): Validate JWT `iss` claim format before JWKS routing — must be an HTTPS URL with a non-empty host and ≤512 characters; rejects `http://`, `file://`, `javascript:`, and other non-HTTPS schemes to prevent SSRF-like JWKS fetches
- **Per-issuer JWKS fetch rate limiting (SEC-004)** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): Enforce 10-second minimum cooldown between initial JWKS client creation for the same issuer, preventing DoS amplification through tokens with crafted issuer claims. Once a JWKS client is cached, subsequent refreshes (including those triggered by unknown `kid` values) are managed by keyfunc/v3's built-in deduplication; network-level and IDP-side rate limits should be configured as additional defense-in-depth
- **OIDC discovery JWKS URI origin validation (SEC-003)** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): Discovered `jwks_uri` origin (hostname and port) must match the configured authority to prevent SSRF if a compromised IDP discovery endpoint returns a malicious JWKS URI pointing to an internal, unrelated, or different-port host
- **Audience refresh singleflight deduplication** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): Periodic audience refresh from IdentityProvider now uses singleflight to prevent thundering herd when many requests arrive simultaneously after the refresh interval elapses
- **Issuer trailing slash normalization** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): `LoadIdentityProviderByIssuer` now normalizes trailing slashes in both the incoming issuer and `IdentityProvider.spec.issuer` for the primary match, consistent with the auth layer's canonicalization
- **JWT audience claim validation (SEC-005a)** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): JWT `aud` claim validation now uses `IdentityProvider.spec.oidc.expectedAudience` to prevent cross-service token confusion from other OIDC clients at the same provider. Requires a matching audience protocol mapper in the IDP.
- **JWT expiration required (SEC-005b)** ([#459](https://github.com/telekom/k8s-breakglass/issues/459)): JWT parser now rejects tokens without an `exp` claim via `jwt.WithExpirationRequired()`
- **TLS minimum version (SEC-003)** ([#459](https://github.com/telekom/k8s-breakglass/issues/459)): Set `tls.VersionTLS12` as minimum on the API server and all OIDC proxy / JWKS HTTP clients
- **X-Request-ID sanitization (SEC-004)** ([#459](https://github.com/telekom/k8s-breakglass/issues/459)): Validate `X-Request-ID` header (alphanumeric + `-_.:`; max 128 chars) and replace invalid values with a generated UUID to prevent log injection
- **Build info endpoint hardened** ([#472](https://github.com/telekom/k8s-breakglass/issues/472), SEC-008): `/api/debug/buildinfo` now exposes only `version` and `buildDate`; infrastructure details (Go version, platform, commit hash) are omitted to prevent reconnaissance
- **Security documentation expanded** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): Added SAR webhook design decision (SEC-007), token storage tradeoffs (SEC-017), build info endpoint rationale (SEC-008), and `hardenedIDPHints` default-on guidance (SEC-015) to `docs/security-best-practices.md`
- **Debug session approval fail-closed** ([#524](https://github.com/telekom/k8s-breakglass/issues/524)): Changed debug session approval authorization to fail closed when the template cannot be fetched, preventing unauthorized approvals during API errors
- **Mail queue panic recovery limit** ([#526](https://github.com/telekom/k8s-breakglass/issues/526)): Mail queue worker now stops restarting after 3 consecutive panics to prevent infinite restart loops from persistent bugs

### Fixed

- **CleanupRoutine: AuditManager now wired from cmd/main.go**: `CleanupRoutine.AuditManager` was always `nil` because `startBackgroundRoutines` never set it; audit events for debug session expiry and approval timeouts were silently dropped. Fixed by exposing `audit.Service.Manager()` and passing the result into the struct literal.
- **IDP restriction enforcement gap for per-role IDP fields**: Session validation (`validateSessionIdentityProviderAuthorization`) now considers `allowedIdentityProvidersForRequests` when the legacy `allowedIdentityProviders` field is empty, preventing unrestricted access when only per-role IDP fields are configured. Similarly, `AllowIDPMismatch` computation in session creation now accounts for both fields.
- **Frontend: redact bearer token from dev debug logs**: Dev token logging in `httpClient.ts` now logs token metadata (length) instead of the full `Authorization: Bearer <token>` value, preventing accidental credential exposure in browser console during development
- **Audit: sensitive events are no longer sampled; manager-queue overflow now falls back to sync write** — `shouldSample()` now exempts all sensitive event types from sampling regardless of `SampleRate` configuration. Sensitive types include: session request/approve/deny/reject/expire/revoke/withdraw/drop, access denial, secret CRUD, auth failure, debug session create/start/terminate/fail/expire/approval-timeout, cluster role binding create/delete, resource impersonation, policy bypass/violation, and pod security deny/warning/override. When the manager's main async queue is full, sensitive events fall back to a **direct synchronous write** path, blocking up to `WriteTimeout` to reduce drops from manager-queue overflow. This fallback does not intercept per-sink queue drops (e.g. `queue_full` or `circuit_open`). On success, `breakglass_audit_events_processed_total` and `breakglass_audit_sensitive_events_sync_written_total` are both incremented; on failure, `breakglass_audit_sink_errors_total` is incremented with `error_type=sensitive_sync_fallback`.
- **Auth and bgctl hardening follow-ups** ([#472](https://github.com/telekom/k8s-breakglass/issues/472)): Multi-IDP auth now returns accurate client messages for unknown-issuer vs transient/rate-limited JWKS failures, keeps audience-refresh cache updates eviction-safe, rejects issuer inputs that normalize to empty values, validates IDP authority URLs before OIDC discovery fallback, emits a stable `identity_provider=single-idp` label in single-IDP mode, and throttles repeated expected-audience refresh attempts after refresh errors to avoid per-request retry storms. `bgctl update` now uses command-scoped request contexts, separates metadata-request and binary-download HTTP timeouts, escapes release tags before building GitHub API paths, removes partially extracted binaries on extraction errors, and propagates non-EOF probe-read errors during size-limited archive extraction. `MarshalIdentityProviderToJSON` now emits a sanitized payload that omits runtime secrets (for example client secrets, service-account tokens, and raw provider config)
- **Docs: wrong file reference** ([#530](https://github.com/telekom/k8s-breakglass/issues/530)): Fixed `.github/copilot-instructions.md` referencing non-existent `pkg/policy/evaluator.go` → `pkg/policy/deny.go`
- **Docs: unimplemented exit codes** ([#542](https://github.com/telekom/k8s-breakglass/issues/542)): Removed documented exit codes 2-8 from `docs/cli.md` that were never implemented in `bgctl`
- **Frontend: stable v-for key in BreakglassSessionReview** ([#535](https://github.com/telekom/k8s-breakglass/issues/535)): Use `metadata.name` as the primary `v-for` key with `bg.name` as fallback, removing the array-index-based fallback that caused incorrect component reuse during filtering
- **Frontend: guard missing route params in DebugSessionDetails** ([#536](https://github.com/telekom/k8s-breakglass/issues/536)): Added type guard for `route.params.name` and early return with clear error message when the session name is missing from the URL
- **Frontend: typed defineEmits in BreakglassSessionCard** ([#545](https://github.com/telekom/k8s-breakglass/issues/545)): Converted string-array `defineEmits` to typed object syntax for compile-time payload type safety
- **WaitingForScheduledTime sessions stuck forever** ([#543](https://github.com/telekom/k8s-breakglass/issues/543)): Sessions in `WaitingForScheduledTime` state with nil or zero `ScheduledStartTime` are now expired instead of silently skipped, preventing indefinite resource retention
- **Debug session approval timeout only in cleanup task** ([#547](https://github.com/telekom/k8s-breakglass/issues/547)): `handlePendingApproval()` in the debug session reconciler now checks `DEBUG_SESSION_APPROVAL_TIMEOUT` directly, failing timed-out sessions immediately rather than waiting for the periodic cleanup routine
- **Approval email failure silent** ([#546](https://github.com/telekom/k8s-breakglass/issues/546)): Session approval API response now includes `X-Notification-Sent: true` header when the approval email is successfully enqueued, giving approvers visibility into notification delivery status
- **Helm: fail fast on missing kubeconfigSecretRef** ([#532](https://github.com/telekom/k8s-breakglass/issues/532)): Added `required` validation for `cluster.kubeconfigSecretRef.name` and `cluster.kubeconfigSecretRef.namespace` in the ClusterConfig Helm template so chart rendering fails early with a clear error instead of producing an invalid manifest
- **Helm: document ConfigMap integration** ([#533](https://github.com/telekom/k8s-breakglass/issues/533)): Added a note in the chart README clarifying that circuit breaker and telemetry ConfigMaps are not automatically mounted and must be manually integrated into the controller Deployment
- **Leader election race condition** ([#461](https://github.com/telekom/k8s-breakglass/issues/461)): Added mutex to protect concurrent `*leaderElectedCh` access from `OnStartedLeading`/`OnStoppedLeading` callbacks in `pkg/leaderelection/`
- **Dockerfile: fragile single-file COPY** ([#474](https://github.com/telekom/k8s-breakglass/issues/474) partial): Changed `COPY cmd/main.go cmd/main.go` to `COPY cmd/ cmd/` so new files added to `cmd/` are automatically included in builds
- **Makefile: test flag deduplication** ([#474](https://github.com/telekom/k8s-breakglass/issues/474) partial): Factored duplicated `-race -count=…` flags into `GO_TEST_FLAGS` variable used by `test`, `test-controller`, and `test-cli` targets; fixed e2e exclusion grep `grep -v /e2e` → `grep -vE '/e2e($|/)'` to prevent false exclusion; `GO_TEST_COUNT` defaults to `1` and supports empty override to re-enable caching
- **Metrics: `MetricsHandler()` now uses correct registry** ([#465](https://github.com/telekom/k8s-breakglass/issues/465)): Fixed to serve from `ctrlmetrics.Registry` which contains all breakglass metrics, instead of the default registry which was empty
- **E2E: retry OIDC token acquisition with backoff** ([#476](https://github.com/telekom/k8s-breakglass/issues/476)): `GetToken()` in `e2e/helpers/auth.go` now retries up to 5 times with exponential backoff (2 s → 16 s) when Keycloak is temporarily unreachable, reducing false-negative E2E failures from transient Keycloak pod restarts
- **CI Build Image attestation 404 flake**: Fixed intermittent `actions/attest-build-provenance` failures (`OCIError: Error fetching manifest — expected 200, received 404`) caused by manifest propagation delays in GHCR by: (1) separating Docker image build (local load) from registry push to eliminate digest mismatch, (2) capturing the actual registry digest from `docker push` output, and (3) adding a manifest-availability polling step (`docker buildx imagetools inspect`) that retries up to 30 times with 10 s intervals before attestation
- **JWKS auth: reuse HTTP client** ([#529](https://github.com/telekom/k8s-breakglass/issues/529)): Replaced per-request HTTP client creation in OIDC discovery with a shared `defaultHTTPClient` on `AuthHandler` for connection pooling and reduced allocations
- **Debug session metrics docs labels** ([#537](https://github.com/telekom/k8s-breakglass/issues/537)): Fixed incorrect label definitions for 10 of 13 debug session metrics in `docs/metrics.md` to match `pkg/metrics/metrics.go`
- **ParseDuration bounds checking** ([#525](https://github.com/telekom/k8s-breakglass/issues/525)): Added maximum 365-day limit to `ParseDuration` to prevent integer overflow from extremely large day values (e.g., `999999999d`)
- **E2E: retry on informer cache lag during session creation**: `CreateSession` and `CreateDebugSession` API helpers now retry on transient 403 ("no escalation found", "user not authorized for requested group") and 400 ("template not found") errors caused by informer cache propagation delay after creating escalation or template resources
- **E2E: fix CreateSessionAndWaitForPending race condition**: Always poll the API to confirm the controller has reconciled the session status, rather than trusting the create response which may not reflect the persisted status subresource
- **CI: increase Single-Cluster E2E job timeout from 45 to 60 minutes**: API E2E tests alone take ~30 minutes; the 45-minute job timeout was consistently hit before CLI E2E tests could complete
- **CI: increase Multi-Cluster E2E test timeout from 30m to 45m**: The 280-test suite occasionally exceeded the 30-minute Go test timeout
- **E2E: port-forward keepalive for CI stability**: All long-lived E2E port-forwards now use `while true` restart loops to auto-recover from idle timeouts, pod restarts, and network drops
- **E2E: added missing MailHog port-forward in CI workflow**: The CI workflow's port-forward setup step killed all port-forwards from `kind-setup-single.sh` but did not restart the MailHog port-forward, causing notification e2e tests to fail with `connection refused` on port 8025
- **E2E: increased OIDC token retry window**: Bumped token request retries from 5 to 8 attempts with capped 10s backoff (~60s total window) to tolerate port-forward reconnection delays
- **E2E: increased GetToken retry window to 12 attempts**: Extended from 8 to 12 attempts (~120s total window) to tolerate Keycloak pod recovery during extended outages in CI
- **E2E: added retry with exponential backoff to offline token requests**: `ObtainOfflineRefreshTokenWithRetry` now uses exponential backoff and callers increased from 3 to 8 attempts to survive port-forward restarts
- **E2E: added retry to RequireKeycloakReachable pre-check**: The Keycloak reachability pre-check now retries 5 times with backoff instead of failing immediately on first port-forward drop
- **E2E: added retry to ObtainClientCredentialsToken**: Client credentials token requests now retry 8 times with exponential backoff to tolerate Keycloak transient unavailability
- **CI: increase API E2E and OIDC E2E Go test timeouts from 30m to 45m**: Keycloak token retry overhead during port-forward drops can consume 90+ seconds per incident, causing test suite timeouts at 30 minutes

### Removed

- **Dead code: unused `ErrAccessNotFound`** ([#534](https://github.com/telekom/k8s-breakglass/issues/534)): Removed unused sentinel error from `pkg/breakglass/session_manager.go`
- **Dead code: 6 unwired metrics** ([#540](https://github.com/telekom/k8s-breakglass/issues/540)): Removed `IndexLookupTotal`, `IndexFallbackScans`, `AuxiliaryResourceFailures`, `AuditSinkHealthy`, `AuditSinkConsecutiveFailures`, `AuditSinkLastSuccessTime` — declared and registered but never incremented anywhere
- **Helm: orphaned PodDisruptionBudget** ([#541](https://github.com/telekom/k8s-breakglass/issues/541)): Removed PDB template from `escalation-config` chart — it references a Deployment that doesn't exist in this chart
- **Gateway API documentation** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): Removed `docs/gateway-api-configuration.md` — feature not shipped yet
- **OpenTelemetry tracing documentation and Helm values** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): Removed `docs/opentelemetry-tracing.md`, `configmap-telemetry.yaml` template, and `cluster.telemetry` Helm values — tracing not yet implemented
- **Deprecated `logger-console` module** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): Deleted `frontend/src/services/logger-console.ts` — all logging consolidated into `@/services/logger`

### Added

- **Helm chart `values.schema.json`** ([#473](https://github.com/telekom/k8s-breakglass/issues/473) OPS-004): Added JSON Schema validation for the escalation-config Helm chart values, enabling IDE autocompletion and `helm lint` validation
- **Cache-Control headers for frontend assets** ([#473](https://github.com/telekom/k8s-breakglass/issues/473) OPS-006): `/assets/` paths now return `Cache-Control: public, max-age=31536000, immutable` for Vite-hashed static files
- **OTel init failure metric and `--otel-required` flag** ([#473](https://github.com/telekom/k8s-breakglass/issues/473) OPS-007): New `breakglass_telemetry_init_failed` gauge is set to 1 when OpenTelemetry initialization fails; new `--otel-required` flag makes this failure fatal instead of degrading gracefully
- **Extended OIDC authentication modes** ([#479](https://github.com/telekom/k8s-breakglass/issues/479)): Added offline refresh token flow, token exchange support, and configurable fallback policy (`fail` or `skip`) for ClusterConfig OIDC authentication. Includes OIDC secret watching for automatic cache invalidation, E2E tests, and comprehensive documentation
- **Test coverage for `awaitShutdownSignal`** ([#469](https://github.com/telekom/k8s-breakglass/issues/469)): Added 4 unit tests in `cmd/main_test.go` covering signal-handling, error-propagation, unbuffered-channel, and race scenarios; added 3 tests in `pkg/webhook/webhook_controller_test.go` verifying functional option injection, default initialization, and nil guards
- **Cached Kubernetes Clientset per cluster** ([#457](https://github.com/telekom/k8s-breakglass/issues/457)): `fetchPodFromCluster` and `fetchNamespaceLabels` in the webhook controller now use a cached `kubernetes.Clientset` per cluster (with TTL-based eviction) instead of creating a new clientset on every call
- **CAPI-style patchHelper for cache-aware SSA**: Added `PatchApply*` functions in `pkg/utils/patchhelper.go` (spec) and `api/v1alpha1/applyconfiguration/ssa/patchhelper.go` (status) that read the current state from the informer cache before issuing an SSA Patch. If the owned fields already match, the API call is skipped entirely, saving thousands of no-op PATCH requests per reconciliation cycle. All 48 SSA call sites (7 spec, 2 unstructured, 39 status) are transparently upgraded via delegation from existing `Apply*` functions. Inspired by `cluster-api`'s patchHelper pattern.
- **Package-level godoc** ([#418](https://github.com/telekom/k8s-breakglass/issues/418)): Added missing godoc comments to all exported types and functions in `api/v1alpha1/`
- **ValidatingAdmissionPolicy Phase 1 — Warn mode** ([#315](https://github.com/telekom/k8s-breakglass/issues/315)): Added a kustomize Component at `config/components/vap/` deploying ValidatingAdmissionPolicy resources (K8s 1.30+) alongside existing webhooks. Covers BreakglassSession (required fields, spec immutability, state transitions), BreakglassEscalation (approvers, identifier format, duplicate detection, IDP exclusivity), ClusterConfig (auth config exclusivity, duplicates), and IdentityProvider (OIDC/HTTPS requirements, Keycloak conditional). All bindings use Warn+Audit mode — no requests are blocked. Documentation at `docs/validating-admission-policy.md`.
- **Tests for security-critical session expiry and activation** ([#420](https://github.com/telekom/k8s-breakglass/issues/420)): Added `expire_approved_sessions_test.go` (10 test cases covering TTL expiry, near-future boundary condition, zero ExpiresAt, multiple sessions, large TTL, idempotency) and `scheduled_activation_test.go` (11 test cases: 9 activation + 2 constructor, covering time-based activation, nil/zero ScheduledStartTime, boundary activation, cross-state isolation). Replaced placeholder `BreakglassSessionCard.spec.ts` with 25 real component tests covering rendering, timeline, all session states, event emissions, and edge cases.
- **CEL validation expressions on CRDs** ([#313](https://github.com/telekom/k8s-breakglass/issues/313)): Added `x-kubernetes-validations` CEL rules to `BreakglassEscalationSpec` (approver required, blockSelfApproval guards, IDP field exclusivity), `SessionLimitsOverride` (unlimited/limits exclusivity), and `DenyPolicySpec` (at least one rule required). Go webhook validation mirrors all CEL rules as defense-in-depth. Added `MaxItems` constraints to bound CEL cost estimation (approvers.groups=30, users=100, hiddenFromUI=30, IDP lists=20). CRD manifests regenerated. Added CRD schema validation test (offline + envtest API server) and `make validate-crds` target. CI workflow split: `lint-test` → parallel `lint` + `unit-tests` + `crd-validation` + `npm-audit` jobs.
  - **Breaking**: `DenyPolicy` resources with zero `rules` and no `podSecurityRules` are now rejected on create/update. Existing empty `DenyPolicy` resources must be updated to include at least one rule before upgrading.
  - **Breaking**: `MaxItems` constraints added to array fields — `approvers.users` (100), `approvers.groups` (30), `approvers.hiddenFromUI` (30), `allowedIdentityProviders*` (20 each). Existing resources exceeding these limits will be rejected on update.
- **OpenTelemetry tracing support** ([#317](https://github.com/telekom/k8s-breakglass/issues/317)): Added distributed tracing via OpenTelemetry. Configurable via CLI flags (`--otel-enabled`, `--otel-exporter`, `--otel-endpoint`), environment variables (`OTEL_ENABLED`, `OTEL_EXPORTER_OTLP_ENDPOINT`), or `config.yaml` (`telemetry` section). Supports OTLP gRPC, stdout, and no-op exporters. Gin middleware creates spans for every HTTP request. Graceful shutdown flushes pending spans. See `docs/opentelemetry-tracing.md`.
- **Gateway API support for webhook exposure** ([#316](https://github.com/telekom/k8s-breakglass/issues/316)): Added a kustomize Component at `config/components/gateway-api/` that replaces the default Ingress with a Gateway API HTTPRoute and ReferenceGrant. Includes implementation examples for Istio, Envoy Gateway, and Kong, with comprehensive documentation at `docs/gateway-api-configuration.md`. The component is opt-in and does not affect existing Ingress-based deployments.
- **Circuit breaker for spoke cluster communication** ([#419](https://github.com/telekom/k8s-breakglass/issues/419)): Added per-cluster circuit breaker in `pkg/cluster/` that detects unreachable spoke clusters and fails fast instead of blocking on TCP timeout. Configurable thresholds (failure/success count, open duration) via `config.yaml`. Emits Prometheus metrics for circuit state, transitions, rejections, and consecutive failures per cluster. Transient error classification ensures auth/config errors don't trip the breaker.
- **Round displayed request durations** ([#399](https://github.com/telekom/k8s-breakglass/issues/399)): Added `formatDurationRounded()`, `formatDurationFromSecondsRounded()`, and `formatRoundedSeconds()` to the `useDuration` composable. Durations >= 1h are rounded to the nearest 5 minutes, durations >= 1m are rounded to the nearest minute, and durations < 1m show exact seconds. Applied to the Approval Modal and Pending Approvals views.
- **Persist Session Browser filters across tab switches** ([#400](https://github.com/telekom/k8s-breakglass/issues/400)): Filter settings in the Session Browser are now backed by a Pinia store with `sessionStorage` persistence. Filters survive tab/view navigation and page reloads within the same browser tab. Includes schema versioning for graceful migration and 8 unit tests.
- **Auth-operator integration documentation**: Added `docs/auth-operator-integration.md` covering the authorization chain, role generation flow, shared group naming, deployment considerations, combined monitoring, and troubleshooting when using auth-operator alongside k8s-breakglass (resolves #311)
- **Confirmation dialog for withdraw action** ([#397](https://github.com/telekom/k8s-breakglass/issues/397)): Replaced the browser-native `window.confirm` with a polished `scale-modal` confirmation dialog when withdrawing requests. Applied to both My Pending Requests and Session Browser views. Shows the request name and a clear warning that the action cannot be undone.
- **Copy-to-clipboard for kubectl exec command** ([#398](https://github.com/telekom/k8s-breakglass/issues/398)): Added a "Copy" button next to the `kubectl exec` command on the Debug Session Details page, with visual "Copied!" feedback. Introduced `useClipboard` composable with Clipboard API support and textarea fallback.
- **Cosign keyless signing for release images**: Release workflow now signs container images and mirrors cosign signature/attestation OCI artifacts to the Artifactory registry using `cosign copy` on a best-effort basis, enabling supply-chain verification on both GHCR and Artifactory
- **SBOM generation re-enabled**: Release workflow now generates SPDX-JSON SBOM via Syft (anchore/sbom-action) and uploads it to the GitHub Release
- **SLSA provenance attestation re-enabled**: Assemble job now generates and pushes SLSA Build L1 provenance via actions/attest-build-provenance
- **Design decision: Keep Create() for DebugSession creation** (#382): Documented the rationale for using `Create()` instead of SSA with pre-check `Get()` for debug session creation. Added conflict detection tests verifying `AlreadyExists` behavior and immutability guarantees.
- **Duplicate session cleanup**: Periodic cleanup now detects and terminates duplicate active BreakglassSession resources sharing the same (cluster, user, grantedGroup) triple. Keeps the best candidate (by state priority: Approved > WaitingForScheduledTime > Pending, then by age) and withdraws or expires the rest. Prevents split-brain grant accumulation in multi-replica deployments.
- **Idle timeout design & session activity tracking** (#8, #312, #314): Added design document for idle timeout and last-used fields (`docs/design/idle-timeout.md`). Implemented full idle timeout and activity tracking feature:
  - **Activity tracking**: Authorization webhook records session activity via a buffered `ActivityTracker` that flushes aggregated updates to the BreakglassSession status using controller-runtime's `client.Status().Patch` with `client.MergeFrom` and retry-on-conflict semantics (no Server-Side Apply / dedicated field manager). Failed flushes are re-queued (up to 5 retries) and ticker-driven flushes use bounded contexts to prevent hangs.
  - **Idle timeout expiration**: New `IdleExpired` terminal state for sessions that exceed their configured `spec.idleTimeout`. The idle baseline is `status.lastActivity`; sessions where `lastActivity` has not been set (no webhook requests recorded yet) are skipped to avoid false positives. Idle expiry runs alongside time-based expiry in the cleanup routine with retry, audit events, and email notifications.
  - **CRD fields**: Added `spec.idleTimeout` to both `BreakglassSession` and `BreakglassEscalation` (with kubebuilder pattern validation). Added `status.lastActivity` and `status.activityCount` to session status. IdleTimeout is automatically copied from the matched escalation to the session.
  - **Metrics**: `breakglass_session_activity_requests_total` (labels: `cluster`, `granted_group`), `breakglass_session_activity_flushes_total`, `breakglass_session_activity_flush_errors_total`, `breakglass_session_activity_dropped_total` (capacity limit), `breakglass_session_activity_buffer_size` (gauge), `breakglass_session_idle_expired_total` (label: `cluster`). Fixed activity request metric cardinality by replacing unbounded `session` label with bounded `granted_group`.
  - **Validation**: `idleTimeout` is validated as a positive, parseable duration that does not exceed `maxValidFor`.
  - **Monotonic status validation**: `ValidateUpdate` enforces that `status.activityCount` never decreases and `status.lastActivity` never regresses. This is defense-in-depth for full-object updates (e.g., `kubectl edit`); internal controllers use the status subresource, which bypasses the validating webhook.
  - **Frontend**: `IdleExpired` state displayed with danger tone in session browser, last activity and idle timeout shown in session details, idle-expired sessions included in state filter options.

### Changed

- **Breaking — Webhook OIDC prefix matching** ([#539](https://github.com/telekom/k8s-breakglass/issues/539)): Replaced O(n*m*k) triple-nested loop in `authorizeViaSessions` with O(n) map-based lookup. This changes matching semantics from `HasPrefix+HasSuffix` to exact `prefix+group` equality, which is stricter but consistent with `StripOIDCPrefixes` elsewhere. Groups previously matched via suffix (e.g., `oidc:cluster-admins` matching allowed group `admins`) will no longer match. **Migration**: verify that all groups in your BreakglassEscalation `allowedGroups` exactly match the OIDC group name without prefix; if your configuration relied on suffix matching, update the allowed group entries to include the full group name
- **Reconciler: meaningful readiness probe** ([#460](https://github.com/telekom/k8s-breakglass/issues/460)): Replaced readyz "ping" with informer cache sync check — readiness now reflects whether the controller-runtime cache is warmed
- **Reconciler: controller-runtime leader election** ([#464](https://github.com/telekom/k8s-breakglass/issues/464)): Reconciler manager now participates in leader election (when enabled) to prevent writes from non-leader replicas
- **Extracted `resolveLeaseNamespace` helper** in `cmd/main.go` to DRY two inline namespace resolution blocks
- **SessionManager pointer receivers** ([#471](https://github.com/telekom/k8s-breakglass/issues/471), [#474](https://github.com/telekom/k8s-breakglass/issues/474) GO-011): Changed all 14 `SessionManager` methods from value to pointer receivers for correctness with pointer fields
- **Deprecated `NewSessionManager`** ([#471](https://github.com/telekom/k8s-breakglass/issues/471)): Marked `NewSessionManager(contextName)` deprecated in favor of `NewSessionManagerWithClient` for explicit caching behavior
- **Logger fallback warning** ([#466](https://github.com/telekom/k8s-breakglass/issues/466)): `SessionManager.getLogger()` now logs a warning when falling back to the global logger
- **Documented `isFieldIndexError` fragility** ([#458](https://github.com/telekom/k8s-breakglass/issues/458)): Added explanatory comments and regression tests for string-matching error detection
- **Webhook: deduplicated logger pattern** ([#467](https://github.com/telekom/k8s-breakglass/issues/467)): Resolved logger once at `authorizeViaSessions` entry, eliminating 7 duplicate `if logger != nil / else if wc.log != nil` branches
- **Webhook: `dedupeStrings` uses `map[string]struct{}`** ([#467](https://github.com/telekom/k8s-breakglass/issues/467)): Zero-allocation seen set instead of `map[string]bool`
- **Breaking — Metrics: removed `session` label from high-cardinality counters** ([#463](https://github.com/telekom/k8s-breakglass/issues/463)): Removed auto-generated session name label from `breakglass_webhook_session_sar_{allowed,denied,errors}_total` to prevent unbounded Prometheus cardinality. **Update any alert rules or Grafana dashboards that reference the `session` label on these counters.**
- **Standardized import alias** ([#418](https://github.com/telekom/k8s-breakglass/issues/418)): Renamed `telekomv1alpha1` to `breakglassv1alpha1` across all 112 files for consistency with the module path
- **Added `importas` linter rule** ([#418](https://github.com/telekom/k8s-breakglass/issues/418)): Configured `importas` in `.golangci.yml` with `no-unaliased: true` to enforce the canonical `breakglassv1alpha1` alias
- **Removed duplicate scheme registration** ([#418](https://github.com/telekom/k8s-breakglass/issues/418)): Deleted dead-code `pkg/config/scheme.go`
- **Split `pkg/breakglass/` god package into 4 sub-packages** ([#416](https://github.com/telekom/k8s-breakglass/issues/416)): Extracted `clusterconfig/` (cluster config checker, binding API), `debug/` (debug session API, reconciler, kubectl), `escalation/` (escalation controller, manager, status updater), and `eventrecorder/` (Kubernetes event recorder) from the root `breakglass` package. Introduced `EscalationLookup` interface to break the import cycle between root and escalation sub-packages. All import paths updated; no public API changes.
- **Decomposed god functions into focused helpers** ([#417](https://github.com/telekom/k8s-breakglass/issues/417)): Extracted `handleAuthorize` (706 → 46 lines) into `authorize_helpers.go` with `authorizeState` struct and 11 single-responsibility methods. Extracted `handleRequestBreakglassSession` (~760 → ~140 lines) into `session_request_helpers.go` with 3 types and 10 helpers. Extracted `main()` into `run()` with 7 helpers and 2 structs in `cmd/main.go`. No behavioural changes; all existing tests pass.
- **Consolidated frontend logger services** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): Merged `logger-console.ts` into `logger.ts` with `request()`, `response()`, `action()`, `stateChange()` helpers. Migrated all ~144 raw `console.*` calls across 12 source files to use the structured logger. Added ESLint `no-console` rule to prevent regressions.
- **Eliminated all `any` types from frontend** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): Re-enabled `@typescript-eslint/no-explicit-any` and fixed all ~89 violations — `catch` clauses, component props, JWT decodes, API responses, and model index signatures now use proper types (`unknown`, typed narrowing, or concrete interfaces).
- **Replaced `alert()` with toast notification** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): Login IDP-selection prompt now uses the accessible `pushWarning()` toast system instead of the blocking `window.alert()`.
- **Added error context to all bare catch blocks** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): All 15 empty/bare `catch {}` blocks now include descriptive comments or structured logger calls explaining the expected failure mode.
- **Documented CSRF mitigation model** ([#421](https://github.com/telekom/k8s-breakglass/issues/421)): Added CSRF section to `docs/security-best-practices.md` explaining why Bearer token auth inherently prevents CSRF and noting the risk if cookie-based sessions were added in the future.
- **Route-level code splitting for frontend views** ([#422](https://github.com/telekom/k8s-breakglass/issues/422)): Converted 10 view imports from static to dynamic `() => import(...)` in the Vue Router, reducing the main bundle from 492.92 kB to 331.21 kB (33% reduction). `BreakglassView` kept eager as the home page.
- **Decomposed DebugSessionCreate.vue into sub-components** ([#422](https://github.com/telekom/k8s-breakglass/issues/422)): Extracted `ClusterSelectGrid`, `BindingOptionsGrid`, and `SessionConfigForm` from the 1,987-line monolithic SFC, reducing it to 858 lines. Each sub-component owns its template, local state, and styles.
- **Replaced frontend README boilerplate** ([#422](https://github.com/telekom/k8s-breakglass/issues/422)): Replaced Vue/Vite scaffolding template text with project-specific header describing the tech stack and prerequisites.

- **Migrated `fake.NewSimpleClientset` to `fake.NewClientset`**: Replaced deprecated `fake.NewSimpleClientset()` calls with `fake.NewClientset()` in `pkg/breakglass/event_recorder_test.go` and removed associated `//nolint:staticcheck` suppressions (resolves #381)

- **Multi-arch release builds on native runners**:
  - Release workflow now builds `linux/amd64` and `linux/arm64` images on separate native runners (no QEMU emulation)
  - Per-arch images assembled into a single multi-arch manifest via `docker buildx imagetools create`
  - ARM builds run on the GitHub-hosted `ubuntu-24.04-arm` runner
  - Artifactory push preserves the full multi-arch manifest instead of re-tagging a single-platform pull

- **Upgraded JWT dependencies**: Migrated from `keyfunc/v1` to `keyfunc/v3` and `jwt/v4` to `jwt/v5` for improved security and maintainability. keyfunc/v3 uses context-based lifecycle management instead of manual `EndBackground()` calls, and automatically refreshes on unknown kid
- **Removed unused frontend devDependencies**: Removed `jest`, `jest-environment-jsdom`, `ts-jest`, `@types/jest`, `happy-dom`, and `@rushstack/eslint-patch` (project uses Vitest)
- **Added removal target (v1beta1) to deprecated API fields**: Added explicit deprecation removal timeline comments to deprecated API fields (`AuxiliaryResource.Template`, `AuxiliaryResource.Optional`, `DebugSessionConstraints.RenewalLimit`, `IdentityProviderSpec.Primary`) for clearer migration planning. Updated image SHA pin comment in `.github/workflows/security.yml` from `# 0.34.0` to `# v0.34.0` for consistent version prefix formatting

### Fixed

- **CI Build Image attestation 404 flake**: Fixed intermittent `actions/attest-build-provenance` failures (`OCIError: Error fetching manifest — expected 200, received 404`) caused by manifest propagation delays in GHCR by: (1) separating Docker image build (local load) from registry push to eliminate digest mismatch, (2) capturing the actual registry digest from `docker push` output, and (3) adding a manifest-availability polling step (`docker buildx imagetools inspect`) that retries up to 30 times with 10 s intervals before attestation
- **UI E2E Keycloak timeout flake**: Increased Keycloak redirect timeouts from 30s to 60s in E2E auth helper and approve-via-email spec to prevent flaky failures when Keycloak JVM is cold-starting on CI runners. Increased Playwright retry count from 1 to 2 for additional resilience
- **Replace GetConfigOrDie with GetConfig for graceful error handling**: Replaced panic-inducing `ctrl.GetConfigOrDie()` calls with `ctrl.GetConfig()` in webhook and certificate manager setup code, enabling graceful error handling instead of crashing the process on misconfiguration
- **Debug Session Join button shown to owner/participants**: Join button was visible to the session creator and already-joined participants, resulting in 409 conflict errors. Added `isParticipant` field to `DebugSessionSummary` API response and updated both `DebugSessionCard` and `DebugSessionDetails` views to hide Join when the user is the owner or already a participant
- **Debug pod name has redundant "debug-debug-" prefix**: Workload names for debug sessions had a double `debug-` prefix (e.g., `debug-debug-user-cluster-123`) because the session name already starts with `debug-` and the workload builder prepended another. Removed the extra prefix so workload names match the session name directly
- **Silent token renewal blocked by CSP frame-ancestors**: The `frame-ancestors 'none'` Content Security Policy header prevented `oidc-client-ts` from performing iframe-based silent token renewal, forcing users to re-authenticate when tokens expired. Changed to `frame-ancestors 'self'` to allow same-origin iframe renewal while maintaining clickjacking protection
- **extraDeployValues number/boolean type coercion**: String-encoded numbers (e.g., `"5"` instead of `5`) from HTML form inputs or YAML defaults caused `must be a number` validation errors and invalid template rendering. Added `CoerceExtraDeployValues` to normalize types before validation and storage, tolerant validation for string-encoded numbers, and frontend type coercion in `VariableForm`.
- **REUSE compliance**: Added `precedence = "aggregate"` to all REUSE.toml annotation blocks to resolve path pattern ambiguity, added missing `codecov.yml` and `versions.env` to CI files coverage, fixed copyright year typo (2026→2025) in `.golangci.yml`, `.yamllint.yml`, and `.github/PULL_REQUEST_TEMPLATE.md`
- **Release pipeline digest extraction**: `docker buildx imagetools inspect --format '{{.Manifest.Digest}}'` returns full human-readable output on newer Buildx versions, corrupting `$GITHUB_OUTPUT` with multi-line content. Switched to computing the manifest digest from raw JSON via `sha256sum`
- **CI provenance attestation re-enabled**: Added missing `id-token: write` and `attestations: write` permissions to build-image job, allowing SLSA provenance attestation to run (was disabled with `if: false` due to missing OIDC token access). Made `push-to-registry` conditional to avoid failures on fork PRs
- **E2E webhook expired-session flake**: `TestWebhookExpiredSession` intermittently failed because the webhook's informer cache had not yet synced the `Expired` status set via a direct `Status().Update()` call. Replaced the single-shot SAR assertion with a polling loop (`WaitForCondition`) that retries until the webhook denies the request, matching the pattern used by other E2E wait helpers
- **CLI E2E test timeout flakes**: Consolidated and increased E2E timeout constants to prevent spurious failures on resource-constrained CI runners. `WaitForStateTimeout` now references `DefaultTimeout` as a single source of truth, and specialized timeouts (`ShortTestTimeout`, `MediumTestTimeout`, `LongTestTimeout`) are tuned for each test category

### Added

- **Package Documentation**: Added `doc.go` files to all packages missing Go package-level documentation comments
- **Debug Session / Deny Policy Bypass Documentation**: Documented that active debug sessions bypass deny policy evaluation for pod-level operations (`exec`, `attach`, `portforward`, `log`)
- **Webhook Evaluation Order Documentation**: Updated deny-policy, debug-session, and advanced-features docs to clarify the webhook evaluation order
- **Debug Session Roadmap Table Correction**: Corrected the debug session roadmap table to reflect the implemented behavior
- **Rate Limiting Documentation**: Added comprehensive `docs/rate-limiting.md` covering multi-tier architecture (global, authenticated, SAR webhook), response formats, memory management, and troubleshooting
- **Configuration Reference Corrections**: Fixed SAR burst limit, removed undocumented rate limit headers, corrected user identity tracking key description (email with fallback to sub claim) in `docs/configuration-reference.md`
- **Frontend Component Unit Tests**: Added 107 tests across 7 previously untested components (CountdownTimer, ErrorToasts, EmptyState, LoadingState, StatusTag, ErrorBanner, SessionMetaGrid), bringing frontend component test coverage from ~59% to ~78%
- **Full Workload Manifest Support in templateString**: `templateString` in `DebugPodTemplate` and `DebugSessionTemplate` now supports `kind: Pod`, `kind: Deployment`, and `kind: DaemonSet` manifests in addition to bare PodSpec format
- **Webhook Format Validation for templateString**: Admission webhooks now validate the first YAML document format in `templateString`, rejecting unsupported kinds and wrong apiVersions at create/update time
- **Workload Type Mismatch Warning**: Admission webhook warns when a `templateString` produces a Deployment/DaemonSet that doesn't match the configured `workloadType`
- **Dry-Run Template Rendering in Webhooks**: Admission webhooks now perform best-effort dry-run rendering of Go-templated `templateString` values, catching execution errors and invalid YAML output at admission time instead of only at reconciliation
- **Configurable HTTP Server Timeouts**: HTTP server timeouts (`readTimeout`, `readHeaderTimeout`, `writeTimeout`, `idleTimeout`, `maxHeaderBytes`) are now configurable via `server.timeouts` in `config.yaml` with sensible production defaults
- **Configurable Graceful Shutdown Timeout**: The `server.shutdownTimeout` setting allows operators to control how long the server waits for in-flight requests during graceful shutdown (default: 30s)
- **Auto-Approve Preview in Debug Session API**: The `/templates/:name/clusters` endpoint now returns `canAutoApprove` and `approverUsers` fields in the approval info, allowing the UI to preview whether a session will be auto-approved before creation
- **ErrorBoundary Component**: New `<ErrorBoundary>` component using `onErrorCaptured` provides fallback UI when child components throw during render, preventing full-page crashes
- **Global Vue Error Handler**: Added `app.config.errorHandler` and `window.onunhandledrejection` to catch and surface uncaught errors as toast notifications
- **CORS Origin Warnings**: Log WARN when default localhost origins are active via `BREAKGLASS_ALLOW_DEFAULT_ORIGINS=true` and when no origins are configured at all, to prevent accidental permissive CORS in production
- **Audit Config Samples**: Added webhook (`audit_config_webhook.yaml`) and Kubernetes Events (`audit_config_kubernetes.yaml`) audit sink sample configurations
- **Enhanced Security Workflow**: Added `govulncheck` for Go vulnerability checking, Trivy filesystem scanning with SARIF upload, and `go-licenses` for dependency license auditing to the CI security pipeline
- **Build Info Endpoint Documentation**: Documented `GET /api/debug/buildinfo` endpoint in API reference
- **`approvalTimeout` Field Documentation**: Added documentation for the `approvalTimeout` escalation field in breakglass-escalation.md
- **`BREAKGLASS_ALLOW_DEFAULT_ORIGINS` Documentation**: Documented the development-only environment variable for default CORS origins
- **DebugSessionClusterBinding in README**: Added `DebugSessionClusterBinding` CRD to the main README CRD list
- **AI-Assisted Development Guidelines**: Added AI-assisted development section to CONTRIBUTING.md with tool references and verification checklist

### Changed

- **Frontend Debug Session Variables**: Improved variable form validation with inline hints showing allowed values, default indicators, and dark theme support for approval cards
- **EscalationManager Functional Options**: Refactored `NewEscalationManagerWithClient` from type-unsafe `...any` variadic to type-safe functional options pattern (`WithLogger`, `WithConfigLoader`)
- **Deduplicated Cluster Escalation Lookup**: Extracted `collectClusterEscalations` helper to eliminate repeated index-based query logic in `GetClusterBreakglassEscalations` and `GetClusterGroupBreakglassEscalations`
- **Logger Dependency Injection**: `SessionManager` and `ClusterConfigManager` now accept an injected `*zap.SugaredLogger` via variadic constructor options, and `KeycloakIdentityProvider` uses an injected logger field on the struct, replacing direct `zap.S()` global logger calls with instance-scoped loggers for improved testability and structured logging context

### Fixed

- **Frontend Auth Provider Consistency**: Added explicit Auth provider guards and removed non-null assertion usage in `BreakglassView`, `BreakglassSessionReview`, and `PendingApprovalsView` to fail fast instead of crashing later on missing app providers
- **Webhook Decision Source Metrics**: Fixed SubjectAccessReview action decision metrics to avoid labeling RBAC/debug-session allow decisions as `source=session`; session source is now recorded only for actual session-authorized allows
- **Session Approval Redirect Cleanup**: `SessionApprovalView` now enforces Auth provider presence and clears pending 401 redirect timers on unmount to prevent stale navigations after component teardown
- **Frontend Auth Guard Hardening**: Added an explicit Auth provider guard in `AutoLogoutWarning` and removed unsafe auth casting so missing app providers fail fast with a clear error
- **Frontend Auth Guard Consistency**: Added an explicit Auth provider guard in `MyPendingRequests` and removed nullable service fallback to prevent deferred runtime errors when app providers are misconfigured
- **Debug Session Details Polling Lifecycle**: `DebugSessionDetails` now re-evaluates polling on session state transitions so polling stops when sessions leave active/pending states
- **Dockerfile Cross-Compilation**: Added `GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-$(go env GOARCH)}` to the `go build` command in Dockerfile, ensuring correct binary architecture when building multi-platform images and falling back to the host architecture for non-BuildKit builds
- **Helm Chart ClusterConfig Name**: Replaced no-op `default` (which defaulted a value to itself) with `required` in the ClusterConfig metadata name template, providing a clear error when `cluster.clusterID` is not set
- **Best-Effort Cleanup on Session Failure**: `failSession()` now calls `cleanupResources()` before transitioning to Failed state, ensuring partially deployed resources (ResourceQuota, PDB, workloads) are cleaned up even on failure
- **Comprehensive Cleanup Edge Case Tests**: Added 22 unit tests covering failSession and cleanupResources behavior across all failure scenarios including partial deploys, nil cluster providers, idempotent re-fail, and spec preservation
- **Standardized API Error Responses**: Replaced raw `c.JSON(status, "string")` and `gin.H{"error": ...}` patterns with standardized `apiresponses` helpers across escalation controller, debug session API, cluster binding API, session controller, and OIDC proxy. All error responses now include a consistent `"code"` field (e.g., `INTERNAL_ERROR`, `BAD_REQUEST`, `UNPROCESSABLE_ENTITY`) alongside the `"error"` message
- **ExpirePendingSessions Query Optimization**: `ExpirePendingSessions` now uses `GetSessionsByState(Pending)` indexed query instead of `GetAllBreakglassSessions()`, avoiding unnecessary iteration over non-pending sessions
- **Webhook NonResourceAttributes Support**: Authorization webhook now correctly forwards `NonResourceAttributes` (e.g., `/healthz`, `/metrics`) in SubjectAccessReview requests instead of silently dropping them
- **TOCTOU Race in Session Creation**: Added in-flight creation guard (`sync.Map`) to prevent concurrent requests for the same (cluster, user, group) triple from bypassing the duplicate session check and creating duplicate sessions
- **Keycloak CA Certificate TLS Configuration**: The Keycloak group member resolver now properly configures custom CA certificates for TLS connections. Previously, the `CertificateAuthority` field in the IdentityProvider CRD was accepted but silently ignored (no-op stub). The resolver now creates a custom `x509.CertPool` from the provided PEM certificate and configures it on the HTTP client's TLS settings.
- **Token Logging Security**: Replaced all token preview logging (`tokenPreview: eyJhbG...`) with token length logging (`tokenLen: 1234`) in the Keycloak group member resolver. This prevents JWT header information from leaking into debug logs.
- **templateString `kind: Pod` Manifests Silently Producing Empty PodSpec**: `renderPodTemplateStringMultiDoc` previously unmarshalled the first YAML document as bare `corev1.PodSpec`, silently dropping `apiVersion`/`kind`/`metadata`/`spec` keys from `kind: Pod` manifests, resulting in empty containers and deployment failures (`spec.template.spec.containers: Required value`). Now correctly detects and extracts PodSpec from Pod, Deployment, and DaemonSet manifests.
- **Full Workload Manifests Losing PodSpec Overrides**: When `templateString` produced a full `kind: Deployment` or `kind: DaemonSet` manifest, `useTemplateWorkload` returned the original workload object without applying PodSpec overrides from `buildPodSpec`. This caused `schedulingConstraints`, `additionalTolerations`, `affinityOverrides`, `podOverrides` (hostNetwork/PID/IPC), session `NodeSelector`, `resourceQuota` enforcement, and `terminalSharing` command wrapping to be silently lost. Now copies the modified PodSpec back into the workload's `Spec.Template.Spec`.
- **Webhook `---` Splitting Inconsistency**: `validateTemplateStringFormat` and `warnTemplateStringWorkloadMismatch` used `strings.SplitN` which splits on `---` anywhere in a string (including inside YAML values), while the reconciler uses a line-anchored regex `^---\s*$`. Now both use the same regex-based split.
- **API Reference Endpoint Paths**: Corrected all session/escalation API endpoint paths from `/api/breakglass/breakglassSessions` to `/api/breakglassSessions` and `/api/breakglass/breakglassEscalations` to `/api/breakglassEscalations`
- **API Reference Health Endpoint**: Removed non-existent `GET /api/health` endpoint; health probes are served on port 8082 (`/healthz`, `/readyz`)
- **API Reference Metrics Endpoint**: Corrected `GET /api/metrics` documentation — returns JSON pointer to controller-runtime metrics on port 8081, not Prometheus text format
- **API Reference Escalation Response**: Fixed escalation list response example — corrected `targetGroups` to `escalatedGroup` and `requestReason` from string to proper struct format
- **Configuration Reference Health Probe Port**: Fixed health probe port from 8081 to 8082 in deployment example
- **Configuration Reference Stale References**: Removed stale `mail.host` required validation, `frontend.identityProviderName` error example, and `authorizationserver.url` troubleshooting reference — these are now managed via CRDs
- **Debug Session DenyPolicy Bypass Note**: Added warning that debug sessions currently bypass DenyPolicy rules
- **Sample Filename Typo**: Renamed `breakglass.t-cass.telekom.com_v1alpha1_breakglassescalation.yaml` to `breakglass.t-caas.telekom.com_v1alpha1_breakglassescalation.yaml`
- **Thread-Safe Index Registration**: Replaced plain `map[string]bool` with `sync.Map` and `atomic.Int32` in `pkg/indexer` to eliminate a data race when `RegisterCommonFieldIndexes` is called concurrently from reconciler and webhook startup goroutines
- **Auto-Approve in resolveApproval API**: The `resolveApproval()` handler now evaluates auto-approve eligibility using `evaluateAutoApprove()`, correctly populating `canAutoApprove` in API responses
- **Frontend Log Spam**: Removed excessive console logging of full approval objects during debug session creation
- **Frontend Error Handling**: Fixed multiple error handling gaps across frontend:
  - `BreakglassView.fetchAll()` now catches errors (previously left loading spinner stuck on failure)
  - `BreakglassView.onDrop()` now handles service errors gracefully
  - `BreakglassService.fetchAvailableEscalations()` now catches errors (previously broke the entire `getBreakglasses()` Promise.all)
  - Fixed double-toast errors in BreakglassSessionReview (approve/reject), DebugSessionCreate (fetchTemplates/fetchTemplateClusters)
  - `DebugSessionCreate.onMounted` now handles `auth.getUser()` failures gracefully
- **Silent Log Loss**: Added `zap.ReplaceGlobals(zapLogger)` in startup so that standalone utility functions, webhook validators, and legacy code paths using `zap.S()` log through the configured logger instead of the default no-op
- **Frontend Accessibility**: Improved accessibility across frontend components:
  - Added `aria-label` to icon-only buttons (debug panel toggle/close, refresh escalations)
  - Made cluster and binding selection cards keyboard-accessible with `role="radio"`, `tabindex`, and keyboard handlers
  - Added `role="img"` and `aria-label` to cluster health status badges
  - Linked form validation errors to inputs via `aria-describedby` (reason textarea, approver note, multi-select groups)
  - Added `aria-live="polite"` regions for loading/error states (SessionBrowser, SessionApprovalView, BreakglassSessionReview)
  - Added `role="alert"` to validation error messages for screen reader announcements
  - Converted wizard stepper from `<div>` to `<ol>` with `aria-current="step"` semantic

- **IDP-Based Session Limits**: Session limits are now configured at the IdentityProvider level with support for group-based overrides and escalation-level overrides
  - New `IdentityProvider.spec.sessionLimits` field with `maxActiveSessionsPerUser` default limit
  - New `sessionLimits.groupOverrides[]` for group-specific limits (platform teams, SRE, etc.)
  - Group overrides support `unlimited: true` to disable limits for privileged groups
  - `BreakglassEscalation.spec.sessionLimitsOverride` allows escalations to override IDP limits
  - Escalation overrides support `unlimited`, `maxActiveSessionsPerUser`, and `maxActiveSessionsTotal`
  - Limit resolution order: Escalation override → IDP group override → IDP default → No limit
  - Glob pattern matching supported for IDP group overrides (e.g., `platform-*` matches `platform-team`)
  - See [IdentityProvider documentation](docs/identity-provider.md#session-limits) for details

- **SAR Processing Phase Metrics**: New Prometheus histogram `breakglass_webhook_sar_phase_duration_seconds` tracks timing for each phase of SubjectAccessReview authorization
  - Phases tracked: `parse`, `cluster_config`, `sessions`, `debug_session`, `deny_policy`, `rbac_check`, `session_sars`, `escalations`, `total`
  - Enables bottleneck identification and performance optimization
  - See [metrics documentation](docs/metrics.md#sar-processing-phase-timing) for PromQL examples

- **Enhanced Test Coverage**: Added comprehensive tests for cluster communication failures and cleanup/finalizer scenarios
  - `pkg/cluster/communication_failure_test.go`: Tests for `ClientProvider` error handling including secret not found, invalid kubeconfig, network errors, and API error classification
  - `pkg/config/cluster_config_cleanup_test.go`: Tests for partial cleanup failure, list errors blocking cleanup, mixed session types, multi-namespace cleanup, terminal session handling

- **kstatus Compliance**: All CRDs now fully comply with [kstatus](https://github.com/kubernetes-sigs/cli-utils/blob/master/pkg/kstatus/README.md) requirements for proper reconciliation status detection
  - Added `observedGeneration` field to `MailProviderStatus`, `AuditConfigStatus`, `BreakglassSessionStatus`, and `DebugSessionStatus`
  - Controllers now populate `status.observedGeneration` when updating status to enable generation tracking
  - Added proper `listType=map` and `listMapKey=type` markers to all condition arrays for strategic merge patch support
  - Added `Ready` print column to `AuditConfig`, `DebugPodTemplate`, and `DebugSessionTemplate` CRDs
  - This enables tools like `kubectl wait --for=condition=Ready` and GitOps reconciliation status tracking

- **Granular Pod Operations for Debug Sessions**: Control which kubectl operations are allowed on debug session pods
  - New `AllowedPodOperations` type with toggles for `exec`, `attach`, `logs`, and `portForward`
  - `DebugSessionTemplateSpec.allowedPodOperations` field to configure permitted operations at template level
  - `DebugSessionStatus.allowedPodOperations` caches resolved operations for webhook enforcement
  - Backward compatible: nil `AllowedPodOperations` defaults to exec, attach, portforward (existing behavior)
  - Use case: logs-only access for read-only debugging
  - Webhook now supports `log` subresource in addition to exec, attach, portforward
  - **CLI**: `bgctl debug session list -o wide` now includes OPERATIONS column showing enabled operations
  - **UI**: DebugSessionDetails page shows "Allowed Pod Operations" card with visual ✓/✗ indicators
  - **API**: `DebugSessionSummary` response includes `allowedPodOperations` field for list responses
  - Example configurations:
    - Logs-only: `exec: false, attach: false, logs: true, portForward: false`
    - Full debug: `exec: true, attach: true, logs: true, portForward: true`
  - Note: `kubectl cp` uses the exec subresource internally, so it requires `exec: true` to function

- **CLI Support for ExtraDeploy Variables**: Added `--set` flag to `bgctl debug session create` command
  - Use `--set key=value` to provide values for template `extraDeployVariables`
  - Can be repeated multiple times: `--set logLevel=debug --set enableTracing=true`
  - Values are passed to the API as `extraDeployValues` in the create request

- **ExtraDeploy Variables (Complete Implementation)**: Full implementation of user-provided variables in debug session templates
  - **API Types (Phase 1-2)**:
    - `ExtraDeployVariable` type with support for boolean, text, number, storageSize, select, and multiSelect input types
    - `DebugSessionTemplateSpec.extraDeployVariables` field for defining template variables
    - `DebugSessionTemplateSpec.podTemplateString` field for inline templated pod specs
    - `DebugSessionTemplateSpec.podOverridesTemplate` field for templated pod overrides
    - `DebugSessionSpec.extraDeployValues` field for user-provided values at session request time
    - `AuxiliaryResource.templateString` field for multi-document YAML templates with Go templating
    - Webhook validation for variable names, options, and type-specific validation rules
  - **Pod Template Rendering (Phase 3)**:
    - Support for `podTemplateString` - fully templated pod specs with Go template + Sprig functions
    - Support for `podOverridesTemplate` - templated pod overrides (image, command, args, env)
    - Template context includes `.Session`, `.Template`, `.Cluster`, `.Namespace`, `.Vars`, and `.Impersonation`
    - Access user values in templates as `{{ .Vars.variableName }}`
  - **Value Validation**:
    - `ValidateExtraDeployValues()` validates user-provided values against template variable definitions
    - Type-specific validation: pattern/length for text, min/max for numbers, size ranges for storage
    - Required field validation, select option validation, and multiSelect item count constraints
  - **Frontend Form Generation (Phase 4)**:
    - `VariableForm.vue` component dynamically renders forms based on template variable definitions
    - Support for all input types: boolean, text, number, storageSize, select, multiSelect
    - Variable grouping by `group` field with collapsible sections
    - Advanced variable toggle (show/hide `advanced: true` variables)
    - Group-based visibility filtering via `allowedGroups` field
    - Client-side validation with inline error messages
    - Integration with `DebugSessionCreate.vue` workflow
  - See `docs/proposals/extra-deploy-variables.md` for full design and examples

- **YAML Security Template Functions**: New template functions to prevent YAML injection attacks
  - `yamlQuote` - safely quotes strings for YAML values, escaping special characters
  - `yamlSafe` - sanitizes strings by replacing dangerous YAML characters
  - `isYAMLSpecialWord` - detects YAML keywords (true, false, null, etc.) that need quoting
  - Documentation: See `docs/extra-deploy-variables.md` for security best practices

- **DebugSessionClusterBinding Pod Operations**: Added `allowedPodOperations` field to bindings
  - Bindings can now restrict which kubectl operations are allowed on debug session pods
  - Supports `exec`, `attach`, `logs`, and `portForward` toggles
  - Binding restrictions are merged with template restrictions (most restrictive wins)
  - Use case: Create logs-only read access bindings for auditors or developers

- **Helm Chart: DenyPolicy Support**: Added `denyPolicies` section to the escalation-config chart
  - Full support for cluster-scoped DenyPolicy resources

### Changed

- Hide the Debug Panel UI in production builds unless `VITE_ENABLE_DEBUG_PANEL` is set.
- Use generated apply-configurations for SSA object updates where available (CRDs and Secrets).
  - Configure `appliesTo` (groups/users), `rules` (verbs/resources), `podSecurityRules`
  - Supports `precedence` field for policy priority ordering
  - Test values in `test-values/deny-policies.yaml` with 7 example policies

- **Helm Chart: Expanded Binding Configuration**: Extended debugSessionBindings support
  - `allowedPodOperations` for exec/attach/logs/portForward control
  - `notification` with `notifyOnRequest`, `notifyOnApproval`, `notifyOnExpiry`, `notifyOnTermination`
  - `notification.additionalRecipients` and `excludedRecipients` for mail routing
  - `requestReason` with `mandatory`, `minLength`, `maxLength`, `description`, `suggestedReasons`
  - `approvalReason` with `mandatory`, `mandatoryForRejection`, `minLength`, `description`
  - Chart version bumped to 0.3.0

- **Helm Chart: ClusterConfig mailProvider**: Added `mailProvider` field to clusterConfigs
  - Reference a MailProvider by name for cluster-specific email configuration

### Security

- **Approver Group Resource Protection**: Added limits to prevent resource exhaustion during approver resolution
  - `MaxApproverGroupMembers=1000`: Maximum members per approver group to prevent oversized group processing
  - `MaxTotalApprovers=5000`: Maximum total approvers across all groups to cap memory/CPU usage
  - Prevents denial-of-service from maliciously large group memberships
  - Groups exceeding limits are logged with warnings and truncated rather than failing the session

- **AllowedGroups Server-Side Enforcement**: The API now validates `allowedGroups` on both variables and select options
  - Variable-level `allowedGroups` prevents unauthorized users from setting restricted variables
  - Option-level `allowedGroups` on `select`/`multiSelect` options restricts high-risk choices
  - Returns clear error messages indicating which groups are required
  - Enables persona-based separation of concerns (e.g., tenants see reduced options vs platform admins)

- **YAML Injection Prevention**: User-provided `extraDeployValues` are now properly sanitized when rendered into templates
  - Template authors should use `{{ .Vars.value | yamlQuote }}` for all user inputs
  - New functions handle colons, hashes, newlines, quotes, YAML anchors/aliases
  - Comprehensive test coverage for injection attempts

### Fixed

- **REST Config Cache Race Condition**: Fixed race condition in REST config cache that could cause redundant ClusterConfig fetches and REST config creation (PR #296)
  - Uses double-checked locking pattern to prevent multiple threads from building the same REST config simultaneously
  - Added `getInNamespaceLocked` and `getAcrossAllNamespacesLocked` helpers for lock-held cache operations
  - Reduces unnecessary API calls and improves performance under concurrent load

- **DebugPodTemplate Template Validation**: Fixed nil pointer panic in DebugPodTemplate validation when `templateString` is used instead of the `template` field (PR #309)
  - Added validation to enforce mutual exclusivity between `template` and `templateString` fields
  - Added Go template syntax validation at admission time so invalid templates are rejected early

- **Strict JSON Request Validation**: Session creation API now rejects requests with unknown/typo'd fields
  - Unknown fields in JSON request body now return `422 Unprocessable Entity` instead of being silently ignored
  - Trailing JSON data after the main object is rejected
  - Helps catch client bugs and typos early (e.g., `cluter` instead of `cluster`)

- **API Request Timeout Configuration**: Added configurable request timeout to frontend HTTP client (PR #304)
  - Default timeout of 30 seconds for all API requests (previously no timeout configured)
  - `ApiClientOptions.timeout` allows custom timeout configuration in milliseconds
  - Proper detection of timeout errors using Axios `ECONNABORTED` error code
  - Enhanced error logging includes timeout value when requests time out
  - Prevents requests from hanging indefinitely on slow or unresponsive backends

- **OIDC Token Cache Namespace Collision**: Fixed a bug where OIDC tokens for ClusterConfigs with the same name in different namespaces would collide in the cache, causing authentication failures or use of tokens for the wrong cluster (PR #301)
  - Tokens are now cached using `namespace/name` format instead of just `name`
  - Added `tokenCacheKey()` helper function for consistent cache key generation
  - `Invalidate()` now handles both old-style and new-style cache keys using suffix matching
  - Added `InvalidateWithNamespace()` for precise invalidation when namespace is known

- **Configurable REST Config Cache TTL**: Added environment variable configuration for REST config cache TTL (PR #295)
  - `BREAKGLASS_REST_CONFIG_CACHE_TTL`: Override default 5-minute TTL for OIDC cluster configs (e.g., "10m", "300s")
  - `BREAKGLASS_KUBECONFIG_CACHE_TTL`: Override default 15-minute TTL for kubeconfig-based configs
  - Logs warning to stderr when invalid duration strings are provided (falls back to default)
  - Enables tuning cache behavior for different deployment scenarios

- **Orphaned DebugSession Cleanup**: Fixed infinite retry loop when ClusterConfig is deleted while DebugSessions are still active
  - `cleanupResources` now gracefully handles `ErrClusterConfigNotFound` error
  - When target cluster no longer exists, cleanup is treated as complete instead of retrying every 5 seconds indefinitely
  - Clears `DeployedResources` and `AllowedPods` status fields since resources cannot be cleaned up anyway
  - Logs a warning to indicate the orphaned session was handled gracefully

### Changed

- **Approval Denial Responses**: Improved HTTP status codes and error messages for session approval denials
  - Return 403 Forbidden (not 401) when user is authenticated but not authorized to approve
  - Specific error messages for each denial reason: self-approval blocked, domain not allowed, not an approver
  - Frontend now receives actionable messages explaining why approval was denied

- **DebugSession Namespace Constraints**: Bindings can now override template namespace constraints
  - Binding's `namespaceConstraints.allowUserNamespace: true` overrides template's `false`
  - Binding's `allowedNamespaces` patterns are merged with template's patterns
  - Enables bindings to grant more namespace access than the base template allows

- **EscalatedGroup Pattern**: Allow colons (`:`) in `escalatedGroup` field to support breakglass group naming convention `breakglass:persona:scope:level` (e.g., `breakglass:platform:emergency`, `breakglass:tenant:myapp:poweruser`)

- **Self-Approval Block UI Enhancement**: Improved frontend indication for self-approval blocked scenarios
  - Dedicated warning notification with yellow styling instead of generic error
  - User-friendly message explaining security policy and next steps
  - Uses warning icon and styling to differentiate from other errors

### Added

- **DebugSessionClusterBinding Advanced Features**: Full implementation of binding lifecycle and session control fields
  - Time-bounded bindings: `expiresAt` and `effectiveFrom` fields control when bindings are active
  - Session limits: `maxActiveSessionsPerUser` and `maxActiveSessionsTotal` prevent resource exhaustion
  - UI control: `hidden` field hides bindings from UI, `priority` controls display ordering
  - Session metadata: `labels` and `annotations` propagated to created sessions and workloads
  - Reason configuration: `requestReason` and `approvalReason` with mandatory flags, length constraints, and suggested reasons
  - Notification configuration: `notification` field overrides template notification settings
  - API returns `isActive` status and time fields in binding list responses
  - `IsBindingActive()` function validates disabled state, expiry, and effective dates

- **Comprehensive Binding Matching Tests**: Added extensive test coverage for template and cluster matching
  - Tests for `matchExpressions` with In, NotIn, Exists, DoesNotExist operators
  - Tests for combined `matchLabels` and `matchExpressions`
  - Tests verifying precedence behavior when both explicit clusters and clusterSelector are set

- **Binding Resolution Documentation**: Enhanced documentation for binding discovery and constraint merging
  - Detailed explanation of template matching (templateRef vs templateSelector)
  - Detailed explanation of cluster matching (clusters vs clusterSelector)
  - Namespace constraints merge behavior now correctly documented as field-level merge
  - Examples of production patterns from schiff templates

- **DebugPodSpec Extended Fields**: All corev1.PodSpec scheduling and runtime fields now supported
  - `priorityClassName`, `runtimeClassName`, `preemptionPolicy` for resource priority
  - `topologySpreadConstraints` for pod distribution across failure domains
  - `shareProcessNamespace` for container process visibility
  - `hostAliases` for custom /etc/hosts entries
  - `imagePullSecrets` for private registry authentication
  - `enableServiceLinks` for service environment variable control
  - `schedulerName` for custom scheduler selection
  - `overhead` for pod resource overhead

- **ClusterConfig Deletion Session Cleanup**: Finalizer-based session cleanup when clusters are deleted
  - Adds `breakglass.t-caas.telekom.com/cluster-cleanup` finalizer to ClusterConfig resources
  - Automatically expires active BreakglassSessions targeting deleted clusters
  - Automatically fails active DebugSessions targeting deleted clusters
  - Preserves already-terminal session states (Expired, Rejected, etc.)
  - New `breakglass_cluster_configs_deleted_total` Prometheus metric
  - Prevents orphaned sessions when clusters are removed

- **Multiple Binding Options Support**: When multiple DebugSessionClusterBindings match the same cluster, all options are now presented to users
  - API returns `bindingOptions[]` array in cluster details with each binding's resolved configuration
  - Frontend displays binding selection cards only when multiple bindings are available
  - Users can select their preferred binding (e.g., "SRE Access" vs "On-Call Emergency") when creating debug sessions
  - Session creation accepts optional `bindingRef` as string format `namespace/name` for explicit binding selection
  - Backward compatible: primary `bindingRef` field still set for clients not using binding selection
  - CLI: New `bgctl debug template bindings <template> <cluster>` command shows all binding options for a cluster
  - CLI: `--binding namespace/name` flag on `debug session create` for explicit binding selection
  - CLI: `bgctl debug template clusters` now shows binding count and MAX_DURATION columns
  - Performance: Parallel API calls for ClusterConfig and DebugSessionClusterBinding fetching

### Changed

- **API Breaking Change**: `bindingRef` in `CreateDebugSessionRequest` changed from object `{name, namespace}` to string format `namespace/name`
  - Simpler API contract using standard Kubernetes namespaced name format
  - CLI and frontend updated to use new format

- **Binding Auto-Discovery Documentation**: Comprehensive documentation for DebugSessionClusterBinding resolution and config merging
  - Mermaid flow diagram showing binding resolution process
  - Detailed merge rules for all configuration fields
  - Edge case handling documentation
  - Debugging tips for binding resolution

- **Configurable IDP Hint Disclosure**: New `server.hardenedIDPHints` configuration option controls whether identity provider names are exposed in authorization error messages
  - Default (`false`): Lists available IDPs in error messages to help users troubleshoot authentication issues
  - Hardened (`true`): Returns generic error messages to prevent IDP reconnaissance

- **DebugSessionClusterBinding CRD**: Delegate debug session access across clusters with templated configurations
  - `spec.templateRef` / `spec.templateSelector`: Reference templates by name or label selector
  - `spec.clusters` / `spec.clusterSelector`: Target clusters by name or label selector
  - `spec.allowed` / `spec.approvers`: Override access control per binding
  - `spec.schedulingConstraintOverrides` / `spec.namespaceConstraintOverrides`: Cluster-specific overrides
  - `spec.auxiliaryResourceOverrides`: Control auxiliary resource deployment per cluster
  - Status tracks resolved templates, clusters, and active session count
  - ClusterBinding reconciler validates and resolves references
- **Auxiliary Resources for DebugSessionTemplate**: Deploy supporting resources alongside debug pods
  - `auxiliaryResources[]` in template spec defines resources to deploy
  - Go template rendering with session/cluster context using Sprig functions
  - Category-based organization (network-policy, rbac, configmap, secret, service, etc.)
  - Template-level defaults with per-resource and per-binding override capability
  - Required categories for mandatory resources (e.g., network isolation)
  - User-selectable optional resources with UI visibility control
  - AuxiliaryResourceManager handles deployment, tracking, and cleanup
  - Deployed resources tracked in session status with source field
  - Metrics for auxiliary resource deployments and failures
  - Audit events emitted for resource deployment and cleanup (`debug_session.resource_deployed`, `debug_session.resource_cleanup`)
- **DeployedResourceRef Source tracking**: Track origin of deployed resources in DebugSession status
  - `source` field indicates resource origin (e.g., "debug-pod", "auxiliary:network-policy")
  - `uid` field for precise resource identification
- **Namespace Constraints for DebugSessionTemplate**: Control where debug pods can be deployed
  - `namespaceConstraints.allowedNamespaces`: Pattern and label-based namespace filtering
  - `namespaceConstraints.deniedNamespaces`: Block specific namespaces (deny takes precedence)
  - `namespaceConstraints.defaultNamespace`: Default when user doesn't specify
  - `namespaceConstraints.allowUserNamespace`: Enable/disable user namespace selection
  - `namespaceConstraints.createIfNotExists`: Auto-create missing namespaces
  - API validates user-selected namespaces against template constraints
- **Impersonation for DebugSessionTemplate**: Deploy debug resources with constrained identity
  - `impersonation.serviceAccountRef`: Use existing ServiceAccount on spoke cluster
  - Enables least-privilege deployment patterns via pre-configured ServiceAccounts
- **Cluster Selector for DebugSessionTemplate**: Select clusters by labels (in addition to patterns)
  - `allowed.clusterSelector`: Label selector for dynamic cluster matching

  - Combined with `allowed.clusters` patterns (OR logic)
- **Resolved Fields in DebugSession**: Session stores resolved configuration at creation time
  - `spec.targetNamespace`: Resolved target namespace for debug pods
  - `spec.selectedSchedulingOption`: Name of selected scheduling option
  - `spec.resolvedSchedulingConstraints`: Merged constraints from template and option
  - Ensures consistent behavior even if template changes after session creation
- **Name Collision Detection for ClusterBindings**: Webhook validates unique display names across all bindings targeting the same template-cluster pair
  - `NameCollision` type with `EffectiveDisplayName`, `ConflictingBinding`, and severity
  - `GetEffectiveDisplayName()` and `CheckNameCollisions()` helper methods
- **Template Clusters API Endpoint**: `GET /templates/{name}/clusters` returns detailed cluster availability for templates
  - Resolves bindings, constraints, impersonation config per cluster
  - Includes scheduling options, namespace constraints, approval requirements
- **Impersonation Runtime Support**: Deploy debug resources using impersonated spoke cluster ServiceAccounts
  - `validateSpokeServiceAccount()`: Runtime validation of SA existence in spoke cluster
  - `createImpersonatedClient()`: Create Kubernetes client with impersonation
  - `resolveImpersonationConfig()`: Merge template and binding impersonation settings
- **CLI commands for templates and bindings**:
  - `bgctl debug template list` - List available debug session templates
  - `bgctl debug template get <name>` - Get template details
  - `bgctl debug template clusters <name>` - List available clusters for a template with resolved constraints
  - `bgctl debug binding list` - List cluster bindings with filtering by namespace/template/cluster
  - `bgctl debug binding get <name>` - Get binding details
  - `bgctl debug binding for-cluster <cluster>` - List bindings that apply to a specific cluster
- **Scheduling Constraints and Options for DebugSessionTemplate**: Enhanced scheduling control for debug pods
  - `schedulingConstraints`: Define mandatory node affinity, tolerations, topology spread, and denied node rules
  - `schedulingOptions`: Allow users to choose from predefined scheduling configurations (e.g., SRIOV vs standard nodes)
  - Support for `deniedNodes` (glob patterns) and `deniedNodeLabels` to block specific nodes
  - Option-level access control with `allowedGroups` and `allowedUsers`
  - Webhook validation for scheduling options (unique names, single default, required fields)
- **Kustomize deployment targets restructuring**: New shared base configuration for all deployment targets
  - `config/base`: New canonical production deployment target with webhooks enabled
  - `config/debug`: Production deployment with debug logging
  - `config/dev`: Development/E2E environment with keycloak, mailhog, kafka
  - `config/default`: Now deprecated alias to `config/base` for backward compatibility
  - New `make deploy_debug` and `make undeploy_debug` targets
- **CI manifest validation and comparison**: New CI job that builds all kustomize targets and compares against previous release
  - Posts manifest diff as PR comment highlighting changes
  - Uploads manifest artifacts for each build
- **Deployment documentation**: New `docs/deployment-targets.md` with comprehensive guide for all kustomize targets
- **Release manifest artifacts**: Releases now include pre-built `manifests-base.yaml`, `manifests-debug.yaml`, and `manifests-crds.yaml`
- **CLI Tool (`bgctl`)**: Command-line interface for Breakglass API with session management, debug sessions, escalation queries, and kubectl-debug operations
  - OIDC authentication flows (browser-based, device code, client credentials)
  - Multi-context configuration with reusable OIDC providers
  - Session lifecycle management (list, request, approve, reject, withdraw, drop, cancel)
  - Debug session support (create, join, leave, renew, terminate, approve, reject)
  - Kubectl-debug operations (inject ephemeral containers, copy pods, node debugging)
  - Multiple output formats (table, JSON, YAML, wide) with pagination
  - Shell completion (bash, zsh, fish, powershell)
  - Self-update mechanism with SHA256 verification and rollback support
  - Token caching with automatic refresh
  - Watch mode for real-time session monitoring (polling-based)
  - **Version command works without configuration** - `bgctl version` now functions without config file
  - **Dev builds show commit ID and dirty flag** - Build process injects git metadata into version info
  - **Comprehensive multi-cluster E2E tests** - Full test coverage for multi-cluster scenarios
  - **Comprehensive CLI E2E test suite** - Added `cli_comprehensive_test.go` with tests for all CLI commands and features including auth, config, session, escalation, debug, update, version, completion, output formats, pagination, error handling, global flags, and edge cases
- Graceful HTTP server shutdown with configurable timeouts
- Index registration assertions for escalation queries with metrics for fallback scans
- End-to-end example documentation for complete production setup
- Additional unit tests for `pkg/reconciler` and `pkg/leaderelection`
- ARM64 builds re-enabled for release workflow
- CI log and artifact retrieval guidance in docs/ci-logs.md
- Tmux-enabled debug image for terminal sharing E2E coverage
- Unit tests for `pkg/bgctl/output` package
- Unit tests for `pkg/apiresponses` and webhook manager helpers
- Unit tests for `pkg/bgctl/cmd` update helpers
- Unit tests for `pkg/bgctl/cmd` auth/client helpers
- Unit tests for `pkg/bgctl/cmd` config commands
- Contributing guide with test policy, coding standards, and review requirements
- Release process documentation covering artifact signing and provenance
- Additional unit tests for `pkg/bgctl/auth` token cache
- Additional unit tests for `pkg/bgctl/cmd` client building
- Additional unit tests for `pkg/bgctl/cmd` config commands
- Additional unit tests for `pkg/bgctl/cmd` runtime helpers
- Unit tests for `cmd/bgctl` entrypoint
- Additional unit tests for `pkg/config` IdentityProvider reconciler
- Full integration test for `ScheduledSessionActivator.ActivateScheduledSessions()` covering session state transitions, email notifications, and edge cases

### Fixed

- **Helm chart documentation**: Fixed incorrect `kubeconfigSecretRef.key` default value in `charts/escalation-config/values.yaml` and `README.md` (was "kubeconfig", now correctly documents "value" for Cluster API compatibility)
- Align session ownership checks with configured user identifier claims to avoid duplicate or missing sessions.
- Guard against zero `retainedUntil` timestamps so sessions are not treated as retained immediately.
- Avoid startup panics on malformed email templates by returning controlled render errors.
- Ensure JWKS HTTP clients use timeouts to prevent auth verification hangs.
- Debug session notification settings now gate request/approval/expiry emails and honor additional/excluded recipients.
- Debug session template/binding labels and annotations now propagate to workloads and related resources.
- Debug session resource quotas and pod disruption budgets are now created and cleaned up when configured.

### Security

- Enforce authenticated identity matching for session requests to prevent username spoofing when token groups are missing.
- Limit webhook SubjectAccessReview request body size to reduce memory DoS risk.
- Enforce JWT signing algorithm allowlist during verification.
- Strip Authorization headers on optional-auth endpoints to reduce accidental token leakage in logs.
- Additional unit tests for `pkg/bgctl/cmd` config commands
- Additional unit tests for `pkg/bgctl/cmd` session commands
- Additional unit tests for `pkg/bgctl/cmd` update helpers
- Additional unit tests for `pkg/bgctl/cmd` update helpers (archive edge cases)
- Additional unit tests for `pkg/bgctl/cmd` client building
- **CLI Correlation ID logging**: All API requests now include `X-Correlation-ID` header and support verbose mode via `WithVerbose()` for CI debugging
- **CLI `--verbose` flag**: New `-v/--verbose` flag and `BGCTL_VERBOSE` environment variable for detailed request/response logging with correlation IDs
- CLI E2E tests now run with verbose mode enabled for better CI debugging
- **E2E Tests for ClusterBinding and Template Clusters API**: Comprehensive end-to-end tests for cluster bindings
  - `TestClusterBindingWithAuxiliaryResources` - Validates auxiliary resource configuration in bindings
  - `TestDebugSessionAPITemplateClusters` - Tests the template clusters API endpoint for the two-step wizard flow
- **Frontend Mock API for Template Clusters**: Mock data implementation for `GET /api/debugSessions/templates/:name/clusters`
  - Mock cluster metadata (environment, location, status)
  - Mock cluster bindings with constraints and approvals
  - `getTemplateClusters()` function for frontend development
- **Comprehensive ClusterBinding Documentation**: New dedicated documentation for DebugSessionClusterBinding
  - [docs/debug-session-cluster-binding.md](docs/debug-session-cluster-binding.md) with full specification reference
  - Use cases for multi-tenant access, environment-specific constraints, and least-privilege patterns
  - Integration with the template clusters API

### Changed

- Webhook variables now use sync.Once pattern to prevent race conditions
- Approver logging now uses counts instead of identities to reduce PII exposure
- Standardized error wrapping to use `fmt.Errorf("...: %w", err)` pattern
- Centralized frontend duration parsing and reason sanitization utilities for consistent validation
- Enforced server-side 500-character limit for session request reasons (reduced from 1024; applies uniformly to request, approval, and rejection reasons via `SanitizeReasonText`)
- DebugSession lookups now use indexed field selectors for cluster, state, and participant filters
- Bumped controller-runtime to v0.23.0 and adopted typed webhooks with `events.k8s.io` RBAC for event recording
- Switched internal event emission to the `events.k8s.io` recorder API
- Adopted SSA for controller-managed status updates with field manager `breakglass-controller`
- Enabled controller warmup and a 5-minute reconciliation timeout for manager-registered controllers
- E2E event verification now queries `events.k8s.io/v1` instead of the legacy core/v1 events API
- DebugSessionTemplate and DebugPodTemplate status updates now use SSA via `ssa.ApplyDebugSessionTemplateStatus` and `ssa.ApplyDebugPodTemplateStatus`

### Removed

- **Per-session ServiceAccount support**: Removed `createPerSession`, `perSessionTemplate`, and `clusterRoleRef` from `ImpersonationConfig`
  - Use pre-existing ServiceAccounts via `serviceAccountRef` instead
  - Removed `perSessionServiceAccount` from `DebugSessionStatus`
  - Simplifies impersonation to use only pre-configured spoke cluster ServiceAccounts

### Fixed

- **Auxiliary resources now deployed and cleaned up**: Wired `AuxiliaryResourceManager` into `DebugSessionController` reconciler
  - Auxiliary resources are deployed after main workload creation using `DeployAuxiliaryResources()`
  - Auxiliary resources are cleaned up before main workload deletion using `CleanupAuxiliaryResources()`
  - Resources tracked in `status.auxiliaryResourceStatuses` with proper state management
- **Webhook validation for auxiliary resources**: Added `validateAuxiliaryResources()` to template validation
  - Validates unique names, non-empty templates, and valid categories
- Documentation incorrectly referenced `allowed.users` field which doesn't exist in BreakglassEscalation CRD
- Documentation incorrectly referenced `idleTimeout` as functional; now marked as NOT IMPLEMENTED
- Helm chart template no longer renders non-existent `allowed.users` field
- Breakglass request modal state reset now avoids duplicate updates
- Re-enabled tmux terminal sharing E2E assertions and templates
- Escaped cluster names in webhook deny reason URLs
- Technical debt documentation now references the correct PR for webhook validation fix
- **CLI completion** now writes to configured output writer instead of hardcoded stdout
- **CLI E2E tests** fixed to use correct flag names (`--context` instead of `--context-name`)
- Leader election now emits Kubernetes events for lease transitions
- BreakglassSession webhooks now reject invalid status transitions
- DenyPolicy validation now rejects negative precedence values
- Breakglass session list reads now use a fresh API reader for consistent filtering results
- BreakglassSession SSA status updates now resolve namespace/resourceVersion and force ownership to avoid field manager conflicts
- SSA status apply conflicts are now logged for CI visibility
- Multi-cluster e2e setup now applies debug session templates
- Documentation now covers full CRD set, validating webhook scope, and email optionality
- **Dev kustomize overlay**: Disabled hash suffix for `keycloak-realm`, `keycloak-tls`, and `breakglass-certs` to fix volume mount failures in E2E tests
- **Dev kustomize overlay**: Renamed dev services/deployments to use `breakglass-` prefix (`breakglass-keycloak`, `breakglass-mailhog`, `breakglass-kafka`, `breakglass-audit-webhook-receiver`) to match FQDN references in config files and e2e helpers
- **Debug session API handlers** now return session object instead of message for terminate, approve, and reject endpoints to match client expectations
- **CLI verbose logging** now writes to stderr instead of stdout to avoid corrupting JSON/YAML output

### Security

- Reduced PII in logs by logging approver counts instead of individual identities
- Added structured audit events with automatic PII redaction
- Blocked mock JWT generation in production builds
- **Fixed Zip Slip vulnerability** in CLI self-update archive extraction (CodeQL finding)
- Updated security dependencies: `golang-jwt/jwt/v5` to v5.3.0, `coreos/go-oidc/v3` to v3.17.0, `google/cel-go` to v0.26.1

---

## [0.1.0-beta.0] - 2026-01-15

### Added

- **Debug Sessions**: kubectl-debug mode with terminal sharing and auto-approve by group (#229)
- **Pod Security Evaluation**: Risk-based pod security evaluation for breakglass sessions (#184)
- **E2E Test Framework**: Comprehensive E2E test framework with multi-cluster OIDC support
- **UI E2E Tests**: Frontend E2E tests with Playwright
- **Rate Limiting**: Request rate limiting and security hardening utilities
- **AuditConfig CRD**: Audit event routing to Kafka, Webhooks, and logs
- Comprehensive use case tests and DebugSession reconciler tests (#209)

### Changed

- Updated to Kubernetes API v0.35.0 (k8s.io/api, k8s.io/client-go)
- Consolidated CI workflows and cleaned up deprecated files
- Improved session views and cards in frontend

### Fixed

- Code review findings across frontend and backend (#179)

---

## [0.0.11] - 2025-12-20

### Added

- Increased test coverage across the codebase (#178)

### Changed

- Refreshed session views and cards in UI (#177)

### Fixed

- Code review findings across frontend and backend (#179)

---

## [0.0.10] - 2025-12-15

### Fixed

- Metrics blocking SubjectAccessReview requests (#166)

---

## [0.0.9] - 2025-12-10

### Added

- Cert-controller support for automatic webhook certificate management (#154)
- Test cases for cert watcher and conditions (#156)
- Mock API and flavour overrides for frontend development (#165)

### Changed

- Major UI refactor with improved UX (#137)
- Hardened breakglass flows with additional metrics, validation, and webhook coverage (#162)
- Tightened CORS and OIDC proxy TLS defaults (#164)
- Cleaned up main.go entry point (#163)

### Fixed

- Approval buttons missing in UI (#159)
- Improved error handling throughout the codebase (#158)
- Fixed broken OpenSSF scorecard link in README (#160)

---

## [0.0.8] - 2025-12-01

### Added

- **MailProvider CRD**: New CRD to manage mail server configuration (#135)

### Fixed

- Issues found after rollout with v0.0.7 (#133)
- Bug report key validations (#136)

### Security

- Bumped golang.org/x/crypto for security fixes (#134)

---

## [0.0.7] - 2025-11-25

### Added

- **Multi-IDP Setup**: Support for multiple identity providers (#124)
- **Leader Election**: Implemented leader election for flows with concurrency issues (#123)
- Issue templates: bug report, feature request, documentation templates

### Changed

- Reworked CLI arguments and enabled cert-manager for webhook certs (#122)
- Removed Helm chart temporarily (helmify issues) (#119)

### Fixed

- Errors in user tests (#119)
- Semicolon insertion issues (#115)

---

## [0.0.6] - 2025-11-15

### Added

- **IdentityProvider CRD**: Introduced IDPConfig for OIDC configuration (#109, #112)
- Notification exclusions and hidden approvers support (#110)
- Breakglass production readiness improvements: debug logging, UI/UX enhancements (#98)

### Fixed

- "Why" information in notification emails (#111)
- Mail test case flakiness (#107)

---

## [0.0.5] - 2025-11-01

### Added

- Prometheus metrics for SubjectAccessReviews and Sessions (#56)
- Unbranded UI option (#59)
- Configurable naming/branding (#58)
- Helm chart for deployment (#87)
- Email queue with retry logic (#72)
- Pre-scheduling of access requests (#71)
- Runtime-based flavour approach for single image deployments (#70)
- REUSE compliance workflow (#62)
- OpenSSF security workflow (#63)
- ORT (OSS Review Toolkit) workflow (#61)
- Code of Conduct (#73)
- Dependabot configuration (#74)

### Changed

- Renamed repository from das-schiff-breakglass to k8s-breakglass (#66)
- Updated documentation for recent API changes

### Fixed

- Identical operands code scanning issue (#60)
- Workflow permissions for code scanning (#57)

### Security

- Applied StepSecurity best practices (#89)
- Added build provenance attestation

---

## [0.0.4] - 2025-10-20

### Fixed

- CI pipeline fixes (#52)

---

## [0.0.3] - 2025-10-15

### Added

- TLS flag for auth provider

### Fixed

- CI pipeline fixes (#51)

---

## [0.0.2] - 2025-10-10

### Fixed

- Release CI workflow (#49)

---

## [0.0.1] - 2025-10-01

### Added

- Initial release of Breakglass Controller
- **BreakglassSession CRD**: Temporary privilege escalation requests
- **BreakglassEscalation CRD**: Escalation policy definitions
- **ClusterConfig CRD**: Multi-cluster management
- **DenyPolicy CRD**: Fine-grained access restrictions
- Vue.js frontend for session management
- SubjectAccessReview webhook for Kubernetes authorization
- Validating webhooks for CRD validation
- Email notifications for session lifecycle events
- Basic Prometheus metrics

---

[Unreleased]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.28...HEAD
[0.3.0-rc.28]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.27...v0.3.0-rc.28
[0.3.0-rc.27]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.26...v0.3.0-rc.27
[0.3.0-rc.26]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.25...v0.3.0-rc.26
[0.3.0-rc.25]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.24...v0.3.0-rc.25
[0.3.0-rc.24]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.23...v0.3.0-rc.24
[0.3.0-rc.20]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.19...v0.3.0-rc.20
[0.3.0-rc.19]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.18...v0.3.0-rc.19
[0.3.0-rc.15]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.14...v0.3.0-rc.15
[0.3.0-rc.14]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.13...v0.3.0-rc.14
[0.3.0-rc.13]: https://github.com/telekom/k8s-breakglass/compare/v0.3.0-rc.12...v0.3.0-rc.13
[0.3.0-rc.12]: https://github.com/telekom/k8s-breakglass/compare/v0.1.0-rc.8...v0.3.0-rc.12
[0.1.0-rc.8]: https://github.com/telekom/k8s-breakglass/compare/v0.1.0-rc.7...v0.1.0-rc.8
[0.1.0-rc.7]: https://github.com/telekom/k8s-breakglass/compare/v0.1.0-rc.6...v0.1.0-rc.7
[0.1.0-rc.6]: https://github.com/telekom/k8s-breakglass/compare/v0.1.0-rc.5...v0.1.0-rc.6
[0.1.0-rc.5]: https://github.com/telekom/k8s-breakglass/compare/v0.1.0-rc.4...v0.1.0-rc.5
[0.1.0-rc.4]: https://github.com/telekom/k8s-breakglass/compare/v0.1.0-rc.3...v0.1.0-rc.4

- Fixed single resource table formatting in `bgctl` commands.

- Fixed duplicate session error when status initialization fails.
[0.1.0-beta.0]: https://github.com/telekom/k8s-breakglass/compare/v0.0.11...v0.1.0-beta.0
[0.0.11]: https://github.com/telekom/k8s-breakglass/compare/v0.0.10...v0.0.11
[0.0.10]: https://github.com/telekom/k8s-breakglass/compare/v0.0.9...v0.0.10
[0.0.9]: https://github.com/telekom/k8s-breakglass/compare/v0.0.8...v0.0.9
[0.0.8]: https://github.com/telekom/k8s-breakglass/compare/v0.0.7...v0.0.8
[0.0.7]: https://github.com/telekom/k8s-breakglass/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/telekom/k8s-breakglass/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/telekom/k8s-breakglass/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/telekom/k8s-breakglass/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/telekom/k8s-breakglass/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/telekom/k8s-breakglass/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/telekom/k8s-breakglass/releases/tag/v0.0.1

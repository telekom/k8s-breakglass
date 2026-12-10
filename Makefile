include versions.env

# Image URL to use all building/pushing image targets
IMG ?= ghcr.io/telekom/k8s-breakglass:latest
VALIDATOR_IMG ?= ghcr.io/telekom/k8s-breakglass/cluster-validator:dev

# ENVTEST_K8S_VERSION is defined as a Make variable in versions.env (included above)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

HACK_BIN=$(shell pwd)/hack/bin

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec


##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, DeepCopyObject, and ApplyConfiguration method implementations.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."
	$(CONTROLLER_GEN) applyconfiguration:headerFile="hack/boilerplate.go.txt" paths="./api/..."

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	$(GOLANGCI_LINT) run --timeout=5m
	cd api && $(GOLANGCI_LINT) run --timeout=5m

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	$(GOLANGCI_LINT) run --fix --timeout=5m
	cd api && $(GOLANGCI_LINT) run --fix --timeout=5m

.PHONY: lint-verbose
lint-verbose: golangci-lint ## Run golangci-lint with verbose output
	$(GOLANGCI_LINT) run --timeout=5m -v
	cd api && $(GOLANGCI_LINT) run --timeout=5m -v

.PHONY: lint-new
lint-new: golangci-lint ## Run golangci-lint only on new/changed code (requires git)
	$(GOLANGCI_LINT) run --timeout=5m --new
	cd api && $(GOLANGCI_LINT) run --timeout=5m --new

.PHONY: lint-strict
lint-strict: golangci-lint ## Run golangci-lint with extended timeout (CI-friendly).
	$(GOLANGCI_LINT) run --timeout 10m
	cd api && $(GOLANGCI_LINT) run --timeout 10m

.PHONY: verify-release-provenance
verify-release-provenance: ## Verify release image provenance signs the registry digest.
	bash hack/verify-release-inventory.sh
	bash hack/verify-release-provenance.sh
	bash hack/verify-release-values.sh
	bash hack/verify-release-refs.sh

.PHONY: test-release-security
test-release-security: ## Run release and OCI security behavioral tests.
	bash hack/test-chart-sbom.sh
	bash hack/test-slsa-provenance.sh
	bash hack/test-release-inventory.sh
	bash hack/test-verify-api-require.sh
	bash hack/verify-catalogue-supply-chain-test.sh
	bash utils/images/tests/verify-oci-attestations-test.sh

.PHONY: verify-generated
verify-generated: generate manifests ## Verify generated API and manifest artifacts are checked in.
	@status="$$(git status --porcelain -- api config)"; \
	if [ -n "$${status}" ]; then \
		printf '%s\n' "$${status}"; \
		echo "Generated files are stale. Run 'make generate manifests' and commit the result."; \
		exit 1; \
	fi

.PHONY: verify-docs-snippets
verify-docs-snippets: ## Verify docs and workflow snippets use current dev workload names.
	bash hack/verify-docs-snippets.sh

.PHONY: verify-acceptance-matrix
verify-acceptance-matrix: ## Verify every DebugSession acceptance matrix row cites an existing test.
	bash hack/check-acceptance-matrix.sh

.PHONY: verify-api-deps
verify-api-deps: ## Fail if api/v1alpha1 (non-test code) depends on controller-runtime, cel-go or sprig.
	@deps=$$(go -C api list -deps ./v1alpha1) || exit 1; \
	bad=$$(printf '%s\n' "$$deps" | grep -E '^(sigs\.k8s\.io/controller-runtime|github\.com/google/cel-go|github\.com/Masterminds/sprig)(/|$$)'); \
	if [ -n "$$bad" ]; then \
		echo "api/v1alpha1 must not depend on these packages (see api/AGENTS.md):" >&2; \
		echo "$$bad" >&2; exit 1; \
	fi; \
	echo "api/v1alpha1 dependencies OK"

.PHONY: vulncheck
vulncheck: govulncheck ## Run govulncheck to check for known vulnerabilities.
	@status=0; \
	$(GOVULNCHECK) ./... || status=1; \
	(cd api && $(GOVULNCHECK) ./...) || status=1; \
	exit $$status

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...
	go -C api fmt ./...

# Test configuration — override GO_TEST_COUNT='' locally to re-enable caching.
GO_TEST_COUNT ?= 1
GO_TEST_FLAGS := -race $(if $(GO_TEST_COUNT),-count=$(GO_TEST_COUNT))
E2E_EXCLUDE := grep -vE '/e2e($$|/)'

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...
	go -C api vet ./...

.PHONY: cross-compile
cross-compile: ## Compile artifact packages for every supported Unix target.
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -exec=true ./pkg/artifacts/... -run '^$$'
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -exec=true ./pkg/artifacts/... -run '^$$'
	GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go test -exec=true ./pkg/artifacts/... -run '^$$'
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go test -exec=true ./pkg/artifacts/... -run '^$$'

.PHONY: prepare-test
prepare-test: ## Regenerate code/manifests, format Go files, and run vet before testing.
	$(MAKE) generate
	$(MAKE) manifests
	$(MAKE) fmt
	$(MAKE) vet

.PHONY: test
test: vet ## Run all unit tests (controller + CLI) without mutating generated or formatted files.
	go test $(GO_TEST_FLAGS) $$(go list ./... | $(E2E_EXCLUDE)) -coverprofile cover.out
	go -C api test $(GO_TEST_FLAGS) ./... -coverprofile ../cover-api.out

.PHONY: test-cluster-clients
test-cluster-clients: setup-envtest ## Characterize remote client invalidation, freshness and recording generation fencing against a real API server.
	@assets="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" && \
		assets="$$(cd "$$assets" && pwd)" && \
		CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$assets" go test $(GO_TEST_FLAGS) ./pkg/cluster ./pkg/audit ./pkg/breakglass/clusterconfig -run 'Test(ClientProviderRealAPI|ClusterBreakerLifecycleMetricsAndGeneration|AuditBreakerLifecycleMetrics|ClusterConfigReadinessEmbeddedKubeconfig)$$' -count=1 && \
		CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$assets" go test $(GO_TEST_FLAGS) ./pkg/breakglass/debug -run '^TestTerminalRecordingGenerationAcrossReplicasWithRealAPI$$' -count=1 -v

.PHONY: test-validator
test-validator: ## Run the standalone cluster-validator unit tests.
	go test $(GO_TEST_FLAGS) ./pkg/clustervalidator ./cmd/cluster-validator ./hack/cluster-validator-extension

.PHONY: test-validator-integration
test-validator-integration: ## Build and run the validator against a disposable real kind cluster.
	bash hack/cluster-validator-integration.sh

.PHONY: test-controller
test-controller: vet ## Run controller unit tests (excludes bgctl and e2e) without mutating generated or formatted files.
	go test $(GO_TEST_FLAGS) $$(go list ./... | $(E2E_EXCLUDE) | grep -v bgctl) -coverprofile cover-controller.out
	go -C api test $(GO_TEST_FLAGS) ./... -coverprofile ../cover-api.out

.PHONY: test-ssa-envtest
test-ssa-envtest: setup-envtest ## Characterize SSA and optimistic status patches against a real API server.
	assets="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(abspath $(LOCALBIN)) -p path)" && test -n "$$assets" && CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$assets" go test $(GO_TEST_FLAGS) ./pkg/utils ./internal/ssatest ./pkg/config ./pkg/cluster ./pkg/breakglass ./pkg/breakglass/escalation ./pkg/breakglass/debug ./pkg/webhook -run '^TestSSAEnvtest' -v

.PHONY: test-hard-expiry-unit
test-hard-expiry-unit: vet ## Run the focused unit boundary tests for regular-session hard expiry.
	go test $(GO_TEST_FLAGS) ./pkg/utils -run 'TestClampBreakglassSessionExpiry'
	go test $(GO_TEST_FLAGS) ./internal/webhook/v1alpha1 -run 'Test(ValidateUpdate_ExpiryCannotResurrectApprovedSession|ValidateDuplicateCleanupAuditIntentCreationRequiresExactPendingTuple|ValidateExpiryNotificationIntent|BreakglassSessionDeleteAllowsForgedDuplicateAudit|BreakglassSessionDeleteAllowsForgedExpiryNotificationCondition|BreakglassSessionCreateRejectsExpiryNotificationIntent|DebugSessionValidateUpdateKeepsTerminalStateAndElapsedExpiry|DebugSessionRejectsActiveStateWithoutExpiry)'
	go test $(GO_TEST_FLAGS) ./pkg/audit -run 'Test(ManagerEmitSync|Service_EmitWhenDisabled|Service_EmitSyncRejectsConfiguredAsyncKafka|Service_ConfiguredSinkConstructionFailureDisablesRequiredAudit|Service_EnabledConfigWithoutSinksIsUnavailable)'
	go test $(GO_TEST_FLAGS) ./pkg/mail -run 'TestService_EnqueueWhenDisabled'
	go test $(GO_TEST_FLAGS) ./pkg/breakglass -run 'Test(DropApprovedSessionExpires|DropScheduledApprovedSessionExpiresAndPreservesApprovalHistory|ApproverCancelRunningSession|OwnerActionsMatchAlternateAuthIdentifiers|GetBreakglassSessionByNameExpiredApprovalMetadata|ExpireApprovedSessions|ExpirePendingSessions|ExpireIdleSessions|CleanupDuplicateSessions|DuplicateCleanupAudit|IsSessionAccessActive)'
	go test $(GO_TEST_FLAGS) ./pkg/breakglass -run 'Test(PatchDebugSessionStatusWithOptimisticLock|ApplyDebugSessionStatus)'
	go test $(GO_TEST_FLAGS) ./pkg/breakglass/debug -run 'Test(HandleInjectEphemeralContainer_UsesLiveSessionBeforeUpdate|HandleCreatePodCopy_FinalFenceUsesLiveReader|HandleCreateNodeDebugPod_FinalFenceUsesLiveReader|KubectlDebugHandler_InjectEphemeralContainerRepeatsNamespacePolicyAtMutation|KubectlDebugHandler_PrivilegedWritesFenceClusterConfig|KubectlDebugHandler_CreatePodCopyFailsClosedOnDestinationNamespaceUID|KubectlDebugHandler_CreateNodeDebugPodFencesLiveNamespace|DebugSessionReconciler_ExpiryNotificationAndHardExpiry|DebugSessionReconcilerFailsActiveSessionWithoutExpiry)'
	go test $(GO_TEST_FLAGS) ./pkg/cluster -run 'Test(GetRESTConfigForPrivilegedOperationRejectsStaleClusterConfigCache|ValidatePrivilegedOperationClusterConfigRejectsLiveChanges)'
	go test $(GO_TEST_FLAGS) ./pkg/webhook -run 'Test(GetSessionsWithIDPMismatchInfoRequiresActiveExpiry|PerformRBACCheckAttributes|SendAuthorizationResponse|ClusterConfigFinalFence|SessionFinalFenceRejectsDeletingSession|LiveDebugSessionAccessRejectsDeletingSession)'
	go test $(GO_TEST_FLAGS) ./pkg/config -run 'Test(ShippedAuthorizationConfigurationsParseAndValidate|AuthorizationConfigurationDefaultingDoesNotDisablePositiveCache|AuditConfigReconciler_EnabledInvalidConfigMakesAllAuditUnavailable)'
	go test $(GO_TEST_FLAGS) ./e2e -run '^TestE2ETestSessionTemplateFixtureValid$$'

.PHONY: test-hard-expiry-e2e
test-hard-expiry-e2e: ## Run the focused multicluster hard-expiry behavior lane against an existing Kubernetes setup.
	go test -v -count=1 -tags=multicluster ./e2e/api -run 'TestSpokeHubAuthorizationSuite/(TestExpiredSessionDenied|TestHardExpiryMultipleIndependentSessions|TestRetiredEphemeralAdmissionRouteAndAPIMediatedInjection)' -timeout 25m

.PHONY: validate-samples
validate-samples: manifests ## Validate all YAML samples in config/samples against CRD schemas.
	@echo "Validating sample YAML files..."
	go test ./internal/webhook/v1alpha1 -run TestSamplesAreValid -v
	@echo "Sample validation passed"

.PHONY: validate-crds
validate-crds: manifests setup-envtest ## Validate CRD schemas offline and against a real envtest API server.
	@echo "Validating CRD schemas (offline)..."
	go -C api test ./v1alpha1/... -run TestCRDSchemaValidation -v -count=1
	@echo "Validating CRDs against envtest API server..."
	CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go -C api test ./v1alpha1/... -run TestCRDInstallation -v -count=1
	@echo "Validating constrained-impersonation CRD schema accept/reject cases against envtest..."
	CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go -C api test ./v1alpha1/... -run 'TestCRDSchema_' -v -count=1
	@echo "Validating approved binding snapshot SSA and activation..."
	CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test ./pkg/breakglass/debug -run '^(TestApprovedBindingSnapshotServerSideApplyThenActivation|TestPendingApprovalSnapshotsOnRealAPIServer)$$' -v -count=1
	@echo "CRD validation passed"

.PHONY: validate-fixtures
validate-fixtures: manifests ## Validate all e2e YAML fixtures decode and pass Go validation.
	@echo "Validating e2e fixture files..."
	go test ./e2e/helpers/... -run TestFixturesAreValid -v -count=1
	@echo "Fixture validation passed"

.PHONY: test-platform
test-platform: setup-envtest ## Characterize platform helpers, including real-API certificate, condition and leadership behavior.
	CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test $(GO_TEST_FLAGS) ./pkg/ratelimit ./pkg/cert ./pkg/utils ./pkg/leaderelection ./pkg/naming ./pkg/config
	CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test $(GO_TEST_FLAGS) -v ./pkg/breakglass/debug -run '^(TestPlatformAuxiliaryReadinessEnvtest|TestPlatformRuntimeLabelReservationPolicyEnvtest|TestPlatformCleanupForegroundsPendingOwnerEnvtest|TestPlatformCleanupShortensPendingPodGraceEnvtest|TestPlatformUnservedKindEnvtest|TestPlatformCleanupAcknowledgementActorPolicyEnvtest|TestPlatformCleanupAcknowledgementWebhookEnvtest|TestPlatformControllerStartsWithoutAcknowledgementCRDEnvtest|TestFreshKubectlDebugSessionActivatesWithRealAPI)$$'
	CGO_ENABLED=1 KUBEBUILDER_ASSETS="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test $(GO_TEST_FLAGS) ./pkg/breakglass -run '^TestPlatformSessionNamingEnvtest$$'
	go test $(GO_TEST_FLAGS) ./pkg/audit ./pkg/api ./pkg/apiresponses ./pkg/breakglass ./pkg/webhook ./pkg/cli ./pkg/breakglass/escalation -run '^(TestRedactURL|TestLibraryRedactURLCompatibility|TestWebhookSinkRedactsTransportURL|TestWebhookSinkRedactsMalformedRequestURL|TestAPIServerRateLimiting|TestOptionalAuthRateLimiting|TestMiddlewareWithRateLimiting|TestRespondTooManyRequestsWithRetryAfter|TestHandleRequestBreakglassSession_.*RateLimit.*|TestWebhookRateLimiting|TestWebhookControllerWithNilRateLimiter|TestBuildWebhookServerOptions|TestBuildWebhookMetricsOptions|TestPlatformCertificateCLIPaths|TestPlatformEscalationCachedConfig)$$'

.PHONY: verify
verify: fmt vet lint-strict test verify-release-provenance test-release-security vulncheck ## Run all verification checks (fmt, vet, lint, test, release workflow, vulncheck).
	go build ./...
	@echo "All verification checks passed!"

.PHONY: e2e
e2e: ## Create a single kind cluster with breakglass, keycloak and mailhog deployed (no tests).
	# Run the single-cluster setup script which builds and loads images into kind
	# and deploys the controller, keycloak and mailhog. It writes hub kubeconfig to
	# e2e/kind-setup-single-hub-kubeconfig.yaml (repo-local) and exposes services for local use.
	bash e2e/kind-setup-single.sh

.PHONY: bgctl
bgctl: build-bgctl ## Alias for build-bgctl

.PHONY: build-bgctl
build-bgctl: ## Build the bgctl CLI binary
	@GIT_COMMIT=$$(git rev-parse --short HEAD 2>/dev/null || echo "unknown"); \
	GIT_DIRTY=$$(git diff --quiet 2>/dev/null || echo "-dirty"); \
	BUILD_DATE=$$(date -u '+%Y-%m-%dT%H:%M:%SZ'); \
	VERSION=$${VERSION:-dev}; \
	echo "Building bgctl $$VERSION (commit: $$GIT_COMMIT$$GIT_DIRTY, built: $$BUILD_DATE)"; \
	CGO_ENABLED=0 go build \
		-ldflags "-X github.com/telekom/k8s-breakglass/pkg/version.Version=$$VERSION \
		-X github.com/telekom/k8s-breakglass/pkg/version.GitCommit=$$GIT_COMMIT$$GIT_DIRTY \
		-X github.com/telekom/k8s-breakglass/pkg/version.BuildDate=$$BUILD_DATE" \
		-o bin/bgctl ./cmd/bgctl

.PHONY: test-cli
test-cli: ## Run bgctl unit tests (pkg/bgctl + cmd/bgctl).
	go test $(GO_TEST_FLAGS) -v ./pkg/bgctl/... ./cmd/bgctl/... -coverprofile cover-cli.out

.PHONY: test-cli-e2e
test-cli-e2e: ## Run bgctl CLI tests (basic tests only - full E2E requires E2E_TEST=true with kind cluster)
	go test -v ./e2e/cli/...

# Version and build metadata
VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null || echo "dev")
GIT_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")

.PHONY: docker-build
docker-build: ## Build docker image with controller.
	docker build \
		--build-arg VERSION=$(VERSION) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t ${IMG} .

.PHONY: docker-build-oss
docker-build-oss: ## Build OSS (neutral UI) image
	docker build \
		--build-arg UI_FLAVOUR=oss \
		--build-arg VERSION=$(VERSION) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t ${IMG:-breakglass:oss} .

.PHONY: docker-build-telekom
docker-build-telekom: ## Build Telekom branded UI image
	docker build \
		--build-arg UI_FLAVOUR=telekom \
		--build-arg VERSION=$(VERSION) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t ${IMG:-breakglass:telekom} .

.PHONY: docker-build-dev
docker-build-dev: ## Build docker image with controller.
	docker build -t breakglass:dev .

.PHONY: docker-build-validator
docker-build-validator: ## Build the provider-neutral cluster-validator image for the host architecture.
	docker build \
		-f utils/cluster-validator/Dockerfile \
		--build-arg VERSION=$(VERSION) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		-t $(VALIDATOR_IMG) .

.PHONY: docker-build-validator-multiarch
docker-build-validator-multiarch: ## Build the cluster-validator image for amd64 and arm64 (no push).
	docker buildx build \
		--platform linux/amd64,linux/arm64 \
		-f utils/cluster-validator/Dockerfile \
		--build-arg VERSION=$(VERSION) \
		--build-arg GIT_COMMIT=$(GIT_COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		--output=type=oci,dest=cluster-validator-multiarch.tar \
		-t $(VALIDATOR_IMG) .

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply --server-side --force-conflicts -f -

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy # manifests
deploy: kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/deployment && $(KUSTOMIZE) edit set image breakglass=${IMG}
	$(KUSTOMIZE) build config/base | $(KUBECTL) apply --server-side --force-conflicts -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/base | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy_debug # deploy with debug logging enabled
deploy_debug: kustomize ## Deploy controller with debug logging to the K8s cluster specified in ~/.kube/config.
	cd config/deployment && $(KUSTOMIZE) edit set image breakglass=${IMG}
	$(KUSTOMIZE) build config/debug | $(KUBECTL) apply --server-side --force-conflicts -f -

.PHONY: undeploy_debug
undeploy_debug: kustomize ## Undeploy debug controller from the K8s cluster.
	$(KUSTOMIZE) build config/debug | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy_dev # deploy dev environment with predefined config, service and dev keycloak
deploy_dev: kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/dev && ./generate-certs.sh && cd ../..
	cd config/deployment && $(KUSTOMIZE) edit set image breakglass=${IMG}
	$(KUSTOMIZE) build config/dev | $(KUBECTL) apply --server-side --force-conflicts -f -

.PHONY: undeploy_dev
undeploy_dev: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/dev | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: build_frontend
build_frontend:
	cd frontend && npm i && npm run build

.PHONY: samples
samples: 
	$(KUBECTL) create -f config/samples/

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUSTOMIZE ?= $(LOCALBIN)/kustomize
KUBECTL ?= kubectl
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOVULNCHECK ?= $(LOCALBIN)/govulncheck

# Each Go tool is pinned by its own module under hack/tools/<tool> (go.mod
# `tool` directive + go.sum), which Dependabot updates. A tool is rebuilt
# whenever its go.mod changes.
TOOLS_DIR := $(CURDIR)/hack/tools

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Build kustomize locally if necessary.
$(KUSTOMIZE): $(TOOLS_DIR)/kustomize/go.mod $(TOOLS_DIR)/kustomize/go.sum | $(LOCALBIN)
	$(call go-build-tool,$@,kustomize,sigs.k8s.io/kustomize/kustomize/v5)

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Build controller-gen locally if necessary.
$(CONTROLLER_GEN): $(TOOLS_DIR)/controller-gen/go.mod $(TOOLS_DIR)/controller-gen/go.sum | $(LOCALBIN)
	$(call go-build-tool,$@,controller-gen,sigs.k8s.io/controller-tools/cmd/controller-gen)

# golangci-lint stays a versions.env pin: upstream recommends against building
# it as a module dependency, and several of its linters are GPL-3.0, which the
# dependency-review license policy rejects for tracked manifests.
.PHONY: golangci-lint $(GOLANGCI_LINT)
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	@[ -f "$(GOLANGCI_LINT)-$(GOLANGCI_LINT_VERSION)" ] || { \
	set -e; \
	echo "Downloading github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)"; \
	rm -f $(GOLANGCI_LINT) || true; \
	GOBIN=$(LOCALBIN) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION); \
	mv $(GOLANGCI_LINT) $(GOLANGCI_LINT)-$(GOLANGCI_LINT_VERSION); \
	} ; \
	ln -sf $(GOLANGCI_LINT)-$(GOLANGCI_LINT_VERSION) $(GOLANGCI_LINT)

.PHONY: setup-envtest
setup-envtest: $(ENVTEST) ## Build setup-envtest locally if necessary.
$(ENVTEST): $(TOOLS_DIR)/setup-envtest/go.mod $(TOOLS_DIR)/setup-envtest/go.sum | $(LOCALBIN)
	$(call go-build-tool,$@,setup-envtest,sigs.k8s.io/controller-runtime/tools/setup-envtest)

.PHONY: govulncheck
govulncheck: $(GOVULNCHECK) ## Build govulncheck locally if necessary.
$(GOVULNCHECK): $(TOOLS_DIR)/govulncheck/go.mod $(TOOLS_DIR)/govulncheck/go.sum | $(LOCALBIN)
	$(call go-build-tool,$@,govulncheck,golang.org/x/vuln/cmd/govulncheck)

.PHONY: helm-validate
helm-validate: ## Validate Helm chart syntax and templates
	helm lint charts/escalation-config --strict --values charts/escalation-config/ci/test-values.yaml
	helm template escalation-config charts/escalation-config --values charts/escalation-config/ci/test-values.yaml > /dev/null
	helm lint charts/debug-session-catalogue --strict --values charts/debug-session-catalogue/ci/test-values.yaml
	helm template debug-session-catalogue charts/debug-session-catalogue --values charts/debug-session-catalogue/ci/test-values.yaml > /dev/null
	@echo "Helm chart validation passed"

# go-build-tool builds a Go tool from its Dependabot-tracked module.
# $1 - target path of the binary
# $2 - module directory below hack/tools
# $3 - package to build
define go-build-tool
@echo "Building $(3) from hack/tools/$(2)/go.mod"
go -C $(TOOLS_DIR)/$(2) build -trimpath -o $(1) $(3)
endef
##@ Release

# CHANGELOG.md sections are generated by hack/changelog.py with git-cliff
# (cliff.toml). CI uses GIT_CLIFF_VERSION from .github/workflows/changelog.yml.
GIT_CLIFF ?= git-cliff

.PHONY: changelog
changelog: ## Print the next release section: commits since the last tag plus changes/*.md.
	@GIT_CLIFF="$(GIT_CLIFF)" python3 -B hack/changelog.py preview

.PHONY: changelog-release
changelog-release: ## Write the next section into CHANGELOG.md as RELEASE and delete changes/*.md.
	@test -n "$(RELEASE)" || { echo "usage: make changelog-release RELEASE=0.3.0-rc.14"; exit 1; }
	@GIT_CLIFF="$(GIT_CLIFF)" python3 -B hack/changelog.py release "$(RELEASE)"
	go mod edit -require=github.com/telekom/k8s-breakglass/api@v$(RELEASE)

RELEASE_TAG ?= $(shell git describe --tags --match 'v[0-9]*' --abbrev=0 2>/dev/null)

RELEASE_DIR ?= out

$(RELEASE_DIR):
	mkdir -p $(RELEASE_DIR)/

.PHONY: verify-api-require
verify-api-require: ## Fail unless go.mod requires the api module at RELEASE_TAG (make changelog-release sets it).
	@# The tag comes from the environment (make exports command-line variables), not
	@# from recipe text, and must be SemVer. Only require directives count: awk compares
	@# exact fields, so exclude/replace/retract entries cannot satisfy the pin.
	@printf '%s\n' "$$RELEASE_TAG" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$' || \
		{ echo "usage: make verify-api-require RELEASE_TAG=vX.Y.Z (a SemVer tag)" >&2; exit 1; }
	@if ! awk -v m=github.com/telekom/k8s-breakglass/api -v v="$$RELEASE_TAG" ' \
		{ sub(/\/\/.*/, ""); n = split($$0, f, " ") } \
		n == 1 && f[1] == ")" { blk = ""; next } \
		n == 2 && f[2] == "(" { blk = f[1]; next } \
		blk == "require" && n == 2 && f[1] == m && f[2] == v { ok = 1 } \
		blk == "" && n == 3 && f[1] == "require" && f[2] == m && f[3] == v { ok = 1 } \
		END { exit !ok }' go.mod; then \
		echo "go.mod must require github.com/telekom/k8s-breakglass/api $$RELEASE_TAG: consumers of the root module resolve the api module from that tag." >&2; \
		echo "Run: go mod edit -require=github.com/telekom/k8s-breakglass/api@$$RELEASE_TAG (make changelog-release does this)." >&2; \
		exit 1; \
	fi

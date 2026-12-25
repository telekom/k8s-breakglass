<!--
SPDX-FileCopyrightText: 2024 Deutsche Telekom AG

SPDX-License-Identifier: Apache-2.0
-->

# Breakglass API Types — Agent Instructions

This document provides conventions specifically for AI coding agents working in the `api` directory (Kubernetes CRDs).

## Go module

`api/` is its own Go module, `github.com/telekom/k8s-breakglass/api`, so consumers of the CRD types do not inherit the controller's dependencies. The root module uses it through `replace … => ./api`.

- Never import root-module packages (`pkg/`, `internal/`, `cmd/`) from `api/`, tests included: that would pull the whole controller back into the api module. Tests that need them belong in the root module (see `internal/ssatest/apply_status_envtest_test.go`).
- After changing imports in `api/`, run `go -C api mod tidy && go mod tidy`.
- `api/v1alpha1` holds the types and their pure validation. Its non-test code must not import controller-runtime, sprig, zap or kube-apiserver's validation/CEL packages (only the `applyconfiguration/ssa` helper and CRD envtest tests use controller-runtime). `make verify-api-deps` (run by the CI lint job) fails when its dependencies include controller-runtime, cel-go or sprig. Admission webhooks, client lookups and CEL compilation live in `internal/webhook/v1alpha1` (one `<Kind>CustomValidator` and `Setup<Kind>WebhookWithManager` per CRD, with the `+kubebuilder:webhook` markers). Pure create/update rules stay here as functions returning `field.ErrorList` (for example `ValidateDebugSessionUpdate`).
- The template syntax check parses with stub functions named in `template_functions.go`; when sprig or the debug template renderer changes, update that list. `TestTemplateSyntaxKnowsRendererFunctions` in `pkg/breakglass/debug` requires the list to equal the renderer's functions plus `toYaml`, `fromYaml` and `resourceQuantity`, and fails on a missing or an extra name.
- `api/go.mod` declares minimum versions for consumers of the api module; it does not follow the root's dependabot bumps. Raise a minimum when the api code needs it or `govulncheck` (also run in `api/`) flags it. The root `go.mod` must list at least the api module's versions (CI fails otherwise).
- Releases: `release.yml` creates the `api/vX.Y.Z` tag for every validated release tag `vX.Y.Z`. The root `go.mod` keeps `require …/api v0.0.0` with `replace => ./api` and never pins a released api version, so the root module is not meant to be imported by other modules.

## Critical Rules
1. **Never Remove Scaffold Comments**: Always preserve `// +kubebuilder:scaffold:*` comments. These are essential for code generation.
2. **Generation Required**: After making any changes to `*_types.go` files, you MUST run `make generate && make manifests` from the project root.
3. **Validation**: Use kubebuilder validation markers (e.g. `//+kubebuilder:validation:Required`, `//+kubebuilder:validation:Enum=...`) on all new fields to enforce API constraints.
4. **Fuzz Testing**: Add cases to `fuzz_test.go` when adding new complex types or validations.
5. **Backwards Compatibility**: Do not make backwards-incompatible changes to `v1alpha1` unless absolutely necessary and documented in a `changes/` fragment (section `Breaking changes`).
6. **Binding constraint narrowing**: Resolve `DebugSessionClusterBinding.spec.extraDeployVariables` through the shared effective-variable helper; binding options, validation, required/disabled state, and defaults must never widen the referenced template. Disabled variables must not retain defaults or accept values, unknown values must be rejected when a binding narrows variables, and discovery/rendering must fail closed if the intersection is invalid.

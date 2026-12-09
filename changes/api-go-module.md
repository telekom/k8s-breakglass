---
section: Upgrade notes
---

- The CRD Go types under `api/` are now the separate module
  `github.com/telekom/k8s-breakglass/api` (#1840). Import paths are unchanged. Go
  consumers that import `github.com/telekom/k8s-breakglass/api/...` get the
  new module added by `go mod tidy`, and no longer inherit the controller's
  dependencies. Release tags are mirrored to `api/vX.Y.Z`. Consumers that
  also require the root module must upgrade it to this release or later,
  otherwise Go reports an ambiguous import for the api packages.
- `go install github.com/telekom/k8s-breakglass/cmd/bgctl@<version>` no
  longer works for new releases: the root `go.mod` wires the api module
  through a `replace` directive, which `go install` rejects. Install bgctl
  from the release binaries or with `make build-bgctl` (#1840).

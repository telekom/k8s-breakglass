---
section: Upgrade notes
---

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

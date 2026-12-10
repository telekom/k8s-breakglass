---
section: Breaking changes
---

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

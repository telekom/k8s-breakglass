// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"context"
	"fmt"
	"time"

	"k8s.io/client-go/rest"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	breakglass "github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/impersonation"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
)

// Note on associated-node (KEP-5284 knob 10): breakglass deliberately does NOT
// inject its own node name via the downward API, and no NODE_NAME env var is read.
// The mode is only selected when the impersonated node matches the REQUESTOR's node,
// so wiring it would impersonate whichever node this controller pod happens to be
// scheduled on — arbitrary with respect to the spoke, the session and the target
// workload, and meaningless in a model that authorizes humans via OIDC. The mode is
// rejected at admission instead; see validateImpersonationConstraints.

// The provider's config is shared with authorization and cleanup. Only the
// deployment copy can carry the session's identity.
func (c *DebugSessionController) impersonatedRESTConfig(
	ctx context.Context,
	base *rest.Config,
	clusterName string,
	configured *breakglassv1alpha1.ClusterConfig,
	impConfig *breakglassv1alpha1.ImpersonationConfig,
) (*rest.Config, error) {
	if base == nil {
		return nil, fmt.Errorf("base REST config for cluster %s is nil", clusterName)
	}
	restCfg := rest.CopyConfig(base)
	identity, mode, err := c.buildImpersonationIdentity(impConfig)
	if err != nil {
		return nil, err
	}
	if identity.UserName == "" {
		return restCfg, nil
	}

	var capability impersonation.Capability
	if mode.IsConstrained() && configured != nil {
		capability = c.impersonationCapability(ctx, base, clusterName, configured)
	}
	built, err := impersonation.Build(identity, mode, capability)
	if err != nil {
		return nil, fmt.Errorf("failed to build impersonation config for cluster %s: %w", clusterName, err)
	}

	if built.Downgraded {
		metrics.ImpersonationDowngrades.WithLabelValues(clusterName, string(mode)).Inc()
		c.log.Infow("Constrained impersonation downgraded to legacy for debug session deployment",
			"cluster", clusterName,
			"requestedMode", string(mode),
			"reason", built.DowngradeReason,
			"impersonatedUser", identity.UserName)
	} else {
		modeLabel, constraint := string(built.Mode), built.Constraint
		if mode.IsConstrained() && capability.Support == impersonation.SupportUnknown {
			modeLabel, constraint = capability.Support.String(), ""
		}
		c.log.Debugw("Impersonating identity for debug session deployment",
			"cluster", clusterName,
			"mode", modeLabel,
			"impersonationConstraint", constraint,
			"impersonatedUser", identity.UserName)
	}

	restCfg.Impersonate = built.Config
	return restCfg, nil
}

// buildImpersonationIdentity turns an ImpersonationConfig into an identity plus the
// mode to request.
func (c *DebugSessionController) buildImpersonationIdentity(
	impConfig *breakglassv1alpha1.ImpersonationConfig,
) (impersonation.Identity, impersonation.Mode, error) {
	mode := impersonation.Mode(breakglassv1alpha1.InferImpersonationMode(impConfig))

	identity := impersonation.Identity{
		UserName: breakglassv1alpha1.EffectiveImpersonationUserName(impConfig),
	}

	// Only user-info mode may carry uid/groups/extra. Setting them in any other
	// mode breaks the API server's only-username-set precondition and silently
	// disables constrained impersonation — admission rejects that combination, so
	// reaching here with it set means the object predates the validation.
	if mode == impersonation.ModeUserInfo {
		identity.UID = impConfig.UID
		identity.Groups = impConfig.Groups
		identity.Extra = impConfig.Extra
	}

	// associated-node is rejected at admission (see validateImpersonationConstraints),
	// so this is only reachable for an object stored before that validation existed.
	// It fails loudly rather than falling back, because the alternative is impersonating
	// whichever node this controller pod happens to be scheduled on — arbitrary with
	// respect to the spoke, the session and the target workload, and silently
	// unconstrained if it lands on legacy.
	if mode == impersonation.ModeAssociatedNode {
		return identity, mode, fmt.Errorf(
			"mode associated-node is not supported by breakglass: it requires a node-bound "+
				"ServiceAccount token whose %s extra matches the impersonated node, and breakglass "+
				"authorizes human users via OIDC with no node-bound identity. This object predates "+
				"the admission check that now rejects this mode; change it to arbitrary-node, "+
				"serviceaccount or user-info",
			impersonation.NodeNameExtraKey)
	}

	return identity, mode, nil
}

// SAR traffic may go exclusively to other pods. Probe on a local miss, but
// never make an inconclusive diagnostic a prerequisite for deployment.
func (c *DebugSessionController) impersonationCapability(
	ctx context.Context,
	base *rest.Config,
	clusterName string,
	cc *breakglassv1alpha1.ClusterConfig,
) impersonation.Capability {
	cached := breakglass.ProbeCapabilityFor(clusterName, cc)
	if cached.Support != impersonation.SupportUnknown || c.ccProvider == nil ||
		cc.Spec.ConstrainedImpersonation.EffectiveProbeMode() == breakglassv1alpha1.ImpersonationModeLegacy {
		return cached
	}
	clients, err := c.ccProvider.WebhookClientsForConfig(clusterName, base)
	if err != nil {
		return impersonation.Capability{}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	capability, err := breakglass.ResolveProbeCapability(probeCtx, clients, clusterName, cc)
	if err != nil {
		return impersonation.Capability{}
	}
	return capability
}

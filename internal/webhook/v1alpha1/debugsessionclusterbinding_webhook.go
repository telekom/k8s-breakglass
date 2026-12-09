// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// SetupDebugSessionClusterBindingWebhookWithManager registers the DebugSessionClusterBinding validating webhook with the manager.
func SetupDebugSessionClusterBindingWebhookWithManager(mgr ctrl.Manager) error {
	InitWebhookClient(mgr.GetClient(), mgr.GetCache())
	InitWebhookReader(mgr.GetAPIReader())
	return ctrl.NewWebhookManagedBy(mgr, &breakglassv1alpha1.DebugSessionClusterBinding{}).
		WithValidator(&DebugSessionClusterBindingCustomValidator{}).
		Complete()
}

//+kubebuilder:webhook:path=/validate-breakglass-t-caas-telekom-com-v1alpha1-debugsessionclusterbinding,mutating=false,failurePolicy=fail,sideEffects=None,groups=breakglass.t-caas.telekom.com,resources=debugsessionclusterbindings,verbs=create;update,versions=v1alpha1,name=debugsessionclusterbinding.validation.breakglass.t-caas.telekom.com,admissionReviewVersions={v1,v1beta1}

// DebugSessionClusterBindingCustomValidator validates DebugSessionClusterBinding resources on admission.
type DebugSessionClusterBindingCustomValidator struct{}

var _ admission.Validator[*breakglassv1alpha1.DebugSessionClusterBinding] = &DebugSessionClusterBindingCustomValidator{}

// ValidateCreate implements webhook.CustomValidator for creation.
func (b *DebugSessionClusterBindingCustomValidator) ValidateCreate(ctx context.Context, obj *breakglassv1alpha1.DebugSessionClusterBinding) (admission.Warnings, error) {
	result := breakglassv1alpha1.ValidateDebugSessionClusterBinding(obj)

	// Check for name collisions with other bindings
	if result.IsValid() {
		collisions, err := CheckNameCollisions(ctx, obj)
		if err != nil {
			// Log error but don't fail validation - collision check is best-effort
			// The controller will detect and report collisions in status
		} else if len(collisions) > 0 {
			for _, c := range collisions {
				result.Errors = append(result.Errors, field.Invalid(
					field.NewPath("spec"),
					obj.Spec.DisplayName,
					"name collision: template '"+c.TemplateName+"' on cluster '"+c.ClusterName+
						"' would produce the same effective name '"+c.EffectiveName+
						"' as binding '"+c.CollidingBinding+"'",
				))
			}
		}

		// Structural validation of impersonation config
		if impErr := breakglassv1alpha1.ValidateImpersonationRef(obj.Spec.Impersonation); impErr != nil {
			result.Errors = append(result.Errors, impErr)
		}
	}

	if result.IsValid() {
		return result.Warnings, nil
	}
	return result.Warnings, apierrors.NewInvalid(
		schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSessionClusterBinding"},
		obj.Name,
		result.Errors,
	)
}

// ValidateUpdate implements webhook.CustomValidator for updates.
func (b *DebugSessionClusterBindingCustomValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *breakglassv1alpha1.DebugSessionClusterBinding) (admission.Warnings, error) {
	result := breakglassv1alpha1.ValidateDebugSessionClusterBinding(newObj)

	// Check for name collisions with other bindings
	if result.IsValid() {
		collisions, err := CheckNameCollisions(ctx, newObj)
		if err != nil {
			// Log error but don't fail validation - collision check is best-effort
			// The controller will detect and report collisions in status
		} else if len(collisions) > 0 {
			for _, c := range collisions {
				result.Errors = append(result.Errors, field.Invalid(
					field.NewPath("spec"),
					newObj.Spec.DisplayName,
					"name collision: template '"+c.TemplateName+"' on cluster '"+c.ClusterName+
						"' would produce the same effective name '"+c.EffectiveName+
						"' as binding '"+c.CollidingBinding+"'",
				))
			}
		}

		// Structural validation of impersonation config
		if impErr := breakglassv1alpha1.ValidateImpersonationRef(newObj.Spec.Impersonation); impErr != nil {
			result.Errors = append(result.Errors, impErr)
		}
	}

	if result.IsValid() {
		return result.Warnings, nil
	}
	return result.Warnings, apierrors.NewInvalid(
		schema.GroupKind{Group: "breakglass.t-caas.telekom.com", Kind: "DebugSessionClusterBinding"},
		newObj.Name,
		result.Errors,
	)
}

// ValidateDelete implements webhook.CustomValidator for deletion.
func (b *DebugSessionClusterBindingCustomValidator) ValidateDelete(ctx context.Context, obj *breakglassv1alpha1.DebugSessionClusterBinding) (admission.Warnings, error) {
	return nil, nil
}

// CheckNameCollisions checks for name collisions between this binding and other bindings.
// A collision occurs when the same template+cluster produces the same effective display name.
// Returns a list of collisions found.
func CheckNameCollisions(ctx context.Context, binding *breakglassv1alpha1.DebugSessionClusterBinding) ([]breakglassv1alpha1.NameCollision, error) {
	bindingReader := GetWebhookReader()
	if bindingReader == nil {
		// No reader available - skip collision check
		return nil, nil
	}

	// Bindings must be read live so admission does not miss freshly created
	// bindings before the informer cache observes them.
	bindingList := &breakglassv1alpha1.DebugSessionClusterBindingList{}
	if err := bindingReader.List(ctx, bindingList); err != nil {
		return nil, err
	}

	// Templates change less frequently, so prefer the cached webhook client to
	// avoid an additional live API request on every admission. Fall back to the
	// binding reader when no cached client is configured.
	var templateReader client.Reader = GetWebhookClient()
	if templateReader == nil {
		templateReader = bindingReader
	}
	templateList := &breakglassv1alpha1.DebugSessionTemplateList{}
	if err := templateReader.List(ctx, templateList); err != nil {
		return nil, err
	}

	// Build template name -> display name map
	templateDisplayNames := make(map[string]string)
	for _, t := range templateList.Items {
		displayName := t.Spec.DisplayName
		if displayName == "" {
			displayName = t.Name
		}
		templateDisplayNames[t.Name] = displayName
	}

	var clusters []breakglassv1alpha1.ClusterConfig
	if bindingUsesClusterSelector(binding) || bindingsUseClusterSelector(bindingList.Items) {
		clusterList := &breakglassv1alpha1.ClusterConfigList{}
		if err := bindingReader.List(ctx, clusterList); err != nil {
			return nil, err
		}
		clusters = clusterList.Items
	}

	// Get the template names this binding references
	thisTemplateNames := getBindingTemplateNames(binding, templateList.Items)
	thisClusterNames := getBindingClusterNames(binding, clusters)

	var collisions []breakglassv1alpha1.NameCollision

	for _, other := range bindingList.Items {
		// Skip self
		if other.Name == binding.Name && other.Namespace == binding.Namespace {
			continue
		}

		// Skip disabled bindings
		if other.Spec.Disabled {
			continue
		}

		otherTemplateNames := getBindingTemplateNames(&other, templateList.Items)
		otherClusterNames := getBindingClusterNames(&other, clusters)

		// Check for overlapping template+cluster combinations
		for _, thisTemplate := range thisTemplateNames {
			for _, otherTemplate := range otherTemplateNames {
				if thisTemplate != otherTemplate {
					continue
				}

				// Same template - check for cluster overlap
				for _, thisCluster := range thisClusterNames {
					for _, otherCluster := range otherClusterNames {
						if thisCluster != otherCluster {
							continue
						}

						// Same template+cluster - check effective name
						templateDisplayName := templateDisplayNames[thisTemplate]
						thisEffectiveName := breakglassv1alpha1.GetEffectiveDisplayName(binding, templateDisplayName, thisTemplate)
						otherEffectiveName := breakglassv1alpha1.GetEffectiveDisplayName(&other, templateDisplayName, otherTemplate)

						if thisEffectiveName == otherEffectiveName {
							collisions = append(collisions, breakglassv1alpha1.NameCollision{
								TemplateName:              thisTemplate,
								ClusterName:               thisCluster,
								EffectiveName:             thisEffectiveName,
								CollidingBinding:          other.Name,
								CollidingBindingNamespace: other.Namespace,
							})
						}
					}
				}
			}
		}
	}

	return collisions, nil
}

// getBindingTemplateNames returns the template names referenced by a binding.
func getBindingTemplateNames(binding *breakglassv1alpha1.DebugSessionClusterBinding, templates []breakglassv1alpha1.DebugSessionTemplate) []string {
	if binding.Spec.TemplateRef != nil {
		return []string{binding.Spec.TemplateRef.Name}
	}

	if binding.Spec.TemplateSelector == nil {
		return nil
	}

	// Match templates by selector
	selector, err := metav1.LabelSelectorAsSelector(binding.Spec.TemplateSelector)
	if err != nil {
		return nil
	}

	var names []string
	for _, t := range templates {
		// Convert labels to Set for matching
		labelset := labels.Set(t.Labels)
		if selector.Matches(labelset) {
			names = append(names, t.Name)
		}
	}

	return names
}

func bindingUsesClusterSelector(binding *breakglassv1alpha1.DebugSessionClusterBinding) bool {
	if binding == nil || binding.Spec.ClusterSelector == nil {
		return false
	}
	selector, err := metav1.LabelSelectorAsSelector(binding.Spec.ClusterSelector)
	return err == nil && !selector.Empty()
}

func bindingsUseClusterSelector(bindings []breakglassv1alpha1.DebugSessionClusterBinding) bool {
	for i := range bindings {
		if bindingUsesClusterSelector(&bindings[i]) {
			return true
		}
	}
	return false
}

// getBindingClusterNames returns the effective cluster names referenced by a binding.
func getBindingClusterNames(binding *breakglassv1alpha1.DebugSessionClusterBinding, clusters []breakglassv1alpha1.ClusterConfig) []string {
	if binding == nil {
		return nil
	}

	seen := make(map[string]struct{})
	names := make([]string, 0, len(binding.Spec.Clusters))
	for _, clusterName := range binding.Spec.Clusters {
		if clusterName == "" {
			continue
		}
		if _, ok := seen[clusterName]; ok {
			continue
		}
		seen[clusterName] = struct{}{}
		names = append(names, clusterName)
	}

	if binding.Spec.ClusterSelector == nil {
		return names
	}

	selector, err := metav1.LabelSelectorAsSelector(binding.Spec.ClusterSelector)
	if err != nil || selector.Empty() {
		return names
	}

	for _, cluster := range clusters {
		if !selector.Matches(labels.Set(cluster.Labels)) {
			continue
		}
		if _, ok := seen[cluster.Name]; ok {
			continue
		}
		seen[cluster.Name] = struct{}{}
		names = append(names, cluster.Name)
	}

	return names
}

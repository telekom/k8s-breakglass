// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	apiservervalidation "k8s.io/apiserver/pkg/apis/apiserver/validation"
	authenticationcel "k8s.io/apiserver/pkg/authentication/cel"
)

// validateKubernetesIdentity validates the policy and issuer settings with
// the compiler and validation rules kube-apiserver uses for structured
// authentication. The issuer, audiences and discovery URL are supplied by the
// caller.
func validateKubernetesIdentity(c *breakglassv1alpha1.KubernetesIdentityConfig, issuer string, audiences []string, discoveryURL string) field.ErrorList {
	if c == nil {
		return nil
	}
	authenticator, err := c.ToJWTAuthenticator(issuer, audiences)
	if err != nil {
		return field.ErrorList{field.Invalid(field.NewPath(""), nil, err.Error())}
	}
	authenticator.Issuer.DiscoveryURL = discoveryURL
	_, errs := apiservervalidation.CompileAndValidateJWTAuthenticator(authenticationcel.NewDefaultCompiler(), authenticator, nil)
	return errs
}

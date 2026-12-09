// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"strings"
	"testing"

	apiserver "k8s.io/apiserver/pkg/apis/apiserver"
	apiserverv1 "k8s.io/apiserver/pkg/apis/apiserver/v1"
)

func TestKubernetesIdentityConfigToJWTAuthenticator(t *testing.T) {
	prefix := "tdi_security_oidc:"
	config := &KubernetesIdentityConfig{
		ClaimMappings: apiserverv1.ClaimMappings{
			Username: apiserverv1.PrefixedClaimOrExpression{Claim: "preferred_username", Prefix: &prefix},
			Groups:   apiserverv1.PrefixedClaimOrExpression{Claim: "groups", Prefix: &prefix},
		},
		ClaimValidationRules: []apiserverv1.ClaimValidationRule{{Claim: "tenant", RequiredValue: "security"}},
		UserValidationRules:  []apiserverv1.UserValidationRule{{Expression: "user.username.startsWith('tdi_security_oidc:')"}},
	}

	got, err := config.ToJWTAuthenticator("https://issuer.example", []string{"cluster", "breakglass"})
	if err != nil {
		t.Fatalf("ToJWTAuthenticator() error = %v", err)
	}
	if got.Issuer.URL != "https://issuer.example" || len(got.Issuer.Audiences) != 2 {
		t.Fatalf("issuer conversion = %#v", got.Issuer)
	}
	if got.Issuer.AudienceMatchPolicy != apiserver.AudienceMatchPolicyMatchAny {
		t.Fatalf("audience match policy = %q", got.Issuer.AudienceMatchPolicy)
	}
	if got.ClaimMappings.Username.Claim != "preferred_username" || got.ClaimMappings.Username.Prefix == nil || *got.ClaimMappings.Username.Prefix != prefix {
		t.Fatalf("username mapping conversion = %#v", got.ClaimMappings.Username)
	}
}

func TestNilKubernetesIdentityConfigCannotConvert(t *testing.T) {
	var config *KubernetesIdentityConfig
	if _, err := config.ToJWTAuthenticator("https://issuer.example", []string{"audience"}); err == nil || !strings.Contains(err.Error(), "nil") {
		t.Fatalf("ToJWTAuthenticator() error = %v, want nil configuration error", err)
	}
}

func TestKubernetesIdentityConfigDeepCopyDoesNotAlias(t *testing.T) {
	prefix := "tdi:"
	original := &KubernetesIdentityConfig{
		ClaimMappings: apiserverv1.ClaimMappings{
			Username: apiserverv1.PrefixedClaimOrExpression{Claim: "sub", Prefix: &prefix},
		},
		ClaimValidationRules: []apiserverv1.ClaimValidationRule{{Claim: "tenant", RequiredValue: "security"}},
	}
	cloned := original.DeepCopy()
	*cloned.ClaimMappings.Username.Prefix = "copy:"
	cloned.ClaimValidationRules[0].Claim = "other"
	if *original.ClaimMappings.Username.Prefix != "tdi:" || original.ClaimValidationRules[0].Claim != "tenant" {
		t.Fatalf("DeepCopy() aliases mutable nested fields: original=%#v copy=%#v", original, cloned)
	}
}

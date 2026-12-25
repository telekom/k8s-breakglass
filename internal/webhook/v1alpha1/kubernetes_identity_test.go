// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"strings"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apiserverv1 "k8s.io/apiserver/pkg/apis/apiserver/v1"
)

func TestKubernetesIdentityConfigUsesUpstreamValidation(t *testing.T) {
	config := &breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
		Username: apiserverv1.PrefixedClaimOrExpression{Expression: "claims.missing +"},
	}}
	if errs := validateKubernetesIdentity(config, "https://issuer.example", []string{"audience"}, ""); len(errs) == 0 {
		t.Fatal("Validate() accepted malformed CEL")
	}
}

func TestKubernetesIdentityConfigValidationMatrix(t *testing.T) {
	tests := []struct {
		name      string
		config    breakglassv1alpha1.KubernetesIdentityConfig
		wantValid bool
		wantError string
	}{
		{
			name: "arbitrary claim name",
			config: breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
				Username: apiserverv1.PrefixedClaimOrExpression{Claim: "urn:example:principal", Prefix: stringPtr("")},
			}},
			wantValid: true,
		},
		{
			name: "claim requires prefix field",
			config: breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
				Username: apiserverv1.PrefixedClaimOrExpression{Claim: "preferred_username"},
			}},
			wantValid: false,
			wantError: "prefix",
		},
		{
			name: "explicit empty prefix",
			config: breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
				Username: apiserverv1.PrefixedClaimOrExpression{Claim: "preferred_username", Prefix: stringPtr("")},
			}},
			wantValid: true,
		},
		{
			name: "literal hyphen prefix",
			config: breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
				Username: apiserverv1.PrefixedClaimOrExpression{Claim: "preferred_username", Prefix: stringPtr("-")},
			}},
			wantValid: true,
		},
		{
			name: "expression cannot set prefix",
			config: breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
				Username: apiserverv1.PrefixedClaimOrExpression{Expression: "claims.preferred_username", Prefix: stringPtr("")},
			}},
			wantValid: false,
			wantError: "prefix",
		},
		{
			name: "claim and expression are exclusive",
			config: breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
				Username: apiserverv1.PrefixedClaimOrExpression{Claim: "sub", Expression: "claims.sub", Prefix: stringPtr("")},
			}},
			wantValid: false,
			wantError: "claim",
		},
		{
			name: "duplicate claim validation rules",
			config: breakglassv1alpha1.KubernetesIdentityConfig{
				ClaimMappings:        apiserverv1.ClaimMappings{Username: apiserverv1.PrefixedClaimOrExpression{Claim: "sub", Prefix: stringPtr("")}},
				ClaimValidationRules: []apiserverv1.ClaimValidationRule{{Claim: "tenant"}, {Claim: "tenant"}},
			},
			wantValid: false,
			wantError: "duplicate",
		},
		{
			name: "empty user validation expression",
			config: breakglassv1alpha1.KubernetesIdentityConfig{
				ClaimMappings:       apiserverv1.ClaimMappings{Username: apiserverv1.PrefixedClaimOrExpression{Claim: "sub", Prefix: stringPtr("")}},
				UserValidationRules: []apiserverv1.UserValidationRule{{}},
			},
			wantValid: false,
			wantError: "expression",
		},
		{
			name: "invalid extra key",
			config: breakglassv1alpha1.KubernetesIdentityConfig{
				ClaimMappings: apiserverv1.ClaimMappings{
					Username: apiserverv1.PrefixedClaimOrExpression{Claim: "sub", Prefix: stringPtr("")},
					Extra:    []apiserverv1.ExtraMapping{{Key: "not-namespaced", ValueExpression: "claims.team"}},
				},
			},
			wantValid: false,
			wantError: "key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateKubernetesIdentity(&tt.config, "https://issuer.example", []string{"audience"}, "")
			if got := len(errs) == 0; got != tt.wantValid {
				t.Fatalf("Validate() valid=%v, want %v; errors=%v", got, tt.wantValid, errs)
			}
			if tt.wantError != "" {
				var text string
				for _, err := range errs {
					text += err.Error() + "\n"
				}
				if !strings.Contains(strings.ToLower(text), strings.ToLower(tt.wantError)) {
					t.Fatalf("Validate() errors %q do not contain %q", text, tt.wantError)
				}
			}
		})
	}
}

func TestIdentityProviderOIDCOptionsValidation(t *testing.T) {
	tests := []struct {
		name      string
		mutate    func(*breakglassv1alpha1.IdentityProvider)
		wantValid bool
		wantError string
	}{
		{
			name: "additional audiences and signing algorithms",
			mutate: func(idp *breakglassv1alpha1.IdentityProvider) {
				idp.Spec.OIDC.Audiences = []string{"secondary-audience"}
				idp.Spec.OIDC.SupportedSigningAlgs = []string{"RS256", "ES256"}
			},
			wantValid: true,
		},
		{
			name: "empty additional audience",
			mutate: func(idp *breakglassv1alpha1.IdentityProvider) {
				idp.Spec.OIDC.Audiences = []string{""}
			},
			wantError: "spec.oidc.audiences[0]",
		},
		{
			name: "duplicate expected audience",
			mutate: func(idp *breakglassv1alpha1.IdentityProvider) {
				idp.Spec.OIDC.Audiences = []string{idp.Spec.OIDC.ExpectedAudience}
			},
			wantError: "spec.oidc.audiences[0]",
		},
		{
			name: "empty signing algorithm",
			mutate: func(idp *breakglassv1alpha1.IdentityProvider) {
				idp.Spec.OIDC.SupportedSigningAlgs = []string{""}
			},
			wantError: "spec.oidc.supportedSigningAlgs[0]",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := testKubernetesIdentityIDP()
			tt.mutate(idp)
			result := ValidateIdentityProvider(idp)
			if got := result.IsValid(); got != tt.wantValid {
				t.Fatalf("ValidateIdentityProvider() valid=%v, want %v: %s", got, tt.wantValid, result.ErrorMessage())
			}
			if tt.wantError != "" && !strings.Contains(result.ErrorMessage(), tt.wantError) {
				t.Fatalf("ValidateIdentityProvider() error %q does not contain %q", result.ErrorMessage(), tt.wantError)
			}
		})
	}
}

func TestStructuredKubernetesIdentityCannotMixShorthand(t *testing.T) {
	idp := testKubernetesIdentityIDP()
	idp.Spec.UserIdentifierClaim = breakglassv1alpha1.UserIdentifierClaimType("employee_id")
	idp.Spec.KubernetesIdentity = &breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
		Username: apiserverv1.PrefixedClaimOrExpression{Claim: "employee_id", Prefix: stringPtr("")},
	}}
	if result := ValidateIdentityProvider(idp); result.IsValid() || !strings.Contains(result.ErrorMessage(), "userIdentifierClaim") {
		t.Fatalf("ValidateIdentityProvider() conflict result = %s", result.ErrorMessage())
	}

	cc := testKubernetesIdentityClusterConfig()
	cc.Spec.UserIdentifierPrefix = stringPtr("prefix:")
	cc.Spec.KubernetesIdentity = &breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
		Username: apiserverv1.PrefixedClaimOrExpression{Claim: "sub", Prefix: stringPtr("")},
	}}
	if result := ValidateClusterConfig(cc); result.IsValid() || !strings.Contains(result.ErrorMessage(), "userIdentifierPrefix") {
		t.Fatalf("ValidateClusterConfig() conflict result = %s", result.ErrorMessage())
	}
}

func TestLegacyIdentityMappingRemainsValid(t *testing.T) {
	idp := testKubernetesIdentityIDP()
	idp.Spec.UserIdentifierClaim = breakglassv1alpha1.UserIdentifierClaimType("preferred username")
	idp.Spec.UserIdentifierPrefix = "-"
	if result := ValidateIdentityProvider(idp); !result.IsValid() {
		t.Fatalf("ValidateIdentityProvider() rejected legacy mapping: %s", result.ErrorMessage())
	}

	cluster := testKubernetesIdentityClusterConfig()
	cluster.Spec.UserIdentifierClaim = breakglassv1alpha1.UserIdentifierClaimType("upn")
	if result := ValidateClusterConfig(cluster); !result.IsValid() {
		t.Fatalf("ValidateClusterConfig() rejected legacy mapping: %s", result.ErrorMessage())
	}
}

func TestIdentityProviderStructuredDiscoveryUsesKubernetesValidation(t *testing.T) {
	tests := []struct {
		name         string
		discoveryURL string
		structured   bool
		wantRejected bool
	}{
		{name: "structured query", discoveryURL: "https://issuer.example/.well-known/openid-configuration?x=1", structured: true, wantRejected: true},
		{name: "structured fragment", discoveryURL: "https://issuer.example/.well-known/openid-configuration#fragment", structured: true, wantRejected: true},
		{name: "structured same as issuer", discoveryURL: "https://issuer.example", structured: true, wantRejected: true},
		{name: "structured valid", discoveryURL: "https://discovery.example/.well-known/openid-configuration", structured: true, wantRejected: false},
		{name: "shorthand query", discoveryURL: "https://issuer.example/.well-known/openid-configuration?x=1", wantRejected: true},
		{name: "shorthand fragment", discoveryURL: "https://issuer.example/.well-known/openid-configuration#fragment", wantRejected: true},
		{name: "shorthand same as issuer", discoveryURL: "https://issuer.example", wantRejected: true},
		{name: "shorthand valid", discoveryURL: "https://discovery.example/.well-known/openid-configuration", wantRejected: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := testKubernetesIdentityIDP()
			idp.Spec.Issuer = "https://issuer.example"
			idp.Spec.OIDC.DiscoveryURL = tt.discoveryURL
			if tt.structured {
				idp.Spec.KubernetesIdentity = &breakglassv1alpha1.KubernetesIdentityConfig{ClaimMappings: apiserverv1.ClaimMappings{
					Username: apiserverv1.PrefixedClaimOrExpression{Claim: "sub", Prefix: stringPtr("")},
				}}
			}
			gotRejected := !ValidateIdentityProvider(idp).IsValid()
			if gotRejected != tt.wantRejected {
				t.Fatalf("ValidateIdentityProvider() rejected=%v, want %v", gotRejected, tt.wantRejected)
			}
		})
	}
}

func TestIdentityProviderAcceptsURLAudience(t *testing.T) {
	idp := testKubernetesIdentityIDP()
	idp.Spec.OIDC.ExpectedAudience = "https://audience.example/cluster?resource=api"
	if result := ValidateIdentityProvider(idp); !result.IsValid() {
		t.Fatalf("ValidateIdentityProvider() rejected URL audience: %s", result.ErrorMessage())
	}
}

func stringPtr(value string) *string { return &value }

func testKubernetesIdentityIDP() *breakglassv1alpha1.IdentityProvider {
	return &breakglassv1alpha1.IdentityProvider{Spec: breakglassv1alpha1.IdentityProviderSpec{OIDC: breakglassv1alpha1.OIDCConfig{
		Authority:        "https://auth.example.com",
		ClientID:         "breakglass-client",
		ExpectedAudience: "breakglass-client",
	}}}
}

func testKubernetesIdentityClusterConfig() *breakglassv1alpha1.ClusterConfig {
	return &breakglassv1alpha1.ClusterConfig{Spec: breakglassv1alpha1.ClusterConfigSpec{KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
		Name: "test-secret", Namespace: "test-ns",
	}}}
}

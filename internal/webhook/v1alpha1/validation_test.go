// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"testing"

	"github.com/stretchr/testify/assert"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestValidateIdentityProvider(t *testing.T) {
	validIDP := func() *breakglassv1alpha1.IdentityProvider {
		return &breakglassv1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-idp",
				Namespace: "test-ns",
			},
			Spec: breakglassv1alpha1.IdentityProviderSpec{
				OIDC: breakglassv1alpha1.OIDCConfig{
					Authority:        "https://auth.example.com",
					ClientID:         "breakglass-client",
					ExpectedAudience: "breakglass-client",
				},
			},
		}
	}

	t.Run("nil identityProvider", func(t *testing.T) {
		result := ValidateIdentityProvider(nil)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "cannot be nil")
	})

	t.Run("valid identityProvider", func(t *testing.T) {
		result := ValidateIdentityProvider(validIDP())
		assert.True(t, result.IsValid())
	})

	t.Run("missing OIDC authority", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.OIDC.Authority = ""
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "authority")
	})

	t.Run("missing OIDC clientID", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.OIDC.ClientID = ""
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "clientID")
	})

	t.Run("missing OIDC expectedAudience", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.OIDC.ExpectedAudience = ""
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "expectedAudience")
	})

	t.Run("invalid OIDC authority URL", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.OIDC.Authority = "not-a-url"
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "authority")
	})

	t.Run("HTTP OIDC authority", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.OIDC.Authority = "http://auth.example.com"
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "https")
	})

	t.Run("OIDC insecureSkipVerify is forbidden", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.OIDC.InsecureSkipVerify = true
		idp.Spec.OIDC.CertificateAuthority = "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----"
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "insecureSkipVerify")
		assert.Contains(t, result.ErrorMessage(), "certificateAuthority")
	})

	t.Run("valid with optional issuer", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.Issuer = "https://issuer.example.com"
		result := ValidateIdentityProvider(idp)
		assert.True(t, result.IsValid())
	})

	t.Run("invalid issuer URL", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.Issuer = "not-a-url"
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "issuer")
	})

	t.Run("keycloak provider missing config", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.GroupSyncProvider = breakglassv1alpha1.GroupSyncProviderKeycloak
		idp.Spec.Keycloak = nil
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "keycloak")
	})

	t.Run("keycloak provider missing baseURL", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.GroupSyncProvider = breakglassv1alpha1.GroupSyncProviderKeycloak
		idp.Spec.Keycloak = &breakglassv1alpha1.KeycloakGroupSync{
			Realm:    "test-realm",
			ClientID: "test-client",
		}
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "baseURL")
	})

	t.Run("keycloak provider missing realm", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.GroupSyncProvider = breakglassv1alpha1.GroupSyncProviderKeycloak
		idp.Spec.Keycloak = &breakglassv1alpha1.KeycloakGroupSync{
			BaseURL:  "https://keycloak.example.com",
			ClientID: "test-client",
		}
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "realm")
	})

	t.Run("keycloak provider missing clientID", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.GroupSyncProvider = breakglassv1alpha1.GroupSyncProviderKeycloak
		idp.Spec.Keycloak = &breakglassv1alpha1.KeycloakGroupSync{
			BaseURL: "https://keycloak.example.com",
			Realm:   "test-realm",
		}
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "clientID")
	})

	t.Run("valid keycloak provider", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.GroupSyncProvider = breakglassv1alpha1.GroupSyncProviderKeycloak
		idp.Spec.Keycloak = &breakglassv1alpha1.KeycloakGroupSync{
			BaseURL:  "https://keycloak.example.com",
			Realm:    "test-realm",
			ClientID: "test-client",
			ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
				Name:      "keycloak-secret",
				Namespace: "test-ns",
			},
		}
		result := ValidateIdentityProvider(idp)
		assert.True(t, result.IsValid())
	})

	t.Run("Keycloak insecureSkipVerify is forbidden", func(t *testing.T) {
		idp := validIDP()
		idp.Spec.GroupSyncProvider = breakglassv1alpha1.GroupSyncProviderKeycloak
		idp.Spec.Keycloak = &breakglassv1alpha1.KeycloakGroupSync{
			BaseURL:  "https://keycloak.example.com",
			Realm:    "test-realm",
			ClientID: "test-client",
			ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
				Name:      "keycloak-secret",
				Namespace: "test-ns",
			},
			InsecureSkipVerify:   true,
			CertificateAuthority: "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----",
		}
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "insecureSkipVerify")
		assert.Contains(t, result.ErrorMessage(), "certificateAuthority")
	})
}

func TestValidateClusterConfig(t *testing.T) {
	validCC := func() *breakglassv1alpha1.ClusterConfig {
		return &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-cluster",
				Namespace: "test-ns",
			},
			Spec: breakglassv1alpha1.ClusterConfigSpec{
				KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{
					Name:      "test-secret",
					Namespace: "test-ns",
				},
			},
		}
	}

	t.Run("nil clusterConfig", func(t *testing.T) {
		result := ValidateClusterConfig(nil)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "cannot be nil")
	})

	t.Run("valid clusterConfig", func(t *testing.T) {
		result := ValidateClusterConfig(validCC())
		assert.True(t, result.IsValid())
	})

	t.Run("kubeconfigSecretRef without name", func(t *testing.T) {
		cc := validCC()
		cc.Spec.KubeconfigSecretRef = &breakglassv1alpha1.SecretKeyReference{
			Namespace: "default",
		}
		result := ValidateClusterConfig(cc)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "name")
	})

	t.Run("kubeconfigSecretRef without namespace", func(t *testing.T) {
		cc := validCC()
		cc.Spec.KubeconfigSecretRef = &breakglassv1alpha1.SecretKeyReference{
			Name: "my-secret",
		}
		result := ValidateClusterConfig(cc)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "namespace")
	})

	t.Run("invalid qps", func(t *testing.T) {
		cc := validCC()
		qps := int32(0)
		cc.Spec.QPS = &qps
		result := ValidateClusterConfig(cc)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "qps")
	})

	t.Run("invalid burst", func(t *testing.T) {
		cc := validCC()
		burst := int32(0)
		cc.Spec.Burst = &burst
		result := ValidateClusterConfig(cc)
		assert.False(t, result.IsValid())
		assert.Contains(t, result.ErrorMessage(), "burst")
	})

	t.Run("valid with identityProviderRefs", func(t *testing.T) {
		cc := validCC()
		cc.Spec.IdentityProviderRefs = []string{"idp-1", "idp-2"}
		result := ValidateClusterConfig(cc)
		assert.True(t, result.IsValid())
	})
}

func TestValidateIdentityProvider_MalformedResources(t *testing.T) {
	t.Run("IDP with zero-value spec", func(t *testing.T) {
		idp := &breakglassv1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "malformed",
				Namespace: "test",
			},
			Spec: breakglassv1alpha1.IdentityProviderSpec{},
		}
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		// Should report errors for authority and clientID
		assert.GreaterOrEqual(t, len(result.Errors), 2)
	})

	t.Run("IDP with malformed URL", func(t *testing.T) {
		idp := &breakglassv1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "malformed",
				Namespace: "test",
			},
			Spec: breakglassv1alpha1.IdentityProviderSpec{
				OIDC: breakglassv1alpha1.OIDCConfig{
					Authority:        "://not-a-valid-url",
					ClientID:         "client",
					ExpectedAudience: "client",
				},
			},
		}
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
	})

	t.Run("IDP with empty keycloak config when keycloak provider", func(t *testing.T) {
		idp := &breakglassv1alpha1.IdentityProvider{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "malformed",
				Namespace: "test",
			},
			Spec: breakglassv1alpha1.IdentityProviderSpec{
				OIDC: breakglassv1alpha1.OIDCConfig{
					Authority:        "https://auth.example.com",
					ClientID:         "client",
					ExpectedAudience: "client",
				},
				GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
				Keycloak:          &breakglassv1alpha1.KeycloakGroupSync{}, // Empty config
			},
		}
		result := ValidateIdentityProvider(idp)
		assert.False(t, result.IsValid())
		// Should have errors for all keycloak fields
		assert.GreaterOrEqual(t, len(result.Errors), 3)
	})
}

func TestValidateClusterConfig_MalformedResources(t *testing.T) {
	t.Run("ClusterConfig with zero-value spec", func(t *testing.T) {
		cc := &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "malformed",
				Namespace: "test",
			},
			Spec: breakglassv1alpha1.ClusterConfigSpec{},
		}
		result := ValidateClusterConfig(cc)
		assert.False(t, result.IsValid())
	})

	t.Run("ClusterConfig with empty kubeconfigSecretRef", func(t *testing.T) {
		cc := &breakglassv1alpha1.ClusterConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "malformed",
				Namespace: "test",
			},
			Spec: breakglassv1alpha1.ClusterConfigSpec{
				KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{}, // Empty - missing Name and Namespace
			},
		}
		result := ValidateClusterConfig(cc)
		assert.False(t, result.IsValid())
	})
}

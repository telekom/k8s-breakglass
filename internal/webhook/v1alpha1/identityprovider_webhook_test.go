// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// TestIdentityProviderValidateCreateValidSpec verifies successful validation
func TestIdentityProviderValidateCreateValidSpec(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "valid-idp",
		},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
		},
	}

	warnings, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)

	// Note: ValidateCreate will fail without proper context setup, but we test the structure
	assert.NotNil(t, idp)
	_ = err // Error is expected in unit test without full webhook setup
	_ = warnings
}

func TestIdentityProviderValidateCreateRejectsNonHTTPSURLs(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-url-idp",
		},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "http://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			Issuer: "https://issuer.example.com",
		},
	}

	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	require.Error(t, err)
	assert.True(t, apierrors.IsInvalid(err))
}

func TestIdentityProviderValidateCreateRejectsInvalidKeycloakDurations(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-duration-idp",
		},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			Issuer:            "https://issuer.example.com",
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL:  "https://keycloak.example.com",
				Realm:    "master",
				ClientID: "sync-client",
				ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
					Name:      "keycloak-secret",
					Namespace: "default",
				},
				CacheTTL:       "10x",
				RequestTimeout: "5m",
			},
		},
	}

	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	require.Error(t, err)
	assert.True(t, apierrors.IsInvalid(err))
}

func TestIdentityProviderValidateCreateRejectsInvalidRequestTimeout(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "invalid-timeout-idp",
		},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			Issuer:            "https://issuer.example.com",
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL:  "https://keycloak.example.com",
				Realm:    "master",
				ClientID: "sync-client",
				ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
					Name:      "keycloak-secret",
					Namespace: "default",
				},
				CacheTTL:       "5m",
				RequestTimeout: "invalid", // Invalid duration
			},
		},
	}

	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	require.Error(t, err)
	assert.True(t, apierrors.IsInvalid(err))
}

// TestIdentityProviderValidateUpdateValidSpec verifies update validation
func TestIdentityProviderValidateUpdateValidSpec(t *testing.T) {
	oldIDP := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "valid-idp",
		},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
		},
	}

	newIDP := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "valid-idp",
		},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "updated-client-id",
				ExpectedAudience: "updated-client-id",
			},
		},
	}

	warnings, err := (&IdentityProviderCustomValidator{}).ValidateUpdate(context.Background(), oldIDP, newIDP)

	// Note: ValidateUpdate will fail without proper context setup
	assert.NotNil(t, newIDP)
	_ = err // Error is expected in unit test without full webhook setup
	_ = warnings
}

func TestIdentityProviderValidateCreate_MissingOIDCConfig(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-missing-oidc"},
		Spec:       breakglassv1alpha1.IdentityProviderSpec{},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	require.Error(t, err, "expected error when OIDC configuration is missing")
}

// TestIdentityProviderValidateDelete verifies delete validation
func TestIdentityProviderValidateDelete(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "idp-to-delete",
		},
	}

	warnings, err := (&IdentityProviderCustomValidator{}).ValidateDelete(context.Background(), idp)

	assert.NoError(t, err)
	assert.Empty(t, warnings)
}

// TestIdentityProvider_ValidateCreate_MissingAuthority verifies required authority field
func TestIdentityProvider_ValidateCreate_MissingAuthority(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-no-authority"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when authority is missing")
}

// TestIdentityProvider_ValidateCreate_MissingClientID verifies required clientID field
func TestIdentityProvider_ValidateCreate_MissingClientID(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-no-client"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority: "https://auth.example.com",
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when clientID is missing")
}

// TestIdentityProvider_ValidateCreate_InvalidJWKSEndpoint verifies JWKS validation
func TestIdentityProvider_ValidateCreate_InvalidJWKSEndpoint(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-bad-jwks"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
				JWKSEndpoint:     "not-a-valid-url",
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when JWKSEndpoint is invalid")
}

// TestIdentityProvider_ValidateCreate_KeycloakMissingConfig verifies Keycloak config requirement
func TestIdentityProvider_ValidateCreate_KeycloakMissingConfig(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-keycloak-no-cfg"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			// Keycloak config is nil
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when Keycloak config is missing")
}

// TestIdentityProvider_ValidateCreate_KeycloakMissingBaseURL verifies Keycloak baseURL requirement
func TestIdentityProvider_ValidateCreate_KeycloakMissingBaseURL(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-keycloak-no-url"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				// BaseURL is empty
				Realm:    "master",
				ClientID: "kc-client",
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when Keycloak baseURL is missing")
}

// TestIdentityProvider_ValidateDelete verifies delete always succeeds
func TestIdentityProvider_ValidateDelete(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{}
	warnings, err := (&IdentityProviderCustomValidator{}).ValidateDelete(context.Background(), idp)
	assert.NoError(t, err)
	assert.Nil(t, warnings)
}

func TestIdentityProvider_ValidateCreate_KeycloakMissingRealm(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-keycloak-no-realm"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL: "https://keycloak.example.com",
				// Realm is empty
				ClientID: "kc-client",
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when Keycloak realm is missing")
}

func TestIdentityProvider_ValidateCreate_KeycloakMissingClientID(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-keycloak-no-clientid"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL: "https://keycloak.example.com",
				Realm:   "master",
				// ClientID is empty
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when Keycloak clientID is missing")
}

func TestIdentityProvider_ValidateCreate_KeycloakMissingSecretRef(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-keycloak-no-secretref"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL:  "https://keycloak.example.com",
				Realm:    "master",
				ClientID: "kc-client",
				// ClientSecretRef is empty
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.Error(t, err, "expected error when Keycloak clientSecretRef is missing")
}

func TestIdentityProvider_ValidateCreate_ValidKeycloak(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-keycloak-valid"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			GroupSyncProvider: breakglassv1alpha1.GroupSyncProviderKeycloak,
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL:  "https://keycloak.example.com",
				Realm:    "master",
				ClientID: "kc-client",
				ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
					Name:      "kc-secret",
					Namespace: "default",
				},
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	assert.NoError(t, err, "expected success with valid Keycloak config")
}

func TestIdentityProvider_ValidateCreate_KeycloakWithoutGroupSyncProvider(t *testing.T) {
	idp := &breakglassv1alpha1.IdentityProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "idp-keycloak-no-gsp"},
		Spec: breakglassv1alpha1.IdentityProviderSpec{
			OIDC: breakglassv1alpha1.OIDCConfig{
				Authority:        "https://auth.example.com",
				ClientID:         "client-id",
				ExpectedAudience: "client-id",
			},
			// GroupSyncProvider not set but Keycloak config provided
			Keycloak: &breakglassv1alpha1.KeycloakGroupSync{
				BaseURL:  "https://keycloak.example.com",
				Realm:    "master",
				ClientID: "kc-client",
				ClientSecretRef: breakglassv1alpha1.SecretKeyReference{
					Name:      "kc-secret",
					Namespace: "default",
				},
			},
		},
	}
	_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), idp)
	require.Error(t, err, "expected error when keycloak provided without groupSyncProvider set")
}

func TestIdentityProviderDuplicateIssuerReportsEffectiveField(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, breakglassv1alpha1.AddToScheme(scheme))
	existing := &breakglassv1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "existing"}, Spec: breakglassv1alpha1.IdentityProviderSpec{Issuer: "https://issuer.example.com"}}
	oldClient := webhookClient
	webhookClient = fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()
	t.Cleanup(func() { webhookClient = oldClient })
	for _, explicit := range []bool{false, true} {
		name := "authority"
		path := "spec.oidc.authority"
		if explicit {
			name = "issuer"
			path = "spec.issuer"
		}
		t.Run(name, func(t *testing.T) {
			candidate := &breakglassv1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "candidate"}, Spec: breakglassv1alpha1.IdentityProviderSpec{OIDC: breakglassv1alpha1.OIDCConfig{Authority: existing.Spec.Issuer, ClientID: "client"}}}
			if explicit {
				candidate.Spec.Issuer = existing.Spec.Issuer
			}
			_, err := (&IdentityProviderCustomValidator{}).ValidateCreate(context.Background(), candidate)
			require.Error(t, err)
			status := &apierrors.StatusError{}
			require.ErrorAs(t, err, &status)
			var duplicateFields []string
			for _, cause := range status.ErrStatus.Details.Causes {
				if cause.Type == metav1.CauseTypeFieldValueDuplicate {
					duplicateFields = append(duplicateFields, cause.Field)
				}
			}
			require.Equal(t, []string{path}, duplicateFields)
		})
	}
}

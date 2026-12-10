package v1alpha1

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestClusterConfigSetAndGetCondition(t *testing.T) {
	cc := &ClusterConfig{}
	cond := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue}
	cc.SetCondition(cond)
	if got := cc.GetCondition("Ready"); got == nil || got.Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready condition to be stored, got %#v", got)
	}
	cc.SetCondition(metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse})
	if got := cc.GetCondition("Ready"); got == nil || got.Status != metav1.ConditionFalse {
		t.Fatalf("expected Ready condition to be updated, got %#v", got)
	}
}

func TestClusterConfigGetConditionMissing(t *testing.T) {
	cc := &ClusterConfig{}
	if cc.GetCondition("does-not-exist") != nil {
		t.Fatal("expected missing condition to return nil")
	}
}

func TestClusterConfig_GetUserIdentifierClaim(t *testing.T) {
	// TestClusterConfig_GetUserIdentifierClaim
	//
	// Purpose:
	//   Verifies that GetUserIdentifierClaim returns the configured claim type.
	//   When not specified, it returns empty string (callers should fallback to global config).
	//
	// Reasoning:
	//   The userIdentifierClaim field determines which OIDC claim the spoke cluster
	//   uses for its username in SAR requests. The hub must store the matching
	//   identifier in sessions to enable authorization matching.
	//   Empty return indicates caller should use global config fallback.
	//

	tests := []struct {
		name          string
		claimType     UserIdentifierClaimType
		expectedClaim UserIdentifierClaimType
	}{
		{
			name:          "Email claim returns email",
			claimType:     UserIdentifierClaimEmail,
			expectedClaim: UserIdentifierClaimEmail,
		},
		{
			name:          "PreferredUsername claim returns preferred_username",
			claimType:     UserIdentifierClaimPreferredUsername,
			expectedClaim: UserIdentifierClaimPreferredUsername,
		},
		{
			name:          "Sub claim returns sub",
			claimType:     UserIdentifierClaimSub,
			expectedClaim: UserIdentifierClaimSub,
		},
		{
			name:          "Empty claim returns empty (fallback to global config)",
			claimType:     "",
			expectedClaim: "",
		},
		{
			name:          "Unset claim returns empty (fallback to global config)",
			claimType:     UserIdentifierClaimType(""),
			expectedClaim: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cc := &ClusterConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "test-cc"},
				Spec: ClusterConfigSpec{
					KubeconfigSecretRef: &SecretKeyReference{Name: "k", Namespace: "ns"},
					UserIdentifierClaim: tt.claimType,
				},
			}

			result := cc.GetUserIdentifierClaim()
			if result != tt.expectedClaim {
				t.Errorf("expected %s, got %s", tt.expectedClaim, result)
			}
		})
	}
}

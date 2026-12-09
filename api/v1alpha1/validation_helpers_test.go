/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

func TestEffectiveMaxValidForDurationUsesDefaultString(t *testing.T) {
	expectedDefault, err := ParseDuration(defaultBreakglassMaxValidFor)
	assert.NoError(t, err)

	duration, label := effectiveMaxValidForDuration("", 0)
	assert.Equal(t, expectedDefault, duration)
	assert.Equal(t, "default "+defaultBreakglassMaxValidFor, label)

	explicitDuration := 30 * time.Minute
	duration, label = effectiveMaxValidForDuration("30m", explicitDuration)
	assert.Equal(t, explicitDuration, duration)
	assert.Equal(t, "30m", label)
}

func TestDefaultBreakglassMaxValidForMatchesKubebuilderMarkers(t *testing.T) {
	defaultMarker := fmt.Sprintf("// +default=%q", defaultBreakglassMaxValidFor)

	for _, file := range []string{"breakglass_escalation_types.go", "breakglass_session_types.go"} {
		t.Run(file, func(t *testing.T) {
			content, err := os.ReadFile(file)
			if !assert.NoError(t, err) {
				return
			}
			assert.Contains(t, string(content), defaultMarker)
		})
	}
}

// TestBreakglassSessionAuthorizationFields tests that BreakglassSession
// properly tracks IDP authorization fields
func TestBreakglassSessionAuthorizationFields(t *testing.T) {
	session := &BreakglassSession{
		Spec: BreakglassSessionSpec{
			Cluster:                "prod-cluster",
			User:                   "alice@example.com",
			GrantedGroup:           "cluster-admin",
			IdentityProviderName:   "corporate-idp",
			IdentityProviderIssuer: "https://auth.corp.com",
		},
	}

	// Verify IDP authorization fields are stored
	assert.Equal(t, "corporate-idp", session.Spec.IdentityProviderName)
	assert.Equal(t, "https://auth.corp.com", session.Spec.IdentityProviderIssuer)
}

func TestAuthorizationBackwardCompatibility(t *testing.T) {
	// Test that sessions without IDP tracking fields still work
	session := &BreakglassSession{
		Spec: BreakglassSessionSpec{
			Cluster:      "test-cluster",
			User:         "user@example.com",
			GrantedGroup: "developers",
			// IdentityProviderName and IdentityProviderIssuer are not set
		},
	}

	// Should have default values
	assert.Empty(t, session.Spec.IdentityProviderName, "IDP name should be empty in backward compat mode")
	assert.Empty(t, session.Spec.IdentityProviderIssuer, "IDP issuer should be empty in backward compat mode")
}

// TestBreakglassEscalationAuthorizationConfiguration tests that escalations
// can be configured for IDP authorization
func TestBreakglassEscalationAuthorizationConfiguration(t *testing.T) {
	escalation := &BreakglassEscalation{
		Spec: BreakglassEscalationSpec{
			EscalatedGroup: "cluster-admin",
			Allowed: BreakglassEscalationAllowed{
				Clusters: []string{"prod-cluster"},
			},
			AllowedIdentityProviders: []string{"corporate-idp", "partner-idp"},
		},
	}

	// Verify escalation can store allowed IDPs
	assert.Equal(t, []string{"corporate-idp", "partner-idp"}, escalation.Spec.AllowedIdentityProviders)
	assert.Len(t, escalation.Spec.AllowedIdentityProviders, 2, "Should store multiple allowed IDPs")
}

// TestBreakglassEscalationNoIDPRestrictions tests that empty AllowedIdentityProviders
// means all IDPs are allowed (backward compatibility)
func TestBreakglassEscalationNoIDPRestrictions(t *testing.T) {
	escalation := &BreakglassEscalation{
		Spec: BreakglassEscalationSpec{
			EscalatedGroup: "developers",
			Allowed: BreakglassEscalationAllowed{
				Clusters: []string{"dev-cluster"},
			},
			AllowedIdentityProviders: []string{}, // Empty = all allowed
		},
	}

	// Empty list means no restrictions (backward compatible)
	assert.Empty(t, escalation.Spec.AllowedIdentityProviders)
	assert.Len(t, escalation.Spec.AllowedIdentityProviders, 0)
}

// TestValidateDurationFormat tests duration validation
func TestValidateDurationFormat_NilPath(t *testing.T) {
	// Should return nil for nil path
	errs := validateDurationFormat("1h", nil)
	assert.Nil(t, errs)
}

func TestValidateDurationFormat_EmptyDuration(t *testing.T) {
	fieldPath := field.NewPath("spec").Child("duration")
	// Should return nil for empty duration
	errs := validateDurationFormat("", fieldPath)
	assert.Nil(t, errs)
}

func TestValidateDurationFormat_Valid(t *testing.T) {
	fieldPath := field.NewPath("spec").Child("duration")
	testCases := []string{"1h", "30m", "2h30m", "1s", "100ms", "24h"}
	for _, tc := range testCases {
		errs := validateDurationFormat(tc, fieldPath)
		assert.Nil(t, errs, "should accept valid duration: %s", tc)
	}
}

func TestValidateDurationFormat_Invalid(t *testing.T) {
	fieldPath := field.NewPath("spec").Child("duration")
	testCases := []string{"invalid", "1x", "abc", "1 hour", "1.5h"}
	for _, tc := range testCases {
		errs := validateDurationFormat(tc, fieldPath)
		if tc == "1.5h" {
			// 1.5h is actually valid in Go
			continue
		}
		assert.NotNil(t, errs, "should reject invalid duration: %s", tc)
	}
}

// TestIsValidSpecialCharForID tests special character validation for identifiers
func TestIsValidSpecialCharForID_Valid(t *testing.T) {
	validChars := []rune{'*', '?', '[', ']', '(', ')', '+', '|', '^', '$', '\\'}
	for _, ch := range validChars {
		assert.True(t, isValidSpecialCharForID(ch), "should accept valid special char: %c", ch)
	}
}

func TestIsValidSpecialCharForID_Invalid(t *testing.T) {
	invalidChars := []rune{'@', '#', '%', '&', '!', '~', '`', '{', '}', '<', '>', ',', ';', ':'}
	for _, ch := range invalidChars {
		assert.False(t, isValidSpecialCharForID(ch), "should reject invalid special char: %c", ch)
	}
}

// TestValidateIdentifierFormat tests identifier format validation
func TestValidateIdentifierFormat_Empty(t *testing.T) {
	errs := ValidateIdentifierFormat("", field.NewPath("test"))
	assert.Nil(t, errs)
}

func TestValidateIdentifierFormat_Valid(t *testing.T) {
	validIdentifiers := []string{"cluster-admin", "user@example.com", "group_name", "valid-123"}
	for _, id := range validIdentifiers {
		errs := ValidateIdentifierFormat(id, field.NewPath("test"))
		assert.Nil(t, errs, "should accept valid identifier: %s", id)
	}
}

func TestValidateIdentifierFormat_WithGlobPatterns(t *testing.T) {
	// Glob patterns should be valid in identifiers
	validPatterns := []string{"user-*", "dev-?", "team[0-9]", "admin|power"}
	for _, pattern := range validPatterns {
		errs := ValidateIdentifierFormat(pattern, field.NewPath("test"))
		assert.Nil(t, errs, "should accept glob pattern: %s", pattern)
	}
}

// TestValidateIDPFieldCombinations tests IDP field mutual exclusivity rules
func TestValidateIDPFieldCombinations_AllEmpty(t *testing.T) {
	spec := &BreakglassEscalationSpec{}
	errs := validateIDPFieldCombinations(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "all empty should be valid")
}

func TestValidateIDPFieldCombinations_OldFieldOnly(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		AllowedIdentityProviders: []string{"idp1"},
	}
	errs := validateIDPFieldCombinations(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "old field only should be valid")
}

func TestValidateIDPFieldCombinations_NewFieldsBothSet(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		AllowedIdentityProvidersForRequests:  []string{"idp1"},
		AllowedIdentityProvidersForApprovers: []string{"idp2"},
	}
	errs := validateIDPFieldCombinations(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "both new fields set should be valid")
}

func TestValidateIDPFieldCombinations_MixedOldAndRequestField(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		AllowedIdentityProviders:            []string{"idp1"},
		AllowedIdentityProvidersForRequests: []string{"idp2"},
	}
	errs := validateIDPFieldCombinations(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "mixing old and request field should fail")
}

func TestValidateIDPFieldCombinations_MixedOldAndApproverField(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		AllowedIdentityProviders:             []string{"idp1"},
		AllowedIdentityProvidersForApprovers: []string{"idp2"},
	}
	errs := validateIDPFieldCombinations(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "mixing old and approver field should fail")
}

func TestValidateIDPFieldCombinations_OnlyRequestFieldSet(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		AllowedIdentityProvidersForRequests: []string{"idp1"},
	}
	errs := validateIDPFieldCombinations(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "only request field should fail (approver field required)")
}

func TestValidateIDPFieldCombinations_OnlyApproverFieldSet(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		AllowedIdentityProvidersForApprovers: []string{"idp1"},
	}
	errs := validateIDPFieldCombinations(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "only approver field should fail (request field required)")
}

// TestValidateTimeoutRelationships tests timeout validation
func TestValidateTimeoutRelationships_AllEmpty(t *testing.T) {
	spec := &BreakglassEscalationSpec{}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "all empty should be valid")
}

func TestValidateTimeoutRelationships_ValidTimeouts(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor:     "2h",
		ApprovalTimeout: "30m",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "valid timeouts should pass")
}

func TestValidateTimeoutRelationships_ApprovalTimeoutTooLarge(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor:     "1h",
		ApprovalTimeout: "2h", // larger than maxValidFor
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "approvalTimeout > maxValidFor should fail")
}

func TestValidateTimeoutRelationships_ApprovalTimeoutUsesDefaultMaxValidFor(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		ApprovalTimeout: "30m",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "approvalTimeout <= default maxValidFor should pass")
}

func TestValidateTimeoutRelationships_ApprovalTimeoutExceedsDefaultMaxValidFor(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		ApprovalTimeout: "2h",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "approvalTimeout > default maxValidFor should fail")
	assert.Contains(t, errs.ToAggregate().Error(), "default 1h")
}

func TestValidateTimeoutRelationships_InvalidMaxValidFor(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor: "invalid",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "invalid maxValidFor format should fail")
}

func TestValidateTimeoutRelationships_InvalidApprovalTimeout(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor:     "2h",
		ApprovalTimeout: "invalid",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "invalid approvalTimeout format should fail")
}

func TestValidateTimeoutRelationships_NegativeMaxValidFor(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor: "-1h",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "negative maxValidFor should fail")
}

func TestValidateTimeoutRelationships_ApprovalTimeoutEqualMaxValidFor(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor:     "1h",
		ApprovalTimeout: "1h", // equal to maxValidFor - now allowed
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "approvalTimeout == maxValidFor should pass")
}

func TestValidateTimeoutRelationships_IdleTimeoutValid(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor: "2h",
		IdleTimeout: "30m",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.Nil(t, errs, "valid idleTimeout should pass")
}

func TestValidateTimeoutRelationships_IdleTimeoutBelowMinimum(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		IdleTimeout: "30s",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "sub-minute idleTimeout should fail")
}

func TestValidateTimeoutRelationships_IdleTimeoutExceedsMaxValidFor(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		MaxValidFor: "1h",
		IdleTimeout: "2h",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "idleTimeout > maxValidFor should fail")
}

func TestValidateTimeoutRelationships_IdleTimeoutExceedsDefaultMaxValidFor(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		IdleTimeout: "2h",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "idleTimeout > default maxValidFor should fail")
	assert.Contains(t, errs.ToAggregate().Error(), "default 1h")
}

func TestValidateTimeoutRelationships_IdleTimeoutInvalidFormat(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		IdleTimeout: "garbage",
	}
	errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "invalid idleTimeout format should fail")
}

func TestValidateTimeoutRelationships_RetainForInvalid(t *testing.T) {
	testCases := []string{"garbage", "0s", "-1h"}
	for _, retainFor := range testCases {
		t.Run(retainFor, func(t *testing.T) {
			spec := &BreakglassEscalationSpec{
				RetainFor: retainFor,
			}
			errs := validateTimeoutRelationships(spec, field.NewPath("spec"))
			assert.NotNil(t, errs, "invalid retainFor should fail")
			assert.Contains(t, errs.ToAggregate().Error(), "retainFor")
		})
	}
}

// Test validateBreakglassEscalationAdditionalLists
func TestValidateBreakglassEscalationAdditionalLists_NilSpec(t *testing.T) {
	errs := validateBreakglassEscalationAdditionalLists(nil, field.NewPath("spec"))
	assert.Nil(t, errs, "nil spec should return nil")
}

func TestValidateBreakglassEscalationAdditionalLists_NilPath(t *testing.T) {
	spec := &BreakglassEscalationSpec{}
	errs := validateBreakglassEscalationAdditionalLists(spec, nil)
	assert.Nil(t, errs, "nil path should return nil")
}

func TestValidateBreakglassEscalationAdditionalLists_DenyPolicyRefs(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		DenyPolicyRefs: []string{"policy1", "policy1"}, // duplicate
	}
	errs := validateBreakglassEscalationAdditionalLists(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "duplicate denyPolicyRefs should fail")
}

func TestValidateBreakglassEscalationAdditionalLists_EmptyDenyPolicyRef(t *testing.T) {
	spec := &BreakglassEscalationSpec{
		DenyPolicyRefs: []string{"policy1", ""},
	}
	errs := validateBreakglassEscalationAdditionalLists(spec, field.NewPath("spec"))
	assert.NotNil(t, errs, "empty denyPolicyRef should fail")
}

// Test isValidSpecialCharForID
func TestIsValidSpecialCharForID_All(t *testing.T) {
	tests := []struct {
		char  rune
		valid bool
	}{
		{'*', true},
		{'?', true},
		{'[', true},
		{']', true},
		{'(', true},
		{')', true},
		{'+', true},
		{'|', true},
		{'^', true},
		{'$', true},
		{'\\', true},
		{'a', false},
		{' ', false},
		{'#', false},
	}

	for _, tc := range tests {
		t.Run(string(tc.char), func(t *testing.T) {
			result := isValidSpecialCharForID(tc.char)
			assert.Equal(t, tc.valid, result)
		})
	}
}

// Test isValidDomainChar
func TestIsValidDomainChar(t *testing.T) {
	assert.True(t, isValidDomainChar('a'))
	assert.True(t, isValidDomainChar('Z'))
	assert.True(t, isValidDomainChar('0'))
	assert.True(t, isValidDomainChar('-'))
	assert.True(t, isValidDomainChar('.'))
	assert.False(t, isValidDomainChar(' '))
	assert.False(t, isValidDomainChar('_'))
	assert.False(t, isValidDomainChar('@'))
}

// containsIgnoreCase is a helper for case-insensitive string matching in tests
func containsIgnoreCase(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

// TestWarnNamespaceConstraintIssues_NilConstraints tests nil handling
func TestWarnNamespaceConstraintIssues_NilConstraints(t *testing.T) {
	warnings := warnNamespaceConstraintIssues(nil, "")
	assert.Nil(t, warnings, "nil constraints should return nil warnings")
}

// TestWarnNamespaceConstraintIssues_ValidConfig tests a properly configured constraint
func TestWarnNamespaceConstraintIssues_ValidConfig(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: false,
		DefaultNamespace:   "breakglass-debug",
	}
	warnings := warnNamespaceConstraintIssues(nc, "")
	assert.Empty(t, warnings, "valid config with allowUserNamespace=false and defaultNamespace should have no warnings")
}

// TestWarnNamespaceConstraintIssues_AllowUserNoDefault tests allowUserNamespace=true without defaultNamespace
func TestWarnNamespaceConstraintIssues_AllowUserNoDefault(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: true,
		DefaultNamespace:   "",
	}
	warnings := warnNamespaceConstraintIssues(nc, "")
	assert.NotEmpty(t, warnings, "allowUserNamespace=true without defaultNamespace should warn")
	assert.Contains(t, warnings[0], "allowUserNamespace is true but no defaultNamespace")
}

// TestWarnNamespaceConstraintIssues_DisallowUserNoDefault tests allowUserNamespace=false without defaultNamespace
func TestWarnNamespaceConstraintIssues_DisallowUserNoDefault(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: false,
		DefaultNamespace:   "",
	}
	warnings := warnNamespaceConstraintIssues(nc, "")
	assert.NotEmpty(t, warnings, "allowUserNamespace=false without defaultNamespace should warn")
	assert.Contains(t, warnings[0], "allowUserNamespace is false but no defaultNamespace")
}

// TestWarnNamespaceConstraintIssues_PatternsIgnored tests warning when patterns are set but users can't specify namespaces
func TestWarnNamespaceConstraintIssues_PatternsIgnored(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: false,
		DefaultNamespace:   "breakglass-debug",
		AllowedNamespaces: &NamespaceFilter{
			Patterns: []string{"debug-*", "test-*"},
		},
	}
	warnings := warnNamespaceConstraintIssues(nc, "")
	assert.NotEmpty(t, warnings, "patterns with allowUserNamespace=false should warn")
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "patterns will be ignored") {
			found = true
			break
		}
	}
	assert.True(t, found, "should warn about patterns being ignored")
}

// TestWarnNamespaceConstraintIssues_ConflictingNamespaces tests conflicting targetNamespace and defaultNamespace
func TestWarnNamespaceConstraintIssues_ConflictingNamespaces(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: false,
		DefaultNamespace:   "debug-namespace",
	}
	warnings := warnNamespaceConstraintIssues(nc, "different-namespace")
	assert.NotEmpty(t, warnings, "conflicting targetNamespace and defaultNamespace should warn")
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "different values") {
			found = true
			break
		}
	}
	assert.True(t, found, "should warn about conflicting namespace values")
}

// TestWarnNamespaceConstraintIssues_MatchingNamespaces tests matching targetNamespace and defaultNamespace (no warning)
func TestWarnNamespaceConstraintIssues_MatchingNamespaces(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: false,
		DefaultNamespace:   "debug-namespace",
	}
	warnings := warnNamespaceConstraintIssues(nc, "debug-namespace")
	assert.Empty(t, warnings, "matching targetNamespace and defaultNamespace should not warn")
}

// TestWarnNamespaceConstraintIssues_MultipleWarnings tests multiple warnings can be returned
func TestWarnNamespaceConstraintIssues_MultipleWarnings(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: false,
		DefaultNamespace:   "", // Missing default (warning 1)
		AllowedNamespaces: &NamespaceFilter{
			Patterns: []string{"debug-*"}, // Patterns ignored (warning 2)
		},
	}
	warnings := warnNamespaceConstraintIssues(nc, "")
	assert.GreaterOrEqual(t, len(warnings), 2, "should return multiple warnings when multiple issues exist")
}

// TestWarnNamespaceConstraintIssues_AllowUserWithDefault tests no warning for proper config
func TestWarnNamespaceConstraintIssues_AllowUserWithDefault(t *testing.T) {
	nc := &NamespaceConstraints{
		AllowUserNamespace: true,
		DefaultNamespace:   "breakglass-debug",
		AllowedNamespaces: &NamespaceFilter{
			Patterns: []string{"debug-*", "test-*"},
		},
	}
	warnings := warnNamespaceConstraintIssues(nc, "")
	assert.Empty(t, warnings, "properly configured allowUserNamespace=true with patterns and default should have no warnings")
}

// TestParseDuration_Empty tests parsing empty string
func TestParseDuration_Empty(t *testing.T) {
	d, err := ParseDuration("")
	assert.NoError(t, err)
	assert.Equal(t, time.Duration(0), d)
}

// TestParseDuration_StandardDurations tests standard Go duration formats
func TestParseDuration_StandardDurations(t *testing.T) {
	tests := []struct {
		input    string
		expected time.Duration
	}{
		{"2h", 2 * time.Hour},
		{"30m", 30 * time.Minute},
		{"1h30m", 90 * time.Minute},
		{"2h30m", 150 * time.Minute},
		{"1.5h", 90 * time.Minute},
		{"0.5m", 30 * time.Second},
		{"10s", 10 * time.Second},
		{"500ms", 500 * time.Millisecond},
		{"1h15m30s", time.Hour + 15*time.Minute + 30*time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			d, err := ParseDuration(tt.input)
			assert.NoError(t, err)
			assert.Equal(t, tt.expected, d)
		})
	}
}

// TestParseDuration_DayDurations tests day-based duration formats
func TestParseDuration_DayDurations(t *testing.T) {
	tests := []struct {
		input    string
		expected time.Duration
	}{
		{"1d", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"1w", 7 * 24 * time.Hour},
		{"1y", 365 * 24 * time.Hour},
		{"30d", 30 * 24 * time.Hour},
		{"90d", 90 * 24 * time.Hour},
		{"365d", 365 * 24 * time.Hour},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			d, err := ParseDuration(tt.input)
			assert.NoError(t, err)
			assert.Equal(t, tt.expected, d)
		})
	}
}

// TestParseDuration_MixedDayHours tests combined day+hour formats
func TestParseDuration_MixedDayHours(t *testing.T) {
	tests := []struct {
		input    string
		expected time.Duration
	}{
		{"1d12h", 36 * time.Hour},
		{"2d6h", 54 * time.Hour},
		{"1w2d3h", 219 * time.Hour},
		{"1d1h", 25 * time.Hour},
		{"1d1.5h", 25*time.Hour + 30*time.Minute},
		{"7d12h30m", 7*24*time.Hour + 12*time.Hour + 30*time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			d, err := ParseDuration(tt.input)
			assert.NoError(t, err)
			assert.Equal(t, tt.expected, d)
		})
	}
}

// TestParseDuration_InvalidFormats tests invalid duration formats
func TestParseDuration_InvalidFormats(t *testing.T) {
	tests := []struct {
		input string
		desc  string
	}{
		{"abc", "non-numeric"},
		{"1x", "unknown unit"},
		{"1d1x", "invalid unit after days"},
		{"1y1d", "exceeds max days via mixed extended units"},
		{"53w", "exceeds max days via week units"},
		{"-1w", "negative week duration"},
		{"-1y", "negative year duration"},
		{"-1h", "negative standard duration"},
		{"+1w", "explicitly signed week duration"},
		{"+1h", "explicitly signed standard duration"},
		{"1d-25h", "negative mixed remainder"},
		{fmt.Sprintf("%dd", maxDurationDays+1), "exceeds max days"},
		{"999999999d", "exceeds max days (large value)"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			_, err := ParseDuration(tt.input)
			assert.Error(t, err)
		})
	}
}

// TestParseResourceQuantity tests the parseResourceQuantity function
func TestParseResourceQuantity(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
		errMsg  string
	}{
		{"empty string", "", false, ""},
		{"simple integer", "100", false, ""},
		{"milli units", "100m", false, ""},
		{"kilobytes", "100k", false, ""},
		{"megabytes", "100M", false, ""},
		{"gigabytes", "100G", false, ""},
		{"terabytes", "100T", false, ""},
		{"petabytes", "100P", false, ""},
		{"exabytes", "100E", false, ""},
		{"kibibytes", "100Ki", false, ""},
		{"mebibytes", "100Mi", false, ""},
		{"gibibytes", "100Gi", false, ""},
		{"tebibytes", "100Ti", false, ""},
		{"pebibytes", "100Pi", false, ""},
		{"exbibytes", "100Ei", false, ""},
		{"float value", "1.5", false, ""},
		{"float with unit", "1.5Gi", false, ""},
		{"empty numeric value", "Ki", true, "empty numeric value"},
		{"invalid numeric", "abcMi", true, "invalid numeric value"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseResourceQuantity(tt.input)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestValidateAuxiliaryResources tests the validateAuxiliaryResources function
func TestValidateAuxiliaryResources(t *testing.T) {
	fieldPath := field.NewPath("spec").Child("auxiliaryResources")

	t.Run("empty resources", func(t *testing.T) {
		errs := validateAuxiliaryResources(nil, fieldPath)
		assert.Empty(t, errs)

		errs = validateAuxiliaryResources([]AuxiliaryResource{}, fieldPath)
		assert.Empty(t, errs)
	})

	t.Run("valid resource", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:     "test-resource",
				Category: "network-policy",
				Template: runtime.RawExtension{Raw: []byte(`{"kind":"ConfigMap"}`)},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Empty(t, errs)
	})

	t.Run("missing name", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:     "",
				Template: runtime.RawExtension{Raw: []byte(`{"kind":"ConfigMap"}`)},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "name is required")
	})

	t.Run("missing template", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:     "test",
				Template: runtime.RawExtension{},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "either template or templateString is required")
	})

	t.Run("templateString is valid alternative to template", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:           "test",
				TemplateString: "kind: ConfigMap\nmetadata:\n  name: {{ .session.name }}",
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 0, "templateString should be valid without template")
	})

	t.Run("template and templateString are mutually exclusive", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:           "test",
				Template:       runtime.RawExtension{Raw: []byte(`{"kind":"ConfigMap"}`)},
				TemplateString: "kind: ConfigMap",
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "mutually exclusive")
	})

	t.Run("duplicate names", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:     "test",
				Template: runtime.RawExtension{Raw: []byte(`{}`)},
			},
			{
				Name:     "test",
				Template: runtime.RawExtension{Raw: []byte(`{}`)},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "Duplicate")
	})

	t.Run("category too long", func(t *testing.T) {
		longCategory := strings.Repeat("a", 64)
		res := []AuxiliaryResource{
			{
				Name:     "test",
				Category: longCategory,
				Template: runtime.RawExtension{Raw: []byte(`{}`)},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "Too long")
	})

	t.Run("invalid category format uppercase", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:     "test",
				Category: "NetworkPolicy",
				Template: runtime.RawExtension{Raw: []byte(`{}`)},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "lowercase alphanumeric")
	})

	t.Run("invalid category format underscore", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:     "test",
				Category: "network_policy",
				Template: runtime.RawExtension{Raw: []byte(`{}`)},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Len(t, errs, 1)
		assert.Contains(t, errs[0].Error(), "lowercase alphanumeric")
	})

	t.Run("valid category with hyphen", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:     "test",
				Category: "network-policy",
				Template: runtime.RawExtension{Raw: []byte(`{}`)},
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Empty(t, errs)
	})
}

// ============================================================================
// Edge Case and Failure Tests - Explicit Invalid Input Testing
// ============================================================================

func TestParseDuration_EdgeCases(t *testing.T) {
	// Guard: constant value documented in CHANGELOG and duration field docs
	assert.Equal(t, 365, maxDurationDays, "maxDurationDays must be 365; update docs/breakglass-session.md and docs/breakglass-escalation.md if changed")

	// Verify boundary behavior: exactly maxDurationDays succeeds, maxDurationDays+1 fails
	maxDaysStr := fmt.Sprintf("%dd", maxDurationDays)
	overMaxStr := fmt.Sprintf("%dd", maxDurationDays+1)

	_, err := ParseDuration(maxDaysStr)
	assert.NoError(t, err, "duration of exactly maxDurationDays should be valid")

	_, err = ParseDuration(overMaxStr)
	assert.Error(t, err, "duration exceeding maxDurationDays should fail")

	tests := []struct {
		name        string
		input       string
		wantErr     bool
		wantSeconds float64
	}{
		{"empty string returns zero", "", false, 0},
		{"simple days", "1d", false, 86400},
		{"days with hours", "1d12h", false, 129600},
		{"large days value", "365d", false, 31536000},
		{"days exceed maximum", overMaxStr, true, 0},
		{"zero days", "0d", false, 0},
		{"negative hours are rejected", "-1h", true, 0},
		{"invalid unit", "1x", true, 0},
		{"text only", "invalid", true, 0},
		{"spaces not allowed", "1 h", true, 0},
		{"negative days", "-1d", true, 0},
		{"negative weeks", "-1w", true, 0},
		{"negative years", "-1y", true, 0},
		{"mixed days and negative hours", "1d-1h", true, 0},
		{"mixed weeks and negative hours", "1w-1h", true, 0},
		{"mixed years and negative minutes", "1y-1m", true, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := ParseDuration(tt.input)
			if tt.wantErr {
				assert.Error(t, err, "expected error for input: %s", tt.input)
			} else {
				assert.NoError(t, err, "unexpected error for input: %s", tt.input)
				assert.Equal(t, tt.wantSeconds, result.Seconds())
			}
		})
	}
}

func TestParseDuration_RejectsOverflowingRemainder(t *testing.T) {
	_, err := ParseDuration("1d2562047h")
	assert.Error(t, err)
}

func TestValidateStringListNoDuplicates_EdgeCases(t *testing.T) {
	fieldPath := field.NewPath("spec").Child("list")

	tests := []struct {
		name    string
		list    []string
		wantErr bool
	}{
		{"nil list", nil, false},
		{"empty list", []string{}, false},
		{"single item", []string{"item"}, false},
		{"no duplicates", []string{"a", "b", "c"}, false},
		{"duplicate at start", []string{"a", "a", "b"}, true},
		{"duplicate at end", []string{"a", "b", "b"}, true},
		{"duplicate in middle", []string{"a", "b", "b", "c"}, true},
		{"case sensitive duplicates", []string{"Item", "item"}, false}, // Not duplicates
		{"multiple different duplicates", []string{"a", "b", "a", "b"}, true},
		{"empty strings are valid", []string{"", "", ""}, true}, // Empty strings are duplicates
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := ValidateStringListNoDuplicates(tt.list, fieldPath)
			if tt.wantErr {
				assert.NotEmpty(t, errs, "expected error for list: %v", tt.list)
			} else {
				assert.Empty(t, errs, "unexpected error for list: %v", tt.list)
			}
		})
	}
}

func TestValidateStringListEntriesNotEmpty_EdgeCases(t *testing.T) {
	fieldPath := field.NewPath("spec").Child("list")

	tests := []struct {
		name    string
		list    []string
		wantErr bool
	}{
		{"nil list", nil, false},
		{"empty list", []string{}, false},
		{"valid entries", []string{"a", "b"}, false},
		{"empty entry at start", []string{"", "a"}, true},
		{"empty entry at end", []string{"a", ""}, true},
		{"all empty entries", []string{"", "", ""}, true},
		{"whitespace only is empty", []string{"   "}, true}, // TrimSpace makes it empty
		{"mixed valid and empty", []string{"a", "", "b"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateStringListEntriesNotEmpty(tt.list, fieldPath)
			if tt.wantErr {
				assert.NotEmpty(t, errs, "expected error for list: %v", tt.list)
			} else {
				assert.Empty(t, errs, "unexpected error for list: %v", tt.list)
			}
		})
	}
}

func TestValidateResourceQuantity_EdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid cpu millicores", "100m", false},
		{"valid memory bytes", "1Gi", false},
		{"valid memory megabytes", "512Mi", false},
		{"zero value", "0", false},
		{"negative value valid", "-100m", false}, // ParseFloat accepts negatives
		{"invalid format", "abc", true},
		{"empty string valid", "", false}, // Returns 0, nil for empty
		{"very large value", "999999999Gi", false},
		{"decimal value", "1.5", false},
		{"invalid suffix", "100x", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseResourceQuantity(tt.input)
			if tt.wantErr {
				assert.Error(t, err, "expected error for input: %s", tt.input)
			} else {
				assert.NoError(t, err, "unexpected error for input: %s", tt.input)
			}
		})
	}
}

func TestValidateIdentifierFormat_EdgeCases(t *testing.T) {
	fieldPath := field.NewPath("spec").Child("name")

	tests := []struct {
		name    string
		id      string
		wantErr bool
	}{
		{"valid simple name", "my-name", false},
		{"valid with numbers", "name123", false},
		{"starts with number valid", "123name", false},     // Numbers allowed
		{"special chars invalid", "name#$%", true},         // # $ % not allowed
		{"empty string returns no error", "", false},       // Empty is allowed (no validation)
		{"too long name", string(make([]byte, 300)), true}, // Over 253 chars
		{"uppercase valid", "MyName", false},               // Uppercase allowed
		{"underscore valid", "my_name", false},             // Underscore allowed
		{"dot valid", "my.name", false},
		{"leading dash valid", "-name", false},      // Dash allowed anywhere
		{"trailing dash valid", "name-", false},     // Dash allowed anywhere
		{"at sign valid", "user@domain.com", false}, // @ allowed for emails
		{"colon valid", "group:name", false},        // Colon allowed
		{"slash valid", "path/to/resource", false},  // Slash allowed
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := ValidateIdentifierFormat(tt.id, fieldPath)
			if tt.wantErr {
				assert.NotEmpty(t, errs, "expected error for id: %s", tt.id)
			} else {
				assert.Empty(t, errs, "unexpected error for id: %s", tt.id)
			}
		})
	}
}

func TestValidateGoTemplateSyntax(t *testing.T) {
	tests := []struct {
		name     string
		template string
		wantErr  bool
	}{
		{
			name:     "empty template is valid",
			template: "",
			wantErr:  false,
		},
		{
			name:     "simple text is valid",
			template: "hello world",
			wantErr:  false,
		},
		{
			name:     "valid template with variable",
			template: "name: {{ .Name | yamlQuote }}",
			wantErr:  false,
		},
		{
			name:     "valid template with sprig function",
			template: "{{ .Name | default \"unknown\" | yamlQuote }}",
			wantErr:  false,
		},
		{
			name:     "valid template with yamlQuote",
			template: "name: {{ .Name | yamlQuote }}",
			wantErr:  false,
		},
		{
			name:     "valid conditional",
			template: "{{- if .Enabled }}enabled{{- end }}",
			wantErr:  false,
		},
		{
			name:     "valid range",
			template: "{{ range .Items }}\n- {{ . | yamlQuote }}\n{{ end }}",
			wantErr:  false,
		},
		{
			name:     "invalid template - unclosed brace",
			template: "{{ .Name",
			wantErr:  true,
		},
		{
			name:     "invalid template - unknown function",
			template: "{{ unknownFunc .Name }}",
			wantErr:  true,
		},
		{
			name:     "invalid template - bad syntax",
			template: "{{ if }}",
			wantErr:  true,
		},
		{
			name:     "invalid template - mismatched end",
			template: "{{ end }}",
			wantErr:  true,
		},
		{
			name:     "complex valid template",
			template: "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .session.name }}\n  labels:\n    {{- range $k, $v := .labels }}\n    {{ $k | yamlQuote }}: {{ $v | yamlQuote }}\n    {{- end }}",
			wantErr:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateGoTemplateSyntax(tt.template)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestValidateAuxiliaryResources_InvalidTemplateSyntax(t *testing.T) {
	fieldPath := field.NewPath("spec", "auxiliaryResources")

	t.Run("invalid templateString syntax", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:           "test",
				TemplateString: "{{ .Name", // unclosed brace
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.NotEmpty(t, errs)
		found := false
		for _, e := range errs {
			if strings.Contains(e.Error(), "invalid Go template syntax") {
				found = true
				break
			}
		}
		assert.True(t, found, "expected error about invalid Go template syntax")
	})

	t.Run("valid templateString syntax", func(t *testing.T) {
		res := []AuxiliaryResource{
			{
				Name:           "test",
				TemplateString: "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .session.name }}",
			},
		}
		errs := validateAuxiliaryResources(res, fieldPath)
		assert.Empty(t, errs)
	})
}

// =============================================================================
// OIDCFromIdentityProviderConfig — Refresh Token, Token Exchange, Parity Fields
// =============================================================================

// =============================================================================
// OIDCAuthConfig — Refresh Token, Fallback Policy
// =============================================================================

// =============================================================================
// RotatedRefreshTokenKey Validation Tests
// =============================================================================

func TestParseDurationCombinedRepresentableBoundaries(t *testing.T) {
	const maximum = time.Duration(1<<63 - 1)
	for _, tc := range []struct {
		input string
		want  time.Duration
	}{
		{"1d12h", 36 * time.Hour},
		{"1d" + (maximum - 24*time.Hour).String(), maximum},
	} {
		got, err := ParseDuration(tc.input)
		assert.NoError(t, err, tc.input)
		assert.Equal(t, tc.want, got, tc.input)
	}
	_, err := ParseDuration("1d" + (maximum - 24*time.Hour + 1).String())
	assert.Error(t, err)
	_, err = ParseDuration("1d-2562047h")
	assert.Error(t, err)
}

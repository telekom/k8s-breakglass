package v1alpha1

import (
	"fmt"
	"math"
	"math/big"
	"path"
	"regexp"
	"strconv"
	"strings"
	"text/template"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

// extendedDurationTermPattern parses duration terms, including day/week/year
// units that Go's time.ParseDuration does not support.
var extendedDurationTermPattern = regexp.MustCompile(`(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h|d|w|y)`)

// maxDurationDays is the upper bound for day values in ParseDuration to prevent
// integer overflow when converting to time.Duration (int64 nanoseconds).
const maxDurationDays = 365

// defaultBreakglassMaxValidFor mirrors the +default markers on
// BreakglassEscalationSpec.MaxValidFor and BreakglassSessionSpec.MaxValidFor.
// Test coverage pins those markers to this value so admission validation cannot
// drift from Kubernetes defaulting silently.
const defaultBreakglassMaxValidFor = "1h"

// ParseDuration parses a duration string with extended support for day/week/year units.
// Go's time.ParseDuration only supports up to hours (h), but this function
// also accepts days (d), weeks (w), and years (y) where:
//   - 1d = 24h
//   - 1w = 7d
//   - 1y = 365d
//
// Positive d/w/y contribution is bounded to maxDurationDays.
//
// Examples:
//   - "90d" -> 90 days (2160 hours)
//   - "7d" -> 7 days (168 hours)
//   - "1d12h" -> 1 day and 12 hours (36 hours)
//   - "2h30m" -> 2 hours and 30 minutes (standard Go duration)
//
// Returns an error if the duration string is invalid or positive d/w/y units exceed maxDurationDays.
func ParseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	// Durations are used for positive limits and timeouts throughout the API.
	// Reject explicit signs so runtime validation matches the unsigned CRD
	// duration patterns, and mixed expressions cannot bypass validation.
	if strings.ContainsAny(s, "-+") {
		return 0, fmt.Errorf("duration must be unsigned")
	}
	if !strings.ContainsAny(s, "dwy") {
		return time.ParseDuration(s)
	}

	var (
		total             time.Duration
		totalPositiveDays int64
		pos               int
	)
	for pos < len(s) {
		match := extendedDurationTermPattern.FindStringSubmatchIndex(s[pos:])
		if match == nil || match[0] != 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}

		value := s[pos+match[2] : pos+match[3]]
		unit := s[pos+match[4] : pos+match[5]]

		var term time.Duration
		switch unit {
		case "d", "w", "y":
			if strings.Contains(value, ".") {
				return 0, fmt.Errorf("invalid %s value %q", unit, value)
			}
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid %s value %q: %w", unit, value, err)
			}
			multiplier := int64(1)
			switch unit {
			case "w":
				multiplier = 7
			case "y":
				multiplier = 365
			}
			if n > math.MaxInt64/multiplier {
				return 0, fmt.Errorf("duration component %q overflows", s[pos+match[0]:pos+match[1]])
			}
			days := n * multiplier
			if totalPositiveDays > math.MaxInt64-days {
				return 0, fmt.Errorf("duration %q overflows", s)
			}
			totalPositiveDays += days
			if totalPositiveDays > maxDurationDays {
				return 0, fmt.Errorf("day value %d exceeds maximum of %d", totalPositiveDays, maxDurationDays)
			}
			if days > int64(time.Duration(math.MaxInt64)/(24*time.Hour)) {
				return 0, fmt.Errorf("duration component %q overflows", s[pos+match[0]:pos+match[1]])
			}
			term = time.Duration(days) * 24 * time.Hour
		default:
			var err error
			term, err = time.ParseDuration(value + unit)
			if err != nil {
				return 0, err
			}
		}

		if (term > 0 && total > time.Duration(math.MaxInt64)-term) || (term < 0 && total < time.Duration(math.MinInt64)-term) {
			return 0, fmt.Errorf("duration %q overflows", s)
		}

		total += term
		pos += match[1]
	}
	if total < 0 {
		return 0, fmt.Errorf("duration must be positive")
	}
	return total, nil
}

// ValidateIdentityProviderRefsFormat checks that identity provider references
// are neither empty nor duplicated.
func ValidateIdentityProviderRefsFormat(refs []string, path *field.Path) field.ErrorList {
	if len(refs) == 0 || path == nil {
		return nil
	}

	var errs field.ErrorList
	errs = append(errs, ValidateStringListNoDuplicates(refs, path)...)
	for i, ref := range refs {
		if strings.TrimSpace(ref) == "" {
			errs = append(errs, field.Required(path.Index(i), "identity provider reference cannot be empty"))
		}
	}
	return errs
}

// validateIDPFieldCombinations ensures that the new multi-IDP fields are used correctly.
// Rules:
// 1. Cannot mix AllowedIdentityProviders with AllowedIdentityProvidersForRequests (mutually exclusive)
// 2. Cannot mix AllowedIdentityProviders with AllowedIdentityProvidersForApprovers (mutually exclusive)
// 3. If AllowedIdentityProvidersForRequests is set, AllowedIdentityProvidersForApprovers must also be set (or both empty)
func validateIDPFieldCombinations(spec *BreakglassEscalationSpec, specPath *field.Path) field.ErrorList {
	var errs field.ErrorList

	hasOldField := len(spec.AllowedIdentityProviders) > 0
	hasRequestField := len(spec.AllowedIdentityProvidersForRequests) > 0
	hasApproverField := len(spec.AllowedIdentityProvidersForApprovers) > 0

	// Check mutual exclusivity: can't mix old field with new fields
	if hasOldField && hasRequestField {
		errs = append(errs, field.Invalid(
			specPath.Child("allowedIdentityProvidersForRequests"),
			spec.AllowedIdentityProvidersForRequests,
			"cannot use allowedIdentityProvidersForRequests together with allowedIdentityProviders (use one or the other)",
		))
	}

	if hasOldField && hasApproverField {
		errs = append(errs, field.Invalid(
			specPath.Child("allowedIdentityProvidersForApprovers"),
			spec.AllowedIdentityProvidersForApprovers,
			"cannot use allowedIdentityProvidersForApprovers together with allowedIdentityProviders (use one or the other)",
		))
	}

	// Check symmetry: if one of the new fields is set, the other must be set too
	if hasRequestField && !hasApproverField {
		errs = append(errs, field.Required(
			specPath.Child("allowedIdentityProvidersForApprovers"),
			"allowedIdentityProvidersForApprovers must be set when allowedIdentityProvidersForRequests is set (or leave both empty)",
		))
	}

	if hasApproverField && !hasRequestField {
		errs = append(errs, field.Required(
			specPath.Child("allowedIdentityProvidersForRequests"),
			"allowedIdentityProvidersForRequests must be set when allowedIdentityProvidersForApprovers is set (or leave both empty)",
		))
	}

	return errs
}

// validateTimeoutRelationships ensures timeout values use valid durations and relationships:
// - approvalTimeout and idleTimeout must not exceed the effective maxValidFor
// - idleTimeout must be at least one minute
// - maxValidFor, approvalTimeout, retainFor, and idleTimeout must be positive when set
func validateTimeoutRelationships(spec *BreakglassEscalationSpec, specPath *field.Path) field.ErrorList {
	var errs field.ErrorList

	maxValidFor := spec.MaxValidFor
	approvalTimeout := spec.ApprovalTimeout

	// Parse and validate maxValidFor
	maxValidForDuration, maxValidForErr := parsePositiveDurationField(maxValidFor, "maxValidFor", specPath.Child("maxValidFor"))
	if maxValidForErr != nil {
		errs = append(errs, maxValidForErr)
	}
	effectiveMaxValidFor, effectiveMaxValidForLabel := effectiveMaxValidForDuration(maxValidFor, maxValidForDuration)

	// Parse and validate approvalTimeout
	approvalTimeoutDuration, approvalTimeoutErr := parsePositiveDurationField(approvalTimeout, "approvalTimeout", specPath.Child("approvalTimeout"))
	if approvalTimeoutErr != nil {
		errs = append(errs, approvalTimeoutErr)
	} else if approvalTimeout != "" && maxValidForErr == nil && approvalTimeoutDuration > effectiveMaxValidFor {
		errs = append(errs, field.Invalid(
			specPath.Child("approvalTimeout"),
			approvalTimeout,
			fmt.Sprintf("approvalTimeout (%s) must be less than or equal to maxValidFor (%s)", approvalTimeout, effectiveMaxValidForLabel),
		))
	}

	// Parse and validate retainFor
	retainFor := spec.RetainFor
	if _, retainForErr := parsePositiveDurationField(retainFor, "retainFor", specPath.Child("retainFor")); retainForErr != nil {
		errs = append(errs, retainForErr)
	}

	// Parse and validate idleTimeout
	idleTimeout := spec.IdleTimeout
	idleTimeoutDuration, idleTimeoutErr := parsePositiveDurationField(idleTimeout, "idleTimeout", specPath.Child("idleTimeout"))
	if idleTimeoutErr != nil {
		errs = append(errs, idleTimeoutErr)
	} else if idleTimeout != "" {
		if idleTimeoutDuration < time.Minute {
			errs = append(errs, field.Invalid(specPath.Child("idleTimeout"), idleTimeout,
				"idleTimeout must be at least 1m"))
		} else if maxValidForErr == nil && idleTimeoutDuration > effectiveMaxValidFor {
			errs = append(errs, field.Invalid(specPath.Child("idleTimeout"), idleTimeout,
				fmt.Sprintf("idleTimeout (%s) must not exceed maxValidFor (%s)", idleTimeout, effectiveMaxValidForLabel)))
		}
	}

	return errs
}

func parsePositiveDurationField(durationStr string, fieldName string, path *field.Path) (time.Duration, *field.Error) {
	if durationStr == "" {
		return 0, nil
	}

	duration, err := ParseDuration(durationStr)
	if err != nil {
		return 0, field.Invalid(path, durationStr, fmt.Sprintf("invalid duration format: %v", err))
	}

	if duration <= 0 {
		return 0, field.Invalid(path, durationStr, fieldName+" must be positive")
	}

	return duration, nil
}

func effectiveMaxValidForDuration(raw string, parsed time.Duration) (time.Duration, string) {
	if raw != "" {
		return parsed, raw
	}
	defaultDuration, err := ParseDuration(defaultBreakglassMaxValidFor)
	if err != nil {
		// This is a compile-time constant; keep the fallback defensive.
		return time.Hour, "default " + defaultBreakglassMaxValidFor
	}
	return defaultDuration, "default " + defaultBreakglassMaxValidFor
}

func validateClusterGlobPatterns(patterns []string, fieldPath *field.Path) field.ErrorList {
	if len(patterns) == 0 || fieldPath == nil {
		return nil
	}

	var errs field.ErrorList
	for i, pattern := range patterns {
		if pattern == "" {
			continue
		}
		if _, err := path.Match(pattern, ""); err != nil {
			errs = append(errs, field.Invalid(
				fieldPath.Index(i),
				pattern,
				fmt.Sprintf("invalid cluster glob pattern: %v", err),
			))
		}
	}
	return errs
}

// ValidateIdentifierFormat validates that an identifier (like group name, user email, cluster name) follows reasonable patterns
func ValidateIdentifierFormat(value string, fieldPath *field.Path) field.ErrorList {
	if value == "" {
		return nil
	}

	var errs field.ErrorList

	// Check length limits
	if len(value) > 253 {
		errs = append(errs, field.TooLong(fieldPath, value, 253))
	}

	// Check for valid characters (alphanumeric, dots, dashes, underscores, @)
	// Allows email-like formats and standard identifiers
	validChars := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@:/"
	for _, ch := range value {
		found := false
		for _, valid := range validChars {
			if ch == valid {
				found = true
				break
			}
		}
		if !found {
			// Check if it's another allowed special character
			if !isValidSpecialCharForID(ch) {
				errs = append(errs, field.Invalid(fieldPath, value, "contains invalid characters"))
				break
			}
		}
	}

	return errs
}

// isValidSpecialCharForID validates special characters allowed in identifiers
func isValidSpecialCharForID(ch rune) bool {
	validSpecial := []rune{'*', '?', '[', ']', '(', ')', '+', '|', '^', '$', '\\'}
	for _, v := range validSpecial {
		if ch == v {
			return true
		}
	}
	return false
}

// ValidateEmailDomainList validates that email domains are reasonable
func ValidateEmailDomainList(domains []string, fieldPath *field.Path) field.ErrorList {
	if len(domains) == 0 {
		return nil
	}

	var errs field.ErrorList
	seenDomains := make(map[string]bool)

	for i, domain := range domains {
		// Check for duplicates
		if seenDomains[domain] {
			errs = append(errs, field.Duplicate(fieldPath.Index(i), domain))
			continue
		}
		seenDomains[domain] = true

		// Validate domain format
		if len(domain) == 0 || len(domain) > 253 {
			errs = append(errs, field.Invalid(fieldPath.Index(i), domain, "domain must be between 1 and 253 characters"))
			continue
		}

		// Basic domain validation - should have at least one dot
		if !strings.ContainsRune(domain, '.') && domain != "localhost" {
			errs = append(errs, field.Invalid(fieldPath.Index(i), domain, "domain should include a dot (e.g., example.com)"))
		}

		// Check for valid characters in domain
		for _, ch := range domain {
			if !isValidDomainChar(ch) {
				errs = append(errs, field.Invalid(fieldPath.Index(i), domain, "domain contains invalid characters"))
				break
			}
		}
	}

	return errs
}

// isValidDomainChar checks if a character is valid in a domain name
func isValidDomainChar(ch rune) bool {
	return (ch >= 'a' && ch <= 'z') ||
		(ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '.' || ch == '-'
}

// ValidateStringListNoDuplicates validates that a string list has no duplicates
func ValidateStringListNoDuplicates(values []string, fieldPath *field.Path) field.ErrorList {
	if len(values) == 0 {
		return nil
	}

	var errs field.ErrorList
	seen := make(map[string]bool)

	for i, val := range values {
		if seen[val] {
			errs = append(errs, field.Duplicate(fieldPath.Index(i), val))
		}
		seen[val] = true
	}

	return errs
}

// validateStringListEntriesNotEmpty ensures that when a list is provided, none of the entries are empty or only whitespace.
func validateStringListEntriesNotEmpty(values []string, fieldPath *field.Path) field.ErrorList {
	if len(values) == 0 {
		return nil
	}

	var errs field.ErrorList
	for i, val := range values {
		if strings.TrimSpace(val) == "" {
			errs = append(errs, field.Required(fieldPath.Index(i), "value cannot be empty"))
		}
	}

	return errs
}

// validateNonEmptyStringList validates that a list is not empty and contains non-empty strings
func validateNonEmptyStringList(values []string, fieldPath *field.Path, minItems int) field.ErrorList {
	if len(values) < minItems {
		return field.ErrorList{field.Required(fieldPath, fmt.Sprintf("must have at least %d items", minItems))}
	}

	var errs field.ErrorList
	for i, val := range values {
		if val == "" {
			errs = append(errs, field.Required(fieldPath.Index(i), "string cannot be empty"))
		}
	}

	return errs
}

// validateDurationFormat validates that a string is a valid duration format.
// Supports extended duration units including days (e.g., "7d", "90d", "1d12h").
func validateDurationFormat(duration string, fieldPath *field.Path) field.ErrorList {
	if duration == "" || fieldPath == nil {
		return nil
	}

	if _, err := ParseDuration(duration); err != nil {
		return field.ErrorList{field.Invalid(fieldPath, duration, fmt.Sprintf("invalid duration format: %v", err))}
	}

	return nil
}

// validatePositiveDurationFormat validates that a string is a valid positive duration.
func validatePositiveDurationFormat(duration string, fieldPath *field.Path) field.ErrorList {
	if duration == "" || fieldPath == nil {
		return nil
	}

	parsed, err := ParseDuration(duration)
	if err != nil {
		return field.ErrorList{field.Invalid(fieldPath, duration, fmt.Sprintf("invalid duration format: %v", err))}
	}
	if parsed <= 0 {
		return field.ErrorList{field.Invalid(fieldPath, duration, "duration must be positive")}
	}

	return nil
}

// validateSchedulingOptions validates SchedulingOptions configuration.
func validateSchedulingOptions(opts *SchedulingOptions, fieldPath *field.Path) field.ErrorList {
	if opts == nil {
		return nil
	}

	var errs field.ErrorList

	if len(opts.Options) == 0 {
		errs = append(errs, field.Required(fieldPath.Child("options"), "at least one scheduling option is required"))
		return errs
	}

	// Track option names for uniqueness
	seenNames := make(map[string]bool)
	// Track if a default is already set
	defaultCount := 0

	for i, opt := range opts.Options {
		optPath := fieldPath.Child("options").Index(i)
		if opt.SchedulingConstraints != nil {
			errs = append(errs, validateSchedulingConstraints(opt.SchedulingConstraints, optPath.Child("schedulingConstraints"))...)
		}

		// Validate name is set
		if opt.Name == "" {
			errs = append(errs, field.Required(optPath.Child("name"), "option name is required"))
		} else {
			// Check for duplicate names
			if seenNames[opt.Name] {
				errs = append(errs, field.Duplicate(optPath.Child("name"), opt.Name))
			}
			seenNames[opt.Name] = true
		}

		// Validate displayName is set
		if opt.DisplayName == "" {
			errs = append(errs, field.Required(optPath.Child("displayName"), "displayName is required"))
		}

		// Count defaults
		if opt.Default {
			defaultCount++
		}
	}

	// Only one option can be marked as default
	if defaultCount > 1 {
		errs = append(errs, field.Invalid(fieldPath.Child("options"), defaultCount,
			"only one option can be marked as default"))
	}

	return errs
}

func validateSchedulingConstraints(constraints *SchedulingConstraints, path *field.Path) field.ErrorList {
	if constraints == nil {
		return nil
	}
	var errs field.ErrorList
	for i, node := range constraints.DeniedNodes {
		if strings.ContainsAny(node, "*?[") {
			errs = append(errs, field.Invalid(path.Child("deniedNodes").Index(i), node, "glob patterns are unsupported; use an exact node name or deniedNodeLabels"))
		}
	}
	return errs
}

// validateNamespaceConstraints validates the NamespaceConstraints configuration.
func validateNamespaceConstraints(nc *NamespaceConstraints, fieldPath *field.Path) field.ErrorList {
	if nc == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate allowed namespaces filter - use existing validator
	if nc.AllowedNamespaces != nil && nc.AllowedNamespaces.IsEmpty() {
		errs = append(errs, field.Required(fieldPath.Child("allowedNamespaces"),
			"at least one of patterns or selectorTerms must be specified"))
	}

	// Validate denied namespaces filter - use existing validator
	if nc.DeniedNamespaces != nil && nc.DeniedNamespaces.IsEmpty() {
		errs = append(errs, field.Required(fieldPath.Child("deniedNamespaces"),
			"at least one of patterns or selectorTerms must be specified"))
	}

	// Validate default namespace if specified
	if nc.DefaultNamespace != "" {
		// Default namespace should be allowed if allowedNamespaces is specified
		if nc.AllowedNamespaces != nil && nc.AllowedNamespaces.HasPatterns() {
			found := false
			for _, pattern := range nc.AllowedNamespaces.Patterns {
				// Exact match check (patterns may contain wildcards, so only check exact matches)
				if pattern == nc.DefaultNamespace {
					found = true
					break
				}
			}
			// Note: We can't reliably check wildcard patterns or selector terms at validation time
			// Those require runtime evaluation against actual namespace resources
			if !found && !nc.AllowedNamespaces.HasSelectorTerms() {
				// Check if any pattern could be a wildcard that matches
				hasWildcard := false
				for _, pattern := range nc.AllowedNamespaces.Patterns {
					if strings.Contains(pattern, "*") || strings.Contains(pattern, "?") {
						hasWildcard = true
						break
					}
				}
				if !hasWildcard {
					errs = append(errs, field.Invalid(fieldPath.Child("defaultNamespace"),
						nc.DefaultNamespace, "default namespace must be in the allowed namespaces patterns"))
				}
			}
		}

		// Default namespace should not be denied
		if nc.DeniedNamespaces != nil && nc.DeniedNamespaces.HasPatterns() {
			for _, pattern := range nc.DeniedNamespaces.Patterns {
				if pattern == nc.DefaultNamespace {
					errs = append(errs, field.Invalid(fieldPath.Child("defaultNamespace"),
						nc.DefaultNamespace, "default namespace cannot be in the denied namespaces patterns"))
					break
				}
			}
		}
	}

	return errs
}

// warnNamespaceConstraintIssues returns warnings for potential namespace constraint configuration issues.
// These are not errors but could lead to unexpected behavior at runtime.
func warnNamespaceConstraintIssues(nc *NamespaceConstraints, targetNamespace string) []string {
	if nc == nil {
		return nil
	}

	var warnings []string

	// Warn if allowUserNamespace is false but no defaultNamespace is set
	// This means users can't specify a namespace and there's no default,
	// so the API will fall back to "breakglass-debug"
	if !nc.AllowUserNamespace && nc.DefaultNamespace == "" {
		warnings = append(warnings,
			"namespaceConstraints.allowUserNamespace is false but no defaultNamespace is set; "+
				"sessions will use 'breakglass-debug' as fallback. Consider setting an explicit defaultNamespace.")
	}

	// Warn if allowUserNamespace is false but allowedNamespaces patterns are set
	// This is confusing configuration - patterns are useless if users can't specify namespaces
	if !nc.AllowUserNamespace && nc.AllowedNamespaces != nil && nc.AllowedNamespaces.HasPatterns() {
		warnings = append(warnings,
			"namespaceConstraints.allowedNamespaces patterns are set but allowUserNamespace is false; "+
				"the patterns will be ignored since users cannot specify namespaces.")
	}

	// Warn when both switches are set: denyUserNamespace narrows and wins,
	// which makes allowUserNamespace inert.
	if nc.DenyUserNamespace && nc.AllowUserNamespace {
		warnings = append(warnings,
			"namespaceConstraints.denyUserNamespace is true and overrides allowUserNamespace; "+
				"user-selected namespaces are rejected and only defaultNamespace is used.")
	}

	// Warn if allowUserNamespace is true but no defaultNamespace is set
	// If a user doesn't specify a namespace, what happens?
	if nc.AllowUserNamespace && nc.DefaultNamespace == "" {
		warnings = append(warnings,
			"namespaceConstraints.allowUserNamespace is true but no defaultNamespace is set; "+
				"sessions without an explicit namespace will use 'breakglass-debug' as fallback.")
	}

	// Warn if there's a targetNamespace at spec level but also namespaceConstraints
	// This could be confusing about which takes precedence
	if targetNamespace != "" && nc.DefaultNamespace != "" && targetNamespace != nc.DefaultNamespace {
		warnings = append(warnings,
			"Both spec.targetNamespace and namespaceConstraints.defaultNamespace are set with different values; "+
				"namespaceConstraints.defaultNamespace takes precedence when namespaceConstraints is configured.")
	}

	return warnings
}

// validateImpersonationConfig validates the ImpersonationConfig configuration.
func validateImpersonationConfig(ic *ImpersonationConfig, fieldPath *field.Path) field.ErrorList {
	if ic == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate service account reference
	if ic.ServiceAccountRef != nil {
		if ic.ServiceAccountRef.Name == "" {
			errs = append(errs, field.Required(
				fieldPath.Child("serviceAccountRef").Child("name"),
				"service account name is required"))
		}
		if ic.ServiceAccountRef.Namespace == "" {
			errs = append(errs, field.Required(
				fieldPath.Child("serviceAccountRef").Child("namespace"),
				"service account namespace is required"))
		}
	}

	// Constrained impersonation (KEP-5284) restrictions and guardrails.
	errs = append(errs, validateImpersonationConstraints(ic, fieldPath)...)

	return errs
}

// validateAuxiliaryResources validates auxiliary resource definitions.
func validateAuxiliaryResources(resources []AuxiliaryResource, fieldPath *field.Path) field.ErrorList {
	var errs field.ErrorList
	names := make(map[string]bool)

	for i, res := range resources {
		resPath := fieldPath.Index(i)

		// Name is required
		if res.Name == "" {
			errs = append(errs, field.Required(resPath.Child("name"), "name is required"))
		} else {
			// Check for duplicates
			if names[res.Name] {
				errs = append(errs, field.Duplicate(resPath.Child("name"), res.Name))
			}
			names[res.Name] = true
		}

		// Either template or templateString is required (mutually exclusive)
		hasTemplate := len(res.Template.Raw) > 0 || res.Template.Object != nil
		hasTemplateString := res.TemplateString != ""
		if !hasTemplate && !hasTemplateString {
			errs = append(errs, field.Required(resPath.Child("template"),
				"either template or templateString is required"))
		} else if hasTemplate && hasTemplateString {
			errs = append(errs, field.Invalid(resPath.Child("templateString"), "",
				"template and templateString are mutually exclusive"))
		}

		// Validate templateString syntax if present
		if hasTemplateString {
			if err := validateGoTemplateSyntax(res.TemplateString); err != nil {
				errs = append(errs, field.Invalid(resPath.Child("templateString"), "",
					fmt.Sprintf("invalid Go template syntax: %v", err)))
			}
		}

		// Category validation - these are common categories, but others are allowed
		// Only validate format, not specific values, to allow extensibility
		if res.Category != "" {
			// Check for valid DNS label format (lowercase alphanumeric with hyphens)
			if len(res.Category) > 63 {
				errs = append(errs, field.TooLong(resPath.Child("category"), res.Category, 63))
			}
			// Validate category format - should be lowercase alphanumeric with hyphens
			for _, ch := range res.Category {
				if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-') {
					errs = append(errs, field.Invalid(resPath.Child("category"), res.Category,
						"category must be lowercase alphanumeric with hyphens (e.g., 'network-policy', 'monitoring')"))
					break
				}
			}
		}
	}

	return errs
}

// validateDebugSessionNotificationConfig validates notification configuration.
func validateDebugSessionNotificationConfig(cfg *DebugSessionNotificationConfig, fieldPath *field.Path) field.ErrorList {
	if cfg == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate email formats in additionalRecipients
	for i, email := range cfg.AdditionalRecipients {
		if email == "" {
			errs = append(errs, field.Required(fieldPath.Child("additionalRecipients").Index(i), "email cannot be empty"))
		} else if !strings.Contains(email, "@") {
			errs = append(errs, field.Invalid(fieldPath.Child("additionalRecipients").Index(i), email, "must be a valid email address"))
		}
	}

	// Validate excluded recipients
	if cfg.ExcludedRecipients != nil {
		errs = append(errs, validateStringListEntriesNotEmpty(cfg.ExcludedRecipients.Users, fieldPath.Child("excludedRecipients", "users"))...)
		errs = append(errs, validateStringListEntriesNotEmpty(cfg.ExcludedRecipients.Groups, fieldPath.Child("excludedRecipients", "groups"))...)
	}

	return errs
}

// validateDebugRequestReasonConfig validates request reason configuration.
func validateDebugRequestReasonConfig(cfg *DebugRequestReasonConfig, fieldPath *field.Path) field.ErrorList {
	if cfg == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate minLength <= maxLength
	if cfg.MinLength > cfg.MaxLength {
		errs = append(errs, field.Invalid(fieldPath.Child("minLength"), cfg.MinLength,
			fmt.Sprintf("minLength (%d) cannot be greater than maxLength (%d)", cfg.MinLength, cfg.MaxLength)))
	}

	// Validate suggestedReasons are not empty
	errs = append(errs, validateStringListEntriesNotEmpty(cfg.SuggestedReasons, fieldPath.Child("suggestedReasons"))...)
	errs = append(errs, ValidateStringListNoDuplicates(cfg.SuggestedReasons, fieldPath.Child("suggestedReasons"))...)

	return errs
}

// validateDebugApprovalReasonConfig validates approval reason configuration.
func validateDebugApprovalReasonConfig(cfg *DebugApprovalReasonConfig, fieldPath *field.Path) field.ErrorList {
	if cfg == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate minLength is reasonable
	if cfg.MinLength < 0 {
		errs = append(errs, field.Invalid(fieldPath.Child("minLength"), cfg.MinLength, "minLength cannot be negative"))
	}

	return errs
}

// validateDebugResourceQuotaConfig validates resource quota configuration.
func validateDebugResourceQuotaConfig(cfg *DebugResourceQuotaConfig, fieldPath *field.Path) field.ErrorList {
	if cfg == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate resource quantities
	if cfg.MaxCPU != "" {
		if _, err := parseResourceQuantity(cfg.MaxCPU); err != nil {
			errs = append(errs, field.Invalid(fieldPath.Child("maxCPU"), cfg.MaxCPU,
				fmt.Sprintf("invalid CPU quantity: %v", err)))
		}
	}

	if cfg.MaxMemory != "" {
		if _, err := parseResourceQuantity(cfg.MaxMemory); err != nil {
			errs = append(errs, field.Invalid(fieldPath.Child("maxMemory"), cfg.MaxMemory,
				fmt.Sprintf("invalid memory quantity: %v", err)))
		}
	}

	if cfg.MaxStorage != "" {
		if _, err := parseResourceQuantity(cfg.MaxStorage); err != nil {
			errs = append(errs, field.Invalid(fieldPath.Child("maxStorage"), cfg.MaxStorage,
				fmt.Sprintf("invalid storage quantity: %v", err)))
		}
	}

	return errs
}

// parseResourceQuantity validates a Kubernetes resource quantity string.
func parseResourceQuantity(q string) (int64, error) {
	if q == "" {
		return 0, nil
	}
	// Simple validation - more complex parsing done by k8s at runtime
	// This catches obvious errors like invalid suffixes
	// Order matters: check longer suffixes first
	validSuffixes := []string{"Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "k", "M", "G", "T", "P", "E", "m", ""}
	hasValidSuffix := false
	for _, suffix := range validSuffixes {
		if strings.HasSuffix(q, suffix) {
			numPart := strings.TrimSuffix(q, suffix)
			if numPart == "" && suffix != "" {
				return 0, fmt.Errorf("empty numeric value")
			}
			if numPart == "" && suffix == "" {
				return 0, fmt.Errorf("empty quantity")
			}
			_, err := strconv.ParseFloat(numPart, 64)
			if err != nil {
				return 0, fmt.Errorf("invalid numeric value: %w", err)
			}
			hasValidSuffix = true
			break
		}
	}
	if !hasValidSuffix {
		return 0, fmt.Errorf("invalid resource suffix")
	}
	return 0, nil
}

// validateDebugPDBConfig validates PodDisruptionBudget configuration.
func validateDebugPDBConfig(cfg *DebugPDBConfig, fieldPath *field.Path) field.ErrorList {
	if cfg == nil {
		return nil
	}

	var errs field.ErrorList

	// At most one of minAvailable or maxUnavailable can be set
	if cfg.MinAvailable != nil && cfg.MaxUnavailable != nil {
		errs = append(errs, field.Invalid(fieldPath, nil,
			"only one of minAvailable or maxUnavailable can be set"))
	}

	// Values must be positive
	if cfg.MinAvailable != nil && *cfg.MinAvailable < 0 {
		errs = append(errs, field.Invalid(fieldPath.Child("minAvailable"), *cfg.MinAvailable,
			"minAvailable must be non-negative"))
	}
	if cfg.MaxUnavailable != nil && *cfg.MaxUnavailable < 0 {
		errs = append(errs, field.Invalid(fieldPath.Child("maxUnavailable"), *cfg.MaxUnavailable,
			"maxUnavailable must be non-negative"))
	}

	return errs
}

// validateBindingTimeWindow validates expiresAt and effectiveFrom fields.
func validateBindingTimeWindow(effectiveFrom, expiresAt *metav1.Time, fieldPath *field.Path) field.ErrorList {
	var errs field.ErrorList

	if effectiveFrom != nil && expiresAt != nil {
		if !effectiveFrom.Before(expiresAt) {
			errs = append(errs, field.Invalid(fieldPath.Child("expiresAt"), expiresAt,
				"expiresAt must be after effectiveFrom"))
		}
	}

	return errs
}

// validateExtraDeployVariables validates extra deploy variables configuration.
func validateExtraDeployVariables(vars []ExtraDeployVariable, fieldPath *field.Path) field.ErrorList {
	if len(vars) == 0 {
		return nil
	}

	var errs field.ErrorList
	names := make(map[string]bool)

	for i, v := range vars {
		varPath := fieldPath.Index(i)

		// Check for duplicate variable names
		if names[v.Name] {
			errs = append(errs, field.Duplicate(varPath.Child("name"), v.Name))
		}
		names[v.Name] = true

		// Validate name is a valid Go identifier
		if !isValidGoIdentifier(v.Name) {
			errs = append(errs, field.Invalid(varPath.Child("name"), v.Name,
				"must be a valid Go identifier (letters, digits, underscores, starting with letter)"))
		}

		// Validate options are provided for select/multiSelect types
		if (v.InputType == InputTypeSelect || v.InputType == InputTypeMultiSelect) && len(v.Options) == 0 {
			errs = append(errs, field.Required(varPath.Child("options"),
				"options are required for select and multiSelect input types"))
		}

		// Validate options have unique values
		if len(v.Options) > 0 {
			optionValues := make(map[string]bool)
			for j, opt := range v.Options {
				if optionValues[opt.Value] {
					errs = append(errs, field.Duplicate(varPath.Child("options").Index(j).Child("value"), opt.Value))
				}
				optionValues[opt.Value] = true
			}
		}

		// Validate validation rules match input type
		if v.Validation != nil {
			errs = append(errs, validateVariableValidation(v.Validation, v.InputType, varPath.Child("validation"))...)
		}
	}

	return errs
}

// isValidGoIdentifier checks if a string is a valid Go identifier.
func isValidGoIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
				return false
			}
		} else {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return false
			}
		}
	}
	return true
}

// validateVariableValidation validates validation rules for a variable.
func validateVariableValidation(v *VariableValidation, inputType ExtraDeployInputType, fieldPath *field.Path) field.ErrorList {
	if v == nil {
		return nil
	}

	var errs field.ErrorList

	// Validate pattern is a valid regex for text inputs
	if v.Pattern != "" {
		if inputType != InputTypeText {
			errs = append(errs, field.Invalid(fieldPath.Child("pattern"), v.Pattern,
				"pattern validation is only valid for text input type"))
		} else if _, err := regexp.Compile(v.Pattern); err != nil {
			errs = append(errs, field.Invalid(fieldPath.Child("pattern"), v.Pattern,
				fmt.Sprintf("invalid regex pattern: %v", err)))
		}
	}

	// Validate minLength/maxLength for text inputs
	if v.MinLength != nil || v.MaxLength != nil {
		if inputType != InputTypeText {
			errs = append(errs, field.Invalid(fieldPath, nil,
				"minLength/maxLength validation is only valid for text input type"))
		}
		if v.MinLength != nil && v.MaxLength != nil && *v.MinLength > *v.MaxLength {
			errs = append(errs, field.Invalid(fieldPath.Child("maxLength"), *v.MaxLength,
				"maxLength must be greater than or equal to minLength"))
		}
	}

	// Validate min/max for number inputs
	if v.Min != "" || v.Max != "" {
		if inputType != InputTypeNumber {
			errs = append(errs, field.Invalid(fieldPath, nil,
				"min/max validation is only valid for number input type"))
		} else {
			// Validate format of min and max individually
			var minVal, maxVal *big.Rat
			var minErr, maxErr error
			if v.Min != "" {
				minVal, minErr = parseDecimalRat(v.Min)
				if minErr != nil {
					errs = append(errs, field.Invalid(fieldPath.Child("min"), v.Min,
						fmt.Sprintf("invalid number format: %v", minErr)))
				}
			}
			if v.Max != "" {
				maxVal, maxErr = parseDecimalRat(v.Max)
				if maxErr != nil {
					errs = append(errs, field.Invalid(fieldPath.Child("max"), v.Max,
						fmt.Sprintf("invalid number format: %v", maxErr)))
				}
			}
			// Compare min/max if both are valid
			if v.Min != "" && v.Max != "" && minErr == nil && maxErr == nil && minVal.Cmp(maxVal) > 0 {
				errs = append(errs, field.Invalid(fieldPath.Child("max"), v.Max,
					"max must be greater than or equal to min"))
			}
		}
	}

	// Validate minStorage/maxStorage for storageSize inputs
	if v.MinStorage != "" || v.MaxStorage != "" {
		if inputType != InputTypeStorageSize {
			errs = append(errs, field.Invalid(fieldPath, nil,
				"minStorage/maxStorage validation is only valid for storageSize input type"))
		}
	}

	// Validate minItems/maxItems for multiSelect inputs
	if v.MinItems != nil || v.MaxItems != nil {
		if inputType != InputTypeMultiSelect {
			errs = append(errs, field.Invalid(fieldPath, nil,
				"minItems/maxItems validation is only valid for multiSelect input type"))
		}
		if v.MinItems != nil && v.MaxItems != nil && *v.MinItems > *v.MaxItems {
			errs = append(errs, field.Invalid(fieldPath.Child("maxItems"), *v.MaxItems,
				"maxItems must be greater than or equal to minItems"))
		}
	}

	return errs
}

// validateGoTemplateSyntax checks if a Go template string is syntactically valid.
// It parses the template with the functions of the runtime renderer (sprig plus
// the breakglass helpers) to ensure all function calls are valid.
// This catches syntax errors like unclosed braces, invalid function names, etc.
// Note: This only validates syntax, not that the template will execute correctly
// with actual runtime data (which depends on context variables).
func validateGoTemplateSyntax(templateStr string) error {
	if templateStr == "" {
		return nil
	}

	funcMap := templateSyntaxFuncs()

	// Parse the template - this validates syntax
	tmpl, err := template.New("syntax-check").Funcs(funcMap).Parse(templateStr)
	if err != nil {
		return err
	}

	return ValidateTemplateOutput(tmpl)
}

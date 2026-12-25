// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"testing"

	"k8s.io/apimachinery/pkg/util/validation/field"
)

// TestValidateURLFormat tests URL validation
func TestValidateURLFormat(t *testing.T) {
	tests := []struct {
		name       string
		url        string
		shouldFail bool
	}{
		// Valid cases
		{name: "https URL", url: "https://auth.example.com", shouldFail: false},
		{name: "http URL", url: "http://localhost:8080", shouldFail: false},
		{name: "with path", url: "https://keycloak.example.com/auth", shouldFail: false},

		// Invalid cases
		{name: "no scheme", url: "example.com", shouldFail: true},
		{name: "invalid scheme", url: "ftp://example.com", shouldFail: true},
		{name: "no host", url: "https://", shouldFail: true},
		{name: "empty string", url: "", shouldFail: false}, // Empty is allowed
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errs := validateURLFormat(tc.url, field.NewPath("test"))
			hasError := len(errs) > 0

			if tc.shouldFail && !hasError {
				t.Errorf("expected error for URL %q, got none", tc.url)
			}
			if !tc.shouldFail && hasError {
				t.Errorf("unexpected error for URL %q: %v", tc.url, errs)
			}
		})
	}
}

// TestValidateHTTPSURL tests HTTPS URL validation
func TestValidateHTTPSURL(t *testing.T) {
	tests := []struct {
		name       string
		url        string
		shouldFail bool
	}{
		{name: "https URL", url: "https://secure.example.com", shouldFail: false},
		{name: "http URL", url: "http://insecure.example.com", shouldFail: true},
		{name: "empty string", url: "", shouldFail: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errs := validateHTTPSURL(tc.url, field.NewPath("test"))
			hasError := len(errs) > 0

			if tc.shouldFail && !hasError {
				t.Errorf("expected error for URL %q, got none", tc.url)
			}
			if !tc.shouldFail && hasError {
				t.Errorf("unexpected error for URL %q: %v", tc.url, errs)
			}
		})
	}
}

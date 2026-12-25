// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"testing"

	"k8s.io/apimachinery/pkg/util/validation/field"
)

// FuzzValidateURLFormat tests URL validation with fuzzed inputs
func FuzzValidateURLFormat(f *testing.F) {
	seeds := []string{
		"",
		"https://example.com",
		"http://localhost:8080",
		"https://keycloak.example.com/auth",
		"https://user:pass@host.com/path?query=1#frag",
		"ftp://example.com",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"file:///etc/passwd",
		"://missing-scheme",
		"https://",
		"http://",
		"not-a-url",
		"https://example.com:99999", // Invalid port
		"https://[::1]:8080",        // IPv6
		string(make([]byte, 10000)), // Very long
	}

	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, url string) {
		path := field.NewPath("test")

		// validateURLFormat should never panic
		_ = validateURLFormat(url, path)

		// Empty values should be allowed
		if url == "" {
			errs := validateURLFormat(url, path)
			if len(errs) > 0 {
				t.Errorf("unexpected error for empty URL: %v", errs)
			}
		}
	})
}

// FuzzValidateHTTPSURL tests HTTPS URL validation with fuzzed inputs
func FuzzValidateHTTPSURL(f *testing.F) {
	seeds := []string{
		"",
		"https://secure.example.com",
		"http://insecure.example.com",
		"HTTPS://UPPERCASE.COM",
		"hTTpS://mixed.case.com",
		"https://",
		"http://",
		"javascript:alert(1)",
		"ftp://example.com",
	}

	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, url string) {
		path := field.NewPath("test")

		// validateHTTPSURL should never panic
		_ = validateHTTPSURL(url, path)
	})
}

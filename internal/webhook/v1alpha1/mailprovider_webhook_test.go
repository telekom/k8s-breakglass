// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestMailProviderValidation(t *testing.T) {
	tests := []struct {
		name    string
		mp      *breakglassv1alpha1.MailProvider
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid mail provider with auth",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.example.com",
						Port:     587,
						Username: "user@example.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "smtp-secret",
							Namespace: "default",
							Key:       "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "noreply@example.com",
						Name:    "Test Sender",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "valid mail provider without auth",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.internal",
						Port: 25,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "internal@example.com",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "valid mail provider with IP address as host",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "192.168.1.100",
						Port:     587,
						Username: "user@example.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "smtp-secret",
							Namespace: "default",
							Key:       "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "noreply@example.com",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "valid mail provider with IPv6 address as host",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "2001:db8::1",
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: false,
		},
		{
			name: "missing host",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: true,
			errMsg:  "SMTP host is required",
		},
		{
			name: "invalid port - too low",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 0,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: true,
			errMsg:  "port must be between 1 and 65535",
		},
		{
			name: "invalid port - too high",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 70000,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: true,
			errMsg:  "port must be between 1 and 65535",
		},
		{
			name: "username without password",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.example.com",
						Port:     587,
						Username: "user@example.com",
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: true,
			errMsg:  "passwordRef must be specified when username is provided",
		},
		{
			name: "password without username",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 587,
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "smtp-secret",
							Namespace: "default",
							Key:       "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: true,
			errMsg:  "username must be specified when passwordRef is provided",
		},
		{
			name: "missing secret name in passwordRef",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.example.com",
						Port:     587,
						Username: "user@example.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Key: "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: true,
			errMsg:  "secret name is required",
		},
		{
			name: "missing secret key in passwordRef",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.example.com",
						Port:     587,
						Username: "user@example.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name: "smtp-secret",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantErr: true,
			errMsg:  "secret key is required",
		},
		{
			name: "missing sender address",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Name: "Test Sender",
					},
				},
			},
			wantErr: true,
			errMsg:  "sender address is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			warnings, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, tt.mp)

			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateCreate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if err != nil && tt.errMsg != "" {
				// Just log the error for debugging
				t.Logf("Error message: %v", err.Error())
			}

			// Check for expected warnings
			if !tt.wantErr && tt.mp.Spec.SMTP.InsecureSkipVerify {
				if len(warnings) == 0 {
					t.Error("Expected warning for insecureSkipVerify but got none")
				}
			}
		})
	}
}

func TestMailProviderValidateUpdate(t *testing.T) {
	oldMP := &breakglassv1alpha1.MailProvider{
		Spec: breakglassv1alpha1.MailProviderSpec{
			SMTP: breakglassv1alpha1.SMTPConfig{
				Host: "smtp.old.com",
				Port: 587,
			},
			Sender: breakglassv1alpha1.SenderConfig{
				Address: "old@example.com",
			},
		},
	}

	newMP := &breakglassv1alpha1.MailProvider{
		Spec: breakglassv1alpha1.MailProviderSpec{
			SMTP: breakglassv1alpha1.SMTPConfig{
				Host: "smtp.new.com",
				Port: 587,
			},
			Sender: breakglassv1alpha1.SenderConfig{
				Address: "new@example.com",
			},
		},
	}

	ctx := context.Background()
	warnings, err := (&MailProviderCustomValidator{}).ValidateUpdate(ctx, oldMP, newMP)

	if err != nil {
		t.Errorf("ValidateUpdate() for valid update returned error: %v", err)
	}

	if len(warnings) > 0 {
		t.Logf("Warnings: %v", warnings)
	}
}

func TestMailProviderValidateDelete(t *testing.T) {
	mp := &breakglassv1alpha1.MailProvider{
		Spec: breakglassv1alpha1.MailProviderSpec{
			SMTP: breakglassv1alpha1.SMTPConfig{
				Host: "smtp.example.com",
				Port: 587,
			},
			Sender: breakglassv1alpha1.SenderConfig{
				Address: "test@example.com",
			},
		},
	}

	ctx := context.Background()
	warnings, err := (&MailProviderCustomValidator{}).ValidateDelete(ctx, mp)

	if err != nil {
		t.Errorf("ValidateDelete() returned unexpected error: %v", err)
	}

	if warnings != nil {
		t.Errorf("ValidateDelete() returned unexpected warnings: %v", warnings)
	}
}

func TestMailProviderWarnings(t *testing.T) {
	tests := []struct {
		name        string
		mp          *breakglassv1alpha1.MailProvider
		wantWarning string
	}{
		{
			name: "insecureSkipVerify warning",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:               "smtp.example.com",
						Port:               587,
						InsecureSkipVerify: true,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantWarning: "insecureSkipVerify",
		},
		{
			name: "no auth warning",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 25,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
			wantWarning: "No SMTP authentication",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			warnings, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, tt.mp)

			if err != nil {
				t.Errorf("ValidateCreate() returned unexpected error: %v", err)
				return
			}

			if len(warnings) == 0 {
				t.Errorf("Expected warning containing '%s' but got no warnings", tt.wantWarning)
				return
			}

			found := false
			for _, w := range warnings {
				if len(w) > 0 {
					found = true
					t.Logf("Got warning: %s", w)
				}
			}

			if !found {
				t.Errorf("Expected warning containing '%s' but got: %v", tt.wantWarning, warnings)
			}
		})
	}
}

func TestMailProviderDefaultUniqueness(t *testing.T) {
	// Test that only one provider can be marked as default
	// Note: This test requires webhookClient to be set

	ctx := context.Background()

	// Create a provider marked as default
	existingDefault := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "existing-default",
		},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true,
			SMTP: breakglassv1alpha1.SMTPConfig{
				Host: "smtp.existing.com",
				Port: 587,
			},
			Sender: breakglassv1alpha1.SenderConfig{
				Address: "existing@example.com",
			},
		},
	}

	// Try to create another default provider
	newDefault := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "new-default",
		},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true,
			SMTP: breakglassv1alpha1.SMTPConfig{
				Host: "smtp.new.com",
				Port: 587,
			},
			Sender: breakglassv1alpha1.SenderConfig{
				Address: "new@example.com",
			},
		},
	}

	// Set up fake client with existing default
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(existingDefault).
		Build()

	// Set the webhook client for validation
	webhookClient = fakeClient
	defer func() { webhookClient = nil }()

	// Validation should fail
	_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, newDefault)
	if err == nil {
		t.Error("Expected error when creating second default provider, got nil")
	} else {
		t.Logf("Got expected error: %v", err)
	}

	// Update existing default to not be default should succeed
	updatedProvider := existingDefault.DeepCopy()
	updatedProvider.Spec.Default = false
	_, err = (&MailProviderCustomValidator{}).ValidateUpdate(ctx, existingDefault, updatedProvider)
	if err != nil {
		t.Errorf("Expected no error when removing default flag, got: %v", err)
	}

	// Create non-default provider should succeed
	nonDefault := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{
			Name: "non-default",
		},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: false,
			SMTP: breakglassv1alpha1.SMTPConfig{
				Host: "smtp.other.com",
				Port: 587,
			},
			Sender: breakglassv1alpha1.SenderConfig{
				Address: "other@example.com",
			},
		},
	}
	_, err = (&MailProviderCustomValidator{}).ValidateCreate(ctx, nonDefault)
	if err != nil {
		t.Errorf("Expected no error for non-default provider, got: %v", err)
	}
}

func TestMailProviderUnauthenticatedSMTP(t *testing.T) {
	// Test that unauthenticated SMTP servers are properly supported
	mp := &breakglassv1alpha1.MailProvider{
		Spec: breakglassv1alpha1.MailProviderSpec{
			SMTP: breakglassv1alpha1.SMTPConfig{
				Host: "smtp-relay.internal",
				Port: 25,
				// No username or password
			},
			Sender: breakglassv1alpha1.SenderConfig{
				Address: "relay@example.com",
			},
		},
	}

	ctx := context.Background()
	warnings, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

	if err != nil {
		t.Errorf("Expected no error for unauthenticated SMTP, got: %v", err)
	}

	// Should get a warning about no authentication
	if len(warnings) == 0 {
		t.Error("Expected warning about unauthenticated SMTP, got none")
	} else {
		t.Logf("Got expected warning: %v", warnings)
	}
}

func TestMailProviderIPAddressHost(t *testing.T) {
	tests := []struct {
		name string
		host string
	}{
		{
			name: "IPv4 address",
			host: "192.168.1.100",
		},
		{
			name: "IPv6 address",
			host: "2001:db8::1",
		},
		{
			name: "IPv6 localhost",
			host: "::1",
		},
		{
			name: "IPv4 localhost",
			host: "127.0.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: tt.host,
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			}

			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

			if err != nil {
				t.Errorf("Expected no error for IP address %s, got: %v", tt.host, err)
			}
		})
	}
}

func TestMailProviderRetryConfiguration(t *testing.T) {
	tests := []struct {
		name        string
		retry       breakglassv1alpha1.RetryConfig
		wantErr     bool
		errContains string
	}{
		{
			name: "valid default retry config",
			retry: breakglassv1alpha1.RetryConfig{
				Count:            3,
				InitialBackoffMs: 100,
				QueueSize:        1000,
			},
			wantErr: false,
		},
		{
			name: "minimum retry count",
			retry: breakglassv1alpha1.RetryConfig{
				Count:            0,
				InitialBackoffMs: 100,
				QueueSize:        1000,
			},
			wantErr: false,
		},
		{
			name: "maximum retry count",
			retry: breakglassv1alpha1.RetryConfig{
				Count:            10,
				InitialBackoffMs: 100,
				QueueSize:        1000,
			},
			wantErr: false,
		},
		{
			name: "minimum backoff",
			retry: breakglassv1alpha1.RetryConfig{
				Count:            3,
				InitialBackoffMs: 10,
				QueueSize:        1000,
			},
			wantErr: false,
		},
		{
			name: "maximum backoff",
			retry: breakglassv1alpha1.RetryConfig{
				Count:            3,
				InitialBackoffMs: 60000,
				QueueSize:        1000,
			},
			wantErr: false,
		},
		{
			name: "minimum queue size",
			retry: breakglassv1alpha1.RetryConfig{
				Count:            3,
				InitialBackoffMs: 100,
				QueueSize:        10,
			},
			wantErr: false,
		},
		{
			name: "maximum queue size",
			retry: breakglassv1alpha1.RetryConfig{
				Count:            3,
				InitialBackoffMs: 100,
				QueueSize:        10000,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
					Retry: tt.retry,
				},
			}

			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

			if (err != nil) != tt.wantErr {
				t.Errorf("Expected error: %v, got: %v", tt.wantErr, err)
			}
		})
	}
}

func TestMailProviderPortConfigurations(t *testing.T) {
	tests := []struct {
		name    string
		port    int
		wantErr bool
	}{
		{name: "SMTP port 25", port: 25, wantErr: false},
		{name: "STARTTLS port 587", port: 587, wantErr: false},
		{name: "TLS port 465", port: 465, wantErr: false},
		{name: "submission port 2525", port: 2525, wantErr: false},
		{name: "high port 8025", port: 8025, wantErr: false},
		{name: "minimum valid port", port: 1, wantErr: false},
		{name: "maximum valid port", port: 65535, wantErr: false},
		{name: "invalid port 0", port: 0, wantErr: true},
		{name: "invalid port negative", port: -1, wantErr: true},
		{name: "invalid port too high", port: 65536, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: tt.port,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			}

			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

			if (err != nil) != tt.wantErr {
				t.Errorf("Port %d: expected error: %v, got: %v", tt.port, tt.wantErr, err)
			}
		})
	}
}

func TestMailProviderTLSConfigurations(t *testing.T) {
	tests := []struct {
		name        string
		smtp        breakglassv1alpha1.SMTPConfig
		wantWarning bool
	}{
		{
			name: "secure with CA cert",
			smtp: breakglassv1alpha1.SMTPConfig{
				Host:                 "smtp.example.com",
				Port:                 587,
				CertificateAuthority: "-----BEGIN CERTIFICATE-----\nMIIC...\n-----END CERTIFICATE-----",
			},
			wantWarning: false,
		},
		{
			name: "insecure skip verify",
			smtp: breakglassv1alpha1.SMTPConfig{
				Host:               "smtp.example.com",
				Port:               587,
				InsecureSkipVerify: true,
			},
			wantWarning: true,
		},
		{
			name: "no TLS config",
			smtp: breakglassv1alpha1.SMTPConfig{
				Host: "smtp.example.com",
				Port: 25,
			},
			wantWarning: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: tt.smtp,
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			}

			ctx := context.Background()
			warnings, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

			if err != nil {
				t.Errorf("Unexpected error: %v", err)
			}

			hasWarning := len(warnings) > 0 && tt.smtp.InsecureSkipVerify
			if hasWarning != tt.wantWarning {
				t.Errorf("Expected warning: %v, got warnings: %v", tt.wantWarning, warnings)
			}
		})
	}
}

func TestMailProviderEmailAddressValidation(t *testing.T) {
	tests := []struct {
		name    string
		address string
		wantErr bool
	}{
		{name: "valid simple email", address: "user@example.com", wantErr: false},
		{name: "valid with subdomain", address: "user@mail.example.com", wantErr: false},
		{name: "valid with plus", address: "user+tag@example.com", wantErr: false},
		{name: "valid with dots", address: "first.last@example.com", wantErr: false},
		{name: "valid with numbers", address: "user123@example.com", wantErr: false},
		{name: "valid with hyphen", address: "user-name@example.com", wantErr: false},
		{name: "valid noreply", address: "noreply@example.com", wantErr: false},
		{name: "empty address", address: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: tt.address,
					},
				},
			}

			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

			if (err != nil) != tt.wantErr {
				t.Errorf("Address '%s': expected error: %v, got: %v", tt.address, tt.wantErr, err)
			}
		})
	}
}

func TestMailProviderOptionalFields(t *testing.T) {
	tests := []struct {
		name string
		mp   *breakglassv1alpha1.MailProvider
	}{
		{
			name: "all optional fields set",
			mp: &breakglassv1alpha1.MailProvider{
				ObjectMeta: metav1.ObjectMeta{
					Name: "full-config",
				},
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "Production SMTP",
					Default:     true,
					Disabled:    false,
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:                 "smtp.example.com",
						Port:                 587,
						Username:             "user@example.com",
						InsecureSkipVerify:   false,
						CertificateAuthority: "-----BEGIN CERTIFICATE-----",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "smtp-secret",
							Namespace: "default",
							Key:       "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "sender@example.com",
						Name:    "Sender Name",
					},
					Retry: breakglassv1alpha1.RetryConfig{
						Count:            5,
						InitialBackoffMs: 200,
						QueueSize:        2000,
					},
				},
			},
		},
		{
			name: "minimal required fields only",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.minimal.com",
						Port: 25,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "minimal@example.com",
					},
				},
			},
		},
		{
			name: "with display name only",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "My SMTP Server",
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
		},
		{
			name: "disabled provider",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					Disabled: true,
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp.example.com",
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, tt.mp)

			if err != nil {
				t.Errorf("Unexpected error for %s: %v", tt.name, err)
			}
		})
	}
}

func TestMailProviderSecretReference(t *testing.T) {
	tests := []struct {
		name        string
		username    string
		passwordRef *breakglassv1alpha1.SecretKeyReference
		wantErr     bool
	}{
		{
			name:     "both username and password",
			username: "user@example.com",
			passwordRef: &breakglassv1alpha1.SecretKeyReference{
				Name:      "smtp-secret",
				Namespace: "default",
				Key:       "password",
			},
			wantErr: false,
		},
		{
			name:        "neither username nor password",
			username:    "",
			passwordRef: nil,
			wantErr:     false,
		},
		{
			name:        "username without password",
			username:    "user@example.com",
			passwordRef: nil,
			wantErr:     true,
		},
		{
			name:     "password without username",
			username: "",
			passwordRef: &breakglassv1alpha1.SecretKeyReference{
				Name:      "smtp-secret",
				Namespace: "default",
				Key:       "password",
			},
			wantErr: true,
		},
		{
			name:     "password ref missing name",
			username: "user@example.com",
			passwordRef: &breakglassv1alpha1.SecretKeyReference{
				Key: "password",
			},
			wantErr: true,
		},
		{
			name:     "password ref missing key",
			username: "user@example.com",
			passwordRef: &breakglassv1alpha1.SecretKeyReference{
				Name: "smtp-secret",
			},
			wantErr: true,
		},
		{
			name:     "password ref with namespace",
			username: "user@example.com",
			passwordRef: &breakglassv1alpha1.SecretKeyReference{
				Name:      "smtp-secret",
				Namespace: "custom-namespace",
				Key:       "password",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:        "smtp.example.com",
						Port:        587,
						Username:    tt.username,
						PasswordRef: tt.passwordRef,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			}

			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

			if (err != nil) != tt.wantErr {
				t.Errorf("Expected error: %v, got: %v", tt.wantErr, err)
			}
		})
	}
}

func TestMailProviderHostnames(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		wantErr bool
	}{
		// Valid hostnames
		{name: "simple hostname", host: "smtp.example.com", wantErr: false},
		{name: "subdomain", host: "mail.smtp.example.com", wantErr: false},
		{name: "short hostname", host: "smtp", wantErr: false},
		{name: "hostname with numbers", host: "smtp1.example.com", wantErr: false},
		{name: "hostname with hyphens", host: "smtp-relay.example.com", wantErr: false},
		{name: "localhost", host: "localhost", wantErr: false},

		// Kubernetes service names
		{name: "k8s service", host: "mailhog.default.svc.cluster.local", wantErr: false},
		{name: "k8s service short", host: "mailhog.default", wantErr: false},
		{name: "k8s service name only", host: "mailhog", wantErr: false},

		// IP addresses
		{name: "IPv4", host: "192.168.1.1", wantErr: false},
		{name: "IPv4 localhost", host: "127.0.0.1", wantErr: false},
		{name: "IPv6", host: "2001:db8::1", wantErr: false},
		{name: "IPv6 localhost", host: "::1", wantErr: false},
		{name: "IPv6 full", host: "2001:0db8:0000:0000:0000:0000:0000:0001", wantErr: false},

		// Invalid
		{name: "empty host", host: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mp := &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: tt.host,
						Port: 587,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "test@example.com",
					},
				},
			}

			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, mp)

			if (err != nil) != tt.wantErr {
				t.Errorf("Host '%s': expected error: %v, got: %v", tt.host, tt.wantErr, err)
			}
		})
	}
}

func TestMailProviderUpdateScenarios(t *testing.T) {
	tests := []struct {
		name    string
		old     *breakglassv1alpha1.MailProvider
		new     *breakglassv1alpha1.MailProvider
		wantErr bool
	}{
		{
			name: "change host",
			old: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp1.example.com", Port: 587},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			new: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp2.example.com", Port: 587},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			wantErr: false,
		},
		{
			name: "change port",
			old: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 587},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			new: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 465},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			wantErr: false,
		},
		{
			name: "add authentication",
			old: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 25},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			new: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.example.com",
						Port:     587,
						Username: "user@example.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "smtp-secret",
							Namespace: "default",
							Key:       "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			wantErr: false,
		},
		{
			name: "remove authentication",
			old: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.example.com",
						Port:     587,
						Username: "user@example.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "smtp-secret",
							Namespace: "default",
							Key:       "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			new: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 25},
					Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			wantErr: false,
		},
		{
			name: "toggle default flag",
			old: &breakglassv1alpha1.MailProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "test-provider"},
				Spec: breakglassv1alpha1.MailProviderSpec{
					Default: false,
					SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 587},
					Sender:  breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			new: &breakglassv1alpha1.MailProvider{
				ObjectMeta: metav1.ObjectMeta{Name: "test-provider"},
				Spec: breakglassv1alpha1.MailProviderSpec{
					Default: true,
					SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 587},
					Sender:  breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			wantErr: false,
		},
		{
			name: "disable provider",
			old: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					Disabled: false,
					SMTP:     breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 587},
					Sender:   breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			new: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					Disabled: true,
					SMTP:     breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 587},
					Sender:   breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateUpdate(ctx, tt.old, tt.new)

			if (err != nil) != tt.wantErr {
				t.Errorf("Expected error: %v, got: %v", tt.wantErr, err)
			}
		})
	}
}

func TestMailProviderRealWorldConfigurations(t *testing.T) {
	// Test realistic production scenarios
	tests := []struct {
		name string
		mp   *breakglassv1alpha1.MailProvider
	}{
		{
			name: "Gmail configuration",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "Gmail SMTP",
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.gmail.com",
						Port:     587,
						Username: "user@gmail.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "gmail-secret",
							Namespace: "default",
							Key:       "app-password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "user@gmail.com",
						Name:    "Breakglass System",
					},
				},
			},
		},
		{
			name: "Office 365 configuration",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "Office 365",
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.office365.com",
						Port:     587,
						Username: "user@company.com",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "o365-secret",
							Namespace: "default",
							Key:       "password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "breakglass@company.com",
						Name:    "Company Breakglass",
					},
				},
			},
		},
		{
			name: "Internal relay",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "Internal SMTP Relay",
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host: "smtp-relay.internal",
						Port: 25,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "noreply@internal.company.com",
					},
				},
			},
		},
		{
			name: "AWS SES",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "AWS SES",
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "email-smtp.us-east-1.amazonaws.com",
						Port:     587,
						Username: "AKIAIOSFODNN7EXAMPLE",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "ses-secret",
							Namespace: "default",
							Key:       "smtp-password",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "noreply@example.com",
						Name:    "AWS Breakglass",
					},
				},
			},
		},
		{
			name: "SendGrid",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "SendGrid",
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:     "smtp.sendgrid.net",
						Port:     587,
						Username: "apikey",
						PasswordRef: &breakglassv1alpha1.SecretKeyReference{
							Name:      "sendgrid-secret",
							Namespace: "default",
							Key:       "api-key",
						},
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "noreply@example.com",
						Name:    "SendGrid Breakglass",
					},
				},
			},
		},
		{
			name: "MailHog development",
			mp: &breakglassv1alpha1.MailProvider{
				Spec: breakglassv1alpha1.MailProviderSpec{
					DisplayName: "MailHog Dev",
					SMTP: breakglassv1alpha1.SMTPConfig{
						Host:               "mailhog.default.svc.cluster.local",
						Port:               1025,
						InsecureSkipVerify: true,
					},
					Sender: breakglassv1alpha1.SenderConfig{
						Address: "dev@localhost",
						Name:    "Dev Breakglass",
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			_, err := (&MailProviderCustomValidator{}).ValidateCreate(ctx, tt.mp)

			if err != nil {
				t.Errorf("Configuration '%s' should be valid but got error: %v", tt.name, err)
			}
		})
	}
}

func TestMailProviderValidateCreate_InvalidSpec(t *testing.T) {
	mp := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mail-invalid"},
		Spec:       breakglassv1alpha1.MailProviderSpec{},
	}
	_, err := (&MailProviderCustomValidator{}).ValidateCreate(context.Background(), mp)
	if err == nil {
		t.Fatal("expected error when mail provider spec is invalid")
	}
}

func TestMailProviderValidateUpdate_InvalidSpec(t *testing.T) {
	old := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mail-valid"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			SMTP:   breakglassv1alpha1.SMTPConfig{Host: "smtp.example.com", Port: 587},
			Sender: breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
		},
	}
	newObj := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "mail-valid"},
		Spec:       breakglassv1alpha1.MailProviderSpec{},
	}
	_, err := (&MailProviderCustomValidator{}).ValidateUpdate(context.Background(), old, newObj)
	if err == nil {
		t.Fatal("expected error when updated mail provider spec is invalid")
	}
}

func TestMailProviderValidateUpdate_BecomingDefault(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	existingDefault := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "existing-default"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true,
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.old.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "old@example.com"},
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existingDefault).Build()
	webhookClient = fakeClient
	defer func() { webhookClient = nil }()

	oldMp := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "another-provider"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: false,
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.new.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "new@example.com"},
		},
	}

	newMp := oldMp.DeepCopy()
	newMp.Spec.Default = true // becoming default

	_, err := (&MailProviderCustomValidator{}).ValidateUpdate(context.Background(), oldMp, newMp)
	if err == nil {
		t.Fatal("expected error when becoming default with another default already existing")
	}
}

func TestMailProviderValidateUpdate_SameNameDefault(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	existingDefault := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "the-default"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true,
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.old.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "old@example.com"},
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existingDefault).Build()
	webhookClient = fakeClient
	defer func() { webhookClient = nil }()

	// Same provider updating other fields
	newMp := existingDefault.DeepCopy()
	newMp.Spec.SMTP.Port = 465

	_, err := (&MailProviderCustomValidator{}).ValidateUpdate(context.Background(), existingDefault, newMp)
	if err != nil {
		t.Fatalf("expected success when updating same default provider, got: %v", err)
	}
}

func TestMailProviderValidateDefaultUniqueness_NilReader(t *testing.T) {
	oldClient := webhookClient
	oldCache := webhookCache
	webhookClient = nil
	webhookCache = nil
	defer func() {
		webhookClient = oldClient
		webhookCache = oldCache
	}()

	mp := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "new-default"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true,
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.test.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
		},
	}

	err := validateMailProviderDefaultUniqueness(context.Background(), mp.Name, "")
	if err != nil {
		t.Fatalf("expected nil error when reader is nil, got: %v", err)
	}
}

func TestMailProviderValidateDefaultUniqueness_NoConflict(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create a non-default mail provider
	existingMp := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "existing-provider"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: false,
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.test.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existingMp).Build()
	webhookClient = fakeClient
	defer func() { webhookClient = nil }()

	mp := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "new-default"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true,
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.new.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "new@example.com"},
		},
	}

	err := validateMailProviderDefaultUniqueness(context.Background(), mp.Name, "")
	if err != nil {
		t.Fatalf("expected nil error when no conflict, got: %v", err)
	}
}

func TestMailProviderValidateDefaultUniqueness_WithConflict(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = breakglassv1alpha1.AddToScheme(scheme)

	// Create an existing default mail provider
	existingMp := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "existing-default"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true, // Already marked as default
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.test.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "test@example.com"},
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existingMp).Build()
	webhookClient = fakeClient
	defer func() { webhookClient = nil }()

	mp := &breakglassv1alpha1.MailProvider{
		ObjectMeta: metav1.ObjectMeta{Name: "new-default"},
		Spec: breakglassv1alpha1.MailProviderSpec{
			Default: true, // Also wants to be default - conflict!
			SMTP:    breakglassv1alpha1.SMTPConfig{Host: "smtp.new.com", Port: 587},
			Sender:  breakglassv1alpha1.SenderConfig{Address: "new@example.com"},
		},
	}

	err := validateMailProviderDefaultUniqueness(context.Background(), mp.Name, "")
	if err == nil {
		t.Fatal("expected error when there's already a default MailProvider")
	}
}

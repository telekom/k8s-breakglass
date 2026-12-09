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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// MailProviderSpec defines the desired state of MailProvider
type MailProviderSpec struct {
	// DisplayName is a human-readable name for this mail provider
	// +optional
	DisplayName string `json:"displayName,omitempty"`

	// Default indicates this is the default mail provider when no specific provider is selected
	// Only one MailProvider should have Default=true
	// +optional
	Default bool `json:"default,omitempty"`

	// Disabled allows temporarily disabling a mail provider without deleting it
	// When disabled, emails will not be sent through this provider
	// +optional
	Disabled bool `json:"disabled,omitempty"`

	// SMTP contains SMTP server configuration
	SMTP SMTPConfig `json:"smtp"`

	// Sender contains email sender configuration
	Sender SenderConfig `json:"sender"`

	// Retry contains retry and queue configuration
	// +optional
	// +kubebuilder:default={}
	Retry RetryConfig `json:"retry,omitempty"`
}

// SMTPConfig defines SMTP server connection settings
type SMTPConfig struct {
	// Host is the SMTP server hostname
	// Example: smtp.gmail.com, smtp.example.com
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Host string `json:"host"`

	// Port is the SMTP server port
	// Common values: 587 (STARTTLS), 465 (TLS), 25 (plain)
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int `json:"port"`

	// Username for SMTP authentication
	// +optional
	Username string `json:"username,omitempty"`

	// PasswordRef references a Secret containing the SMTP password
	// +optional
	PasswordRef *SecretKeyReference `json:"passwordRef,omitempty"`

	// InsecureSkipVerify allows skipping TLS certificate verification
	// WARNING: Only use for testing/development!
	// +optional
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty"`

	// CertificateAuthority contains a PEM encoded CA certificate for TLS validation
	// +optional
	CertificateAuthority string `json:"certificateAuthority,omitempty"`

	// DisableTLS disables TLS/STARTTLS encryption for the SMTP connection.
	// Use this when connecting to plain SMTP servers like MailHog that don't support TLS.
	// WARNING: Only use for testing/development environments!
	// +optional
	DisableTLS bool `json:"disableTLS,omitempty"`
}

// SenderConfig defines email sender information
type SenderConfig struct {
	// Address is the email address used in the From header
	// Example: noreply@example.com
	// +kubebuilder:validation:MinLength=3
	// +kubebuilder:validation:MaxLength=254
	// +kubebuilder:validation:Pattern=`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`
	Address string `json:"address"`

	// Name is the display name used in the From header
	// Example: "Platform Breakglass", "Example Breakglass"
	// +optional
	// +kubebuilder:validation:MaxLength=100
	Name string `json:"name,omitempty"`
}

// RetryConfig defines retry and queue behavior
type RetryConfig struct {
	// Count is the number of retry attempts after initial send fails
	// Default: 3
	// +optional
	// +kubebuilder:default=3
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=10
	Count int `json:"count,omitempty"`

	// InitialBackoffMs is the initial backoff duration in milliseconds for exponential backoff
	// Subsequent retries double the backoff time
	// Default: 100ms
	// +optional
	// +kubebuilder:default=100
	// +kubebuilder:validation:Minimum=10
	// +kubebuilder:validation:Maximum=60000
	InitialBackoffMs int `json:"initialBackoffMs,omitempty"`

	// QueueSize is the maximum number of pending emails in the queue
	// Default: 1000
	// +optional
	// +kubebuilder:default=1000
	// +kubebuilder:validation:Minimum=10
	// +kubebuilder:validation:Maximum=10000
	QueueSize int `json:"queueSize,omitempty"`
}

// MailProviderStatus defines the observed state of MailProvider
type MailProviderStatus struct {
	// ObservedGeneration reflects the generation of the most recently observed MailProvider.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions represent the latest available observations of the MailProvider's state
	// +optional
	// +patchMergeKey=type
	// +patchStrategy=merge
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastHealthCheck is the timestamp of the last successful health check
	// +optional
	LastHealthCheck *metav1.Time `json:"lastHealthCheck,omitempty"`

	// LastSendAttempt is the timestamp of the last email send attempt
	// +optional
	LastSendAttempt *metav1.Time `json:"lastSendAttempt,omitempty"`

	// LastSendError contains the error message from the last failed send attempt
	// +optional
	LastSendError string `json:"lastSendError,omitempty"`
}

// MailProviderConditionType defines the type of condition for MailProvider status
type MailProviderConditionType string

const (
	// MailProviderConditionReady indicates the MailProvider is configured and ready
	MailProviderConditionReady MailProviderConditionType = "Ready"
	// MailProviderConditionHealthy indicates the MailProvider passed health checks
	MailProviderConditionHealthy MailProviderConditionType = "Healthy"
	// MailProviderConditionPasswordLoaded indicates the password was successfully loaded from secret
	MailProviderConditionPasswordLoaded MailProviderConditionType = "PasswordLoaded"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Host",type=string,JSONPath=`.spec.smtp.host`
// +kubebuilder:printcolumn:name="Port",type=integer,JSONPath=`.spec.smtp.port`
// +kubebuilder:printcolumn:name="Default",type=boolean,JSONPath=`.spec.default`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// MailProvider is the Schema for the mailproviders API
type MailProvider struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   MailProviderSpec   `json:"spec,omitempty"`
	Status MailProviderStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// MailProviderList contains a list of MailProvider
type MailProviderList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []MailProvider `json:"items"`
}

func init() {
	objects = append(objects, &MailProvider{}, &MailProviderList{})
}

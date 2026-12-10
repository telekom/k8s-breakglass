// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestAuditConfig_ValidateCreate_ValidConfig(t *testing.T) {
	ac := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-audit-config",
		},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{
					Name: "log-sink",
					Type: breakglassv1alpha1.AuditSinkTypeLog,
					Log:  &breakglassv1alpha1.LogSinkSpec{Level: "info"},
				},
			},
		},
	}

	warnings, err := (&AuditConfigCustomValidator{}).ValidateCreate(context.Background(), ac)
	assert.NoError(t, err)
	assert.Empty(t, warnings)
}

func TestAuditConfig_ValidateCreate_InvalidConfig(t *testing.T) {
	ac := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-audit-config",
		},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks:   []breakglassv1alpha1.AuditSinkConfig{}, // Empty sinks - should fail
		},
	}

	_, err := (&AuditConfigCustomValidator{}).ValidateCreate(context.Background(), ac)
	assert.Error(t, err)
}

func TestAuditConfig_ValidateCreate_MissingSinkType(t *testing.T) {
	ac := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "audit-missing-type"},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{Name: "sink-without-type"},
			},
		},
	}

	_, err := (&AuditConfigCustomValidator{}).ValidateCreate(context.Background(), ac)
	assert.Error(t, err)
}

func TestAuditConfig_ValidateUpdate_ValidConfig(t *testing.T) {
	oldAC := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-audit-config",
		},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{
					Name: "log-sink",
					Type: breakglassv1alpha1.AuditSinkTypeLog,
					Log:  &breakglassv1alpha1.LogSinkSpec{Level: "info"},
				},
			},
		},
	}

	newAC := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-audit-config",
		},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{
					Name: "log-sink-updated",
					Type: breakglassv1alpha1.AuditSinkTypeLog,
					Log:  &breakglassv1alpha1.LogSinkSpec{Level: "debug"},
				},
			},
		},
	}

	warnings, err := (&AuditConfigCustomValidator{}).ValidateUpdate(context.Background(), oldAC, newAC)
	assert.NoError(t, err)
	assert.Empty(t, warnings)
}

func TestAuditConfig_ValidateUpdate_MissingSinkName(t *testing.T) {
	oldObj := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "audit-old"},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{
					Name: "log-sink",
					Type: breakglassv1alpha1.AuditSinkTypeLog,
					Log:  &breakglassv1alpha1.LogSinkSpec{Level: "info"},
				},
			},
		},
	}
	newObj := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "audit-old"},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{
					Type: breakglassv1alpha1.AuditSinkTypeLog,
					Log:  &breakglassv1alpha1.LogSinkSpec{Level: "debug"},
				},
			},
		},
	}

	_, err := (&AuditConfigCustomValidator{}).ValidateUpdate(context.Background(), oldObj, newObj)
	assert.Error(t, err)
}

func TestAuditConfig_ValidateUpdate_InvalidConfig(t *testing.T) {
	oldAC := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-audit-config",
		},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{
					Name: "log-sink",
					Type: breakglassv1alpha1.AuditSinkTypeLog,
					Log:  &breakglassv1alpha1.LogSinkSpec{Level: "info"},
				},
			},
		},
	}

	newAC := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-audit-config",
		},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks:   []breakglassv1alpha1.AuditSinkConfig{}, // Empty sinks - invalid
		},
	}

	_, err := (&AuditConfigCustomValidator{}).ValidateUpdate(context.Background(), oldAC, newAC)
	assert.Error(t, err)
}

func TestAuditConfig_ValidateDelete(t *testing.T) {
	ac := &breakglassv1alpha1.AuditConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name: "test-audit-config",
		},
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{
				{Name: "log-sink", Type: breakglassv1alpha1.AuditSinkTypeLog},
			},
		},
	}

	warnings, err := (&AuditConfigCustomValidator{}).ValidateDelete(context.Background(), ac)
	assert.NoError(t, err)
	assert.Nil(t, warnings)
}

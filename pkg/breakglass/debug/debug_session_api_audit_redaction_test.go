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

package debug

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
)

func TestPublicDebugSessionOmitsAuditDestinations(t *testing.T) {
	session := &breakglassv1alpha1.DebugSession{
		Status: breakglassv1alpha1.DebugSessionStatus{
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{
				Audit: &breakglassv1alpha1.DebugSessionAuditConfig{
					Enabled:                 true,
					EnableTerminalRecording: true,
					EnableShellHistory:      true,
					RecordingRetention:      "90d",
					Destinations:            []breakglassv1alpha1.AuditDestination{{Type: "breakglass"}},
				},
			},
		},
	}
	original := session.DeepCopy()

	public := publicDebugSession(session)

	require.NotNil(t, public.Status.ResolvedTemplate)
	require.NotNil(t, public.Status.ResolvedTemplate.Audit)
	assert.Empty(t, public.Status.ResolvedTemplate.Audit.Destinations)
	assert.True(t, public.Status.ResolvedTemplate.Audit.Enabled)
	assert.True(t, public.Status.ResolvedTemplate.Audit.EnableTerminalRecording)
	assert.True(t, public.Status.ResolvedTemplate.Audit.EnableShellHistory)
	assert.Equal(t, "90d", public.Status.ResolvedTemplate.Audit.RecordingRetention)
	assert.Equal(t, original, session)
}

func TestPublicDebugSessionWithoutAudit(t *testing.T) {
	for _, session := range []*breakglassv1alpha1.DebugSession{
		{},
		{Status: breakglassv1alpha1.DebugSessionStatus{ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{}}},
	} {
		assert.Equal(t, *session, publicDebugSession(session))
	}
}

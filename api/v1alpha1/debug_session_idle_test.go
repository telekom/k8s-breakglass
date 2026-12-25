// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestStampDebugSessionRetentionTreatsZeroAsUnset(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, initial := range []*metav1.Time{nil, {}, {Time: now.Add(time.Minute)}} {
		status := DebugSessionStatus{
			State: DebugSessionStateTerminated, RetainedUntil: initial,
			ResolvedTemplate: &DebugSessionTemplateSpec{Constraints: &DebugSessionConstraints{RetainFor: "2h"}},
		}
		want := now.Add(2 * time.Hour)
		if initial != nil && !initial.IsZero() {
			want = initial.Time
		}
		StampDebugSessionRetention(&status, now)
		require.NotNil(t, status.RetainedUntil)
		require.Equal(t, want, status.RetainedUntil.Time)
		StampDebugSessionRetention(&status, now.Add(time.Hour))
		require.Equal(t, want, status.RetainedUntil.Time)
	}
}

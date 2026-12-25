// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/internal/ssatest"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestSSAEnvtestRotatedRefreshTokenConcurrentWriters(t *testing.T) {
	ctx := t.Context()
	apiClient := ssatest.Start(t)
	c := &ssatest.CountingClient{Client: apiClient}
	provider := NewOIDCTokenProvider(c, zap.NewNop().Sugar())
	config := &breakglassv1alpha1.OIDCAuthConfig{
		RefreshTokenSecretRef:  &breakglassv1alpha1.SecretKeyReference{Name: "rotation", Namespace: "default"},
		RotatedRefreshTokenKey: "rotated",
	}
	key := client.ObjectKey{Name: "rotation", Namespace: "default"}
	seed := func() {
		require.NoError(t, apiClient.Apply(ctx, corev1ac.Secret(key.Name, key.Namespace).
			WithLabels(map[string]string{"app.kubernetes.io/managed-by": "gitops"}).
			WithData(map[string][]byte{"token": []byte("seed")}), client.FieldOwner("gitops")))
	}
	read := func() (refreshTokenSource, *corev1.Secret) {
		source, secret, err := provider.readBestRefreshToken(ctx, config, "ignored")
		require.NoError(t, err)
		return source, secret
	}
	seed()
	original, _ := read()
	provider.persistRotatedRefreshToken(ctx, config, "ignored", &cachedToken{}, false, "first", original)
	first, live := read()
	require.Equal(t, "first", first.refreshToken)
	provider.persistRotatedRefreshToken(ctx, config, "ignored", &cachedToken{}, false, "first", first)
	provider.persistRotatedRefreshToken(ctx, config, "ignored", &cachedToken{}, false, "", first)
	require.EqualValues(t, 1, c.Patches.Load())

	// A concurrent rotation between the live read and the patch must win.
	c.BeforePatch = func(ctx context.Context, _ client.Object) {
		c.BeforePatch = nil
		live.Data["rotated"] = []byte("winner")
		require.NoError(t, apiClient.Update(ctx, live))
	}
	provider.persistRotatedRefreshToken(ctx, config, "ignored", &cachedToken{}, false, "late", first)
	winner, live := read()
	require.Equal(t, "winner", winner.refreshToken)
	require.EqualValues(t, 2, c.Patches.Load())

	// An unrelated write conflicts too, but the source is still current.
	c.BeforePatch = func(ctx context.Context, _ client.Object) {
		c.BeforePatch = nil
		live.Data["other"] = []byte("preserve")
		require.NoError(t, apiClient.Update(ctx, live))
	}
	provider.persistRotatedRefreshToken(ctx, config, "ignored", &cachedToken{}, false, "next", winner)
	next, live := read()
	require.Equal(t, "next", next.refreshToken)
	require.EqualValues(t, 4, c.Patches.Load())
	require.Equal(t, []byte("seed"), live.Data["token"])
	require.Equal(t, []byte("preserve"), live.Data["other"])
	require.Equal(t, "gitops", live.Labels["app.kubernetes.io/managed-by"])

	require.NoError(t, apiClient.Delete(ctx, live))
	provider.persistRotatedRefreshToken(ctx, config, "ignored", &cachedToken{}, false, "late", next)
	require.True(t, apierrors.IsNotFound(apiClient.Get(ctx, key, &corev1.Secret{})))
	seed()
	provider.persistRotatedRefreshToken(ctx, config, "ignored", &cachedToken{}, false, "late", original)
	_, replacement := read()
	require.NotEqual(t, live.UID, replacement.UID)
	require.NotContains(t, replacement.Data, "rotated")
}

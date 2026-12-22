// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"go.uber.org/zap/zaptest"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// TestSecretWatcherIgnoresControllerRotatedRefreshToken pins the review finding
// that persisting a replacement one-use refresh token bumped the tracked
// Secret's resource version, so the Secret watcher evicted the token and client
// the controller had just published.
func TestSecretWatcherIgnoresControllerRotatedRefreshToken(t *testing.T) {
	ctx := t.Context()
	grants := make(chan string, 8)
	idp := newRefreshTokenIDP(t, grants)

	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "spoke", UID: "spoke-uid"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			AuthType: breakglassv1alpha1.ClusterAuthTypeOIDC,
			OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
				IssuerURL: idp.URL, ClientID: "breakglass", Server: "https://spoke.example",
				RefreshTokenSecretRef:  &breakglassv1alpha1.SecretKeyReference{Namespace: "hub", Name: "tokens", Key: "seed"},
				RotatedRefreshTokenKey: "rotated",
			},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "tokens", UID: "tokens-uid"},
		Data:       map[string][]byte{"seed": []byte("seed")},
	}
	hub := fake.NewClientBuilder().WithScheme(testScheme()).WithObjects(cc, secret).Build()
	provider := NewClientProvider(hub, zaptest.NewLogger(t).Sugar())

	_, err := provider.GetRESTConfig(ctx, "hub/spoke")
	require.NoError(t, err)
	require.Equal(t, "seed", <-grants)

	var written corev1.Secret
	require.NoError(t, hub.Get(ctx, ctrlclient.ObjectKeyFromObject(secret), &written))
	require.Equal(t, "rotated-1", string(written.Data["rotated"]))
	require.NotEmpty(t, written.ResourceVersion)
	key := tokenCacheKey("hub", "spoke")
	require.NotNil(t, provider.oidcProvider.tokens[key])
	require.NotNil(t, provider.rest["hub/spoke"])

	meta := func(uid types.UID, resourceVersion string) *metav1.PartialObjectMetadata {
		return &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{
			Namespace: "hub", Name: "tokens", UID: uid, ResourceVersion: resourceVersion,
		}}
	}
	handler := secretInvalidationHandler(provider, nil)

	// The controller's own rotated-token write is not an external change.
	require.True(t, provider.oidcProvider.RotatedTokenWrite(written.UID, written.ResourceVersion))
	handler.OnUpdate(nil, meta(written.UID, written.ResourceVersion))
	require.NotNil(t, provider.oidcProvider.tokens[key], "own rotation must keep the credential generation")
	require.NotNil(t, provider.rest["hub/spoke"], "own rotation must keep the warm client")

	// A replacement Secret never reuses a recorded version, even though the
	// stored history belongs to another UID.
	require.False(t, provider.oidcProvider.RotatedTokenWrite("replacement-uid", written.ResourceVersion))

	// Any external write still invalidates the token and the client.
	written.Data["seed"] = []byte("rotated-externally")
	require.NoError(t, hub.Update(ctx, &written))
	require.False(t, provider.oidcProvider.RotatedTokenWrite(written.UID, written.ResourceVersion))
	handler.OnUpdate(nil, meta(written.UID, written.ResourceVersion))
	require.Nil(t, provider.oidcProvider.tokens[key])
	require.Nil(t, provider.rest["hub/spoke"])
}

// TestPrivilegedCredentialIdentityIgnoresRotatedTokenWrite pins that a
// controller-written rotated refresh token does not retire the
// terminal-recording credential generation or fail a privileged operation's
// input fence, while every real credential change still does.
func TestPrivilegedCredentialIdentityIgnoresRotatedTokenWrite(t *testing.T) {
	ctx := context.Background()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "refresh", UID: "refresh-uid"},
		Data:       map[string][]byte{"seed": []byte("seed"), "rotated": []byte("rotated-1")},
	}
	cli := fake.NewClientBuilder().WithScheme(identityScheme(t)).WithObjects(secret).Build()
	provider := NewClientProvider(cli, zaptest.NewLogger(t).Sugar())
	cc := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{Name: "spoke"}, Spec: breakglassv1alpha1.ClusterConfigSpec{
		OIDCAuth: &breakglassv1alpha1.OIDCAuthConfig{
			RefreshTokenSecretRef:  identityRef("refresh"),
			RotatedRefreshTokenKey: "rotated",
		},
	}}
	key := ctrlclient.ObjectKeyFromObject(secret)

	_, previous, err := provider.PrivilegedCredentialIdentity(ctx, cc)
	require.NoError(t, err)
	inputs, err := provider.capturePrivilegedInputVersions(ctx, cc)
	require.NoError(t, err)

	// The controller's own replacement of the one-use token changes only the
	// rotated key.
	var stored corev1.Secret
	require.NoError(t, cli.Get(ctx, key, &stored))
	stored.Data["rotated"] = []byte("rotated-2")
	require.NoError(t, cli.Update(ctx, &stored))
	_, rotated, err := provider.PrivilegedCredentialIdentity(ctx, cc)
	require.NoError(t, err)
	require.Equal(t, previous, rotated, "a rotated one-use token is not a credential change")
	rotatedInputs, err := provider.capturePrivilegedInputVersions(ctx, cc)
	require.NoError(t, err)
	require.Equal(t, inputs, rotatedInputs, "the privileged input fence must ignore the rotated key")

	// A changed seed refresh token is a credential change.
	stored.Data["seed"] = []byte("new-seed")
	require.NoError(t, cli.Update(ctx, &stored))
	_, seedChanged, err := provider.PrivilegedCredentialIdentity(ctx, cc)
	require.NoError(t, err)
	require.NotEqual(t, rotated, seedChanged)
	seedInputs, err := provider.capturePrivilegedInputVersions(ctx, cc)
	require.NoError(t, err)
	require.NotEqual(t, rotatedInputs, seedInputs)

	// A replacement Secret is a new identity even with identical data.
	require.NoError(t, cli.Delete(ctx, &stored))
	require.NoError(t, cli.Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "hub", Name: "refresh", UID: "replacement-uid"},
		Data:       map[string][]byte{"seed": []byte("new-seed"), "rotated": []byte("rotated-2")},
	}))
	_, replaced, err := provider.PrivilegedCredentialIdentity(ctx, cc)
	require.NoError(t, err)
	require.NotEqual(t, seedChanged, replaced, "a replaced Secret has a new credential identity")
}

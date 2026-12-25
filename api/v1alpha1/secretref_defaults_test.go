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
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResolveSecretKey(t *testing.T) {
	assert.Equal(t, "explicit", ResolveSecretKey(&SecretKeyReference{Key: "explicit"}, "fb"))
	assert.Equal(t, "fb", ResolveSecretKey(&SecretKeyReference{}, "fb"))
	assert.Equal(t, "fb", ResolveSecretKey(nil, "fb"))
}

func TestReservedRefreshTokenKeys(t *testing.T) {
	// An explicit key is authoritative: only it is reserved, so an operator can
	// still use "token" or "value" as the rotated key alongside an explicit seed
	// key — exactly today's behaviour.
	assert.Equal(t, []string{"seed"}, ReservedRefreshTokenKeys(&SecretKeyReference{Key: "seed"}))

	// With the key omitted both defaults are reserved: "token" because the
	// runtime uses it, "value" because admission already rejected it and this
	// check must never become looser.
	assert.Equal(t, []string{DefaultRefreshTokenSecretKey, DefaultSecretKey},
		ReservedRefreshTokenKeys(&SecretKeyReference{}))
	assert.Equal(t, []string{DefaultRefreshTokenSecretKey, DefaultSecretKey},
		ReservedRefreshTokenKeys(nil))
}

// TestCASecretKeyConstantsAreConsistent documents the invariant that broke:
// the key TOFU writes and the canonical key a read resolves to must be
// identical, and the legacy read key must be the generic default.
func TestCASecretKeyConstantsAreConsistent(t *testing.T) {
	assert.Equal(t, "ca.crt", DefaultCASecretKey)
	assert.Equal(t, "value", DefaultSecretKey)
	assert.Equal(t, DefaultSecretKey, LegacyCASecretKey)
	assert.NotEqual(t, DefaultCASecretKey, LegacyCASecretKey)
	assert.Equal(t, "token", DefaultRefreshTokenSecretKey)
}

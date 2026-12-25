// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSARSlots(t *testing.T) {
	var slots sarSlots
	var releases []func()
	fill := func(cluster string, main bool) (count int) {
		for {
			release, ok := slots.acquire(cluster, main)
			if !ok {
				return count
			}
			releases = append(releases, release)
			count++
		}
	}
	require.Equal(t, 32, fill("a", true), "one cluster gets half")
	require.Equal(t, 24, fill("b", true), "the main listener gets 56")
	require.Zero(t, fill("c", true))
	require.Equal(t, 8, fill("c", false), "the dedicated listener keeps 8")
	require.Zero(t, fill("d", false))

	for _, release := range releases {
		release()
	}
	require.Zero(t, slots.total)
	require.Zero(t, slots.main)
	require.Empty(t, slots.perCluster, "names from the URL must not accumulate")
	for i := range 64 {
		_, ok := slots.acquire(strconv.Itoa(i), false)
		require.True(t, ok, "the dedicated listener can use all 64")
	}
}

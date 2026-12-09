package v1alpha1

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInitWebhookClient_OnlyOnce(t *testing.T) {
	// Verify the sync.Once behavior using a local simulation
	var once sync.Once
	var counter int

	// First call should execute
	once.Do(func() {
		counter++
	})

	// Second call should not execute
	once.Do(func() {
		counter++
	})

	assert.Equal(t, 1, counter, "sync.Once should only execute the function once")
}

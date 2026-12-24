// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	// One unresponsive spoke must not take the slots of all others.
	maxInFlightSARsPerCluster = maxInFlightSARs / 2

	// Bodies are read before a request takes a slot, so stalled uploads cannot
	// block authorization. Only larger bodies need one of a few upload slots.
	smallSARBodySize   = 16 << 10
	maxLargeSARUploads = 8
	sarBodyReadTimeout = 5 * time.Second
)

// sarSlots counts the SubjectAccessReviews being authorized.
type sarSlots struct {
	mu          sync.Mutex
	total, main int
	perCluster  map[string]int
}

// acquire takes a slot without waiting. The caller must call release if ok.
func (s *sarSlots) acquire(cluster string, main bool) (release func(), ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= maxInFlightSARs || s.perCluster[cluster] >= maxInFlightSARsPerCluster ||
		(main && s.main >= maxInFlightSARs-dedicatedSARReserve) {
		return nil, false
	}
	if s.perCluster == nil {
		s.perCluster = map[string]int{}
	}
	s.add(cluster, main, 1)
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.add(cluster, main, -1)
	}, true
}

func (s *sarSlots) add(cluster string, main bool, n int) {
	s.total += n
	if main {
		s.main += n
	}
	s.perCluster[cluster] += n
	if s.perCluster[cluster] == 0 {
		delete(s.perCluster, cluster) // names come from the URL
	}
}

var errTooManyLargeSARs = errors.New("too many concurrent large SubjectAccessReview uploads")

func (wc *WebhookController) readSARBody(c *gin.Context) ([]byte, error) {
	// Not every test writer supports deadlines; the server's ReadTimeout still applies.
	rc := http.NewResponseController(c.Writer)
	hasDeadline := rc.SetReadDeadline(time.Now().Add(sarBodyReadTimeout)) == nil

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxSARBodySize)
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, smallSARBodySize+1))
	if err == nil && len(body) > smallSARBodySize {
		defer wc.largeSARUploads.Add(-1)
		if wc.largeSARUploads.Add(1) > maxLargeSARUploads {
			return nil, errTooManyLargeSARs
		}
		var rest []byte
		rest, err = io.ReadAll(c.Request.Body)
		body = append(body, rest...)
	}
	// Keep the deadline after an error: net/http may still drain the body.
	if err == nil && hasDeadline {
		// net/http watches the connection for the rest of the request. An expired
		// deadline would cancel the request context.
		err = rc.SetReadDeadline(time.Time{})
	}
	return body, err
}

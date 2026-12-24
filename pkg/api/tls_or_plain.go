// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bufio"
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/telekom/k8s-breakglass/pkg/config"
)

// tlsRecordTypeHandshake is the first byte of every TLS connection: the
// record type of the ClientHello (RFC 8446, section 5.1).
const tlsRecordTypeHandshake = 0x16

// tlsOrPlainFirstByteTimeout bounds how long a new connection may take to send
// its first byte before the listener closes it. A variable for tests.
var tlsOrPlainFirstByteTimeout = 10 * time.Second

// listenAndServeTLSOrPlain serves srv on cfg.ListenAddress with TLS and plain
// HTTP on the same port (server.tlsAcceptPlainHTTP). srv.TLSConfig is the
// policy that ListenAndServeTLS would use.
func listenAndServeTLSOrPlain(srv *http.Server, cfg config.Server) error {
	ln, err := net.Listen("tcp", cmp.Or(cfg.ListenAddress, ":https")) // the default of ListenAndServeTLS
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	return serveTLSOrPlain(srv, ln, cfg)
}

// serveTLSOrPlain serves srv on ln. Like ServeTLS it loads the certificate
// files when they are not reloaded, and offers HTTP/2 and HTTP/1.1.
func serveTLSOrPlain(srv *http.Server, ln net.Listener, cfg config.Server) error {
	tlsCfg := srv.TLSConfig.Clone()
	if cfg.TLSReloadDisabled {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("load server certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if len(tlsCfg.NextProtos) == 0 {
		tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	}
	// http.Server enables HTTP/2 for TLS connections when its TLSConfig
	// offers h2.
	srv.TLSConfig = tlsCfg
	return srv.Serve(newTLSOrPlainListener(ln, tlsCfg))
}

// tlsOrPlainListener returns each accepted connection as a *tls.Conn when its
// first byte starts a TLS handshake and unchanged otherwise, so that
// http.Server serves TLS (with ALPN and Request.TLS) and plain HTTP on one
// port. The first byte is read off the accept loop: a client that sends
// nothing blocks only its own connection, until tlsOrPlainFirstByteTimeout.
type tlsOrPlainListener struct {
	net.Listener
	config *tls.Config
	conns  chan acceptResult
	done   chan struct{}
	once   sync.Once
}

type acceptResult struct {
	conn net.Conn
	err  error
}

func newTLSOrPlainListener(inner net.Listener, config *tls.Config) *tlsOrPlainListener {
	l := &tlsOrPlainListener{
		Listener: inner,
		config:   config,
		conns:    make(chan acceptResult),
		done:     make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *tlsOrPlainListener) acceptLoop() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.conns <- acceptResult{err: err}:
			case <-l.done:
				return
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // http.Server retries after a temporary error
		}
		go l.classify(conn)
	}
}

func (l *tlsOrPlainListener) classify(conn net.Conn) {
	r := bufio.NewReaderSize(conn, 16) // holds only the peeked byte; larger reads bypass it
	if err := conn.SetReadDeadline(time.Now().Add(tlsOrPlainFirstByteTimeout)); err != nil {
		_ = conn.Close()
		return
	}
	first, err := r.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return
	}
	var c net.Conn = &peekedConn{Conn: conn, r: r}
	if first[0] == tlsRecordTypeHandshake {
		c = tls.Server(c, l.config)
	}
	select {
	case l.conns <- acceptResult{conn: c}:
	case <-l.done:
		_ = c.Close()
	}
}

// Accept returns the next classified connection.
func (l *tlsOrPlainListener) Accept() (net.Conn, error) {
	select {
	case res := <-l.conns:
		return res.conn, res.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops accepting. A connection that is still being classified is closed
// when it sends its first byte, at the latest after tlsOrPlainFirstByteTimeout.
func (l *tlsOrPlainListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// peekedConn reads through the buffer that holds the peeked first byte.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

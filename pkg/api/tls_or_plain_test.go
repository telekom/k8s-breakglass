// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zaptest"

	"github.com/telekom/k8s-breakglass/pkg/config"
)

// serverCertFiles writes a server certificate of ca for 127.0.0.1 and
// returns the certificate and key file paths.
func (ca testCA) serverCertFiles(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certFile, keyFile
}

// startTLSOrPlain serves a handler that reports the protocol and whether the
// request came over TLS, the way api.serve does with tlsAcceptPlainHTTP.
func startTLSOrPlain(t *testing.T, reloadDisabled bool) (addr string, ca testCA, srv *http.Server, served chan error) {
	t.Helper()
	ca = newTestCA(t, "server-ca")
	certFile, keyFile := ca.serverCertFiles(t)
	cfg := config.Server{TLSCertFile: certFile, TLSKeyFile: keyFile, TLSAcceptPlainHTTP: true, TLSReloadDisabled: reloadDisabled}
	tlsCfg, err := serverTLSConfig(cfg)
	require.NoError(t, err)
	if !reloadDisabled {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		require.NoError(t, err)
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	srv = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         tlsCfg,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "%s tls=%t", r.Proto, r.TLS != nil)
		}),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	served = make(chan error, 1)
	go func() { served <- serveTLSOrPlain(srv, ln, cfg) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String(), ca, srv, served
}

func get(t *testing.T, client *http.Client, url string) string {
	t.Helper()
	resp, err := client.Get(url)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return string(body)
}

func tlsClient(ca testCA, h2 bool) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: h2,
	}}
}

func TestServeTLSOrPlain(t *testing.T) {
	for _, reloadDisabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("tlsReloadDisabled=%t", reloadDisabled), func(t *testing.T) {
			addr, ca, _, _ := startTLSOrPlain(t, reloadDisabled)
			plain := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
			assert.Equal(t, "HTTP/1.1 tls=false", get(t, plain, "http://"+addr+"/"))
			assert.Equal(t, "HTTP/1.1 tls=true", get(t, tlsClient(ca, false), "https://"+addr+"/"))
			assert.Equal(t, "HTTP/2.0 tls=true", get(t, tlsClient(ca, true), "https://"+addr+"/"))
		})
	}
}

// Server.serve accepts plain HTTP on the HTTPS port only with the option, and
// the option keeps the certificate reload.
func TestServePlainHTTPNeedsOption(t *testing.T) {
	for _, accept := range []bool{false, true} {
		t.Run(fmt.Sprintf("tlsAcceptPlainHTTP=%t", accept), func(t *testing.T) {
			ca := newTestCA(t, "server-ca")
			certFile, keyFile := ca.serverCertFiles(t)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			addr := ln.Addr().String()
			require.NoError(t, ln.Close())
			cfg := config.Server{ListenAddress: addr, TLSCertFile: certFile, TLSKeyFile: keyFile, TLSAcceptPlainHTTP: accept}
			srv := newHTTPServer(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, "%s tls=%t", r.Proto, r.TLS != nil)
			}))
			served := make(chan error, 1)
			go func() { served <- (&Server{log: zaptest.NewLogger(t)}).serve(srv, cfg, "main") }()
			t.Cleanup(func() {
				_ = srv.Close()
				assert.NoError(t, <-served)
			})
			require.Eventually(t, func() bool {
				conn, err := net.Dial("tcp", addr)
				if err == nil {
					_ = conn.Close()
				}
				return err == nil
			}, 5*time.Second, 10*time.Millisecond)

			assert.Equal(t, "HTTP/2.0 tls=true", get(t, tlsClient(ca, true), "https://"+addr+"/"))
			plain := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
			if !accept {
				resp, err := plain.Get("http://" + addr + "/")
				require.NoError(t, err)
				_ = resp.Body.Close()
				assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
				return
			}
			assert.Equal(t, "HTTP/1.1 tls=false", get(t, plain, "http://"+addr+"/"))

			newCA := newTestCA(t, "new-server-ca")
			newCertFile, newKeyFile := newCA.serverCertFiles(t)
			require.NoError(t, os.Rename(newKeyFile, keyFile))
			require.NoError(t, os.Rename(newCertFile, certFile))
			require.Eventually(t, func() bool {
				resp, err := tlsClient(newCA, true).Get("https://" + addr + "/")
				if err == nil {
					_ = resp.Body.Close()
				}
				return err == nil
			}, 30*time.Second, 200*time.Millisecond, "the listener serves the rotated certificate")
		})
	}
}

// A TLS client still verifies the server: the listener does not weaken TLS.
func TestServeTLSOrPlainKeepsServerCertificate(t *testing.T) {
	addr, _, _, _ := startTLSOrPlain(t, false)
	resp, err := tlsClient(newTestCA(t, "other-ca"), false).Get("https://" + addr + "/")
	if resp != nil {
		_ = resp.Body.Close()
	}
	var unknownAuthority x509.UnknownAuthorityError
	require.ErrorAs(t, err, &unknownAuthority)
}

// A connection that sends nothing is closed after the first-byte timeout and
// does not block other connections.
func TestServeTLSOrPlainSilentConnection(t *testing.T) {
	old := tlsOrPlainFirstByteTimeout
	tlsOrPlainFirstByteTimeout = 2 * time.Second
	t.Cleanup(func() { tlsOrPlainFirstByteTimeout = old })
	addr, ca, _, _ := startTLSOrPlain(t, false)

	silent, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = silent.Close() }()
	start := time.Now()
	assert.Equal(t, "HTTP/1.1 tls=true", get(t, tlsClient(ca, false), "https://"+addr+"/"))
	assert.Less(t, time.Since(start), tlsOrPlainFirstByteTimeout/2, "the silent connection does not block others")

	require.NoError(t, silent.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = silent.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "the listener closes a connection that sends no first byte")
}

func TestServeTLSOrPlainShutdown(t *testing.T) {
	addr, _, srv, served := startTLSOrPlain(t, false)
	require.NoError(t, srv.Close())
	select {
	case err := <-served:
		assert.True(t, errors.Is(err, http.ErrServerClosed), "Serve returns ErrServerClosed, got %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
	_, err := net.DialTimeout("tcp", addr, time.Second)
	assert.Error(t, err, "the port is closed")
}

func TestServeTLSOrPlainBadCertificateFiles(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{ReadHeaderTimeout: time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	err = serveTLSOrPlain(srv, ln, config.Server{TLSCertFile: "/nonexistent/tls.crt", TLSKeyFile: "/nonexistent/tls.key", TLSReloadDisabled: true})
	require.ErrorContains(t, err, "load server certificate")
	_, err = net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	assert.Error(t, err, "the listener is closed on error")
}

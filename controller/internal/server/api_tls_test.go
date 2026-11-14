// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dsx-ai-factory/nvke/controller/internal/config"
	"github.com/dsx-ai-factory/nvke/controller/internal/server"
	"github.com/dsx-ai-factory/nvke/controller/internal/testutil"
)

// TestControllerAPIServesTLSWhenConfigured serves the API the way the worker
// does (ServeTLS with the configured cert and key when TLS is set, plain Serve
// otherwise) and calls /healthz as a real client would.
func TestControllerAPIServesTLSWhenConfigured(t *testing.T) {
	pki := newTestPKI(t)

	tests := []struct {
		name       string
		tls        bool
		clientCA   bool
		clientCert bool
		wantErr    bool
	}{
		{name: "no TLS settings serve plain HTTP"},
		{name: "cert and key serve HTTPS", tls: true},
		{name: "client CA rejects a caller without a certificate", tls: true, clientCA: true, wantErr: true},
		{name: "client CA accepts a CA-signed client certificate", tls: true, clientCA: true, clientCert: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// ParseConfigFromEnv only requires the path to be set; it does not read the file.
			t.Setenv("CONTROLLER_CONFIG_PATH", "unused.yaml")
			if tt.tls {
				t.Setenv("SERVER_TLS_CERT_FILE", pki.serverCert)
				t.Setenv("SERVER_TLS_KEY_FILE", pki.serverKey)
			}
			if tt.clientCA {
				t.Setenv("SERVER_TLS_CLIENT_CA_FILE", pki.caCert)
			}
			cfg, err := config.ParseConfigFromEnv()
			require.NoError(t, err)
			cfg.ProfilesDir = "./profiles"

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			srv, err := server.NewServer(cfg, logger, &testutil.MockDB{}, nil, nil, nil)
			require.NoError(t, err)

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() {
				if tt.tls {
					done <- srv.ServeTLS(ln, pki.serverCert, pki.serverKey)
				} else {
					done <- srv.Serve(ln)
				}
			}()
			t.Cleanup(func() {
				require.NoError(t, srv.Close())
				assert.True(t, errors.Is(<-done, http.ErrServerClosed))
			})

			scheme := "http"
			transport := &http.Transport{}
			if tt.tls {
				scheme = "https"
				transport.TLSClientConfig = &tls.Config{RootCAs: pki.pool, MinVersion: tls.VersionTLS12}
				if tt.clientCert {
					transport.TLSClientConfig.Certificates = []tls.Certificate{pki.client}
				}
			}
			c := &http.Client{Transport: transport, Timeout: 10 * time.Second}
			t.Cleanup(transport.CloseIdleConnections)

			resp, err := c.Get(scheme + "://" + ln.Addr().String() + "/healthz")
			if tt.wantErr {
				if err == nil {
					resp.Body.Close()
				}
				require.Error(t, err, "a caller without a client certificate must fail the TLS handshake, got HTTP response")
				return
			}
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		})
	}
}

type testPKI struct {
	caCert, serverCert, serverKey string
	pool                          *x509.CertPool
	client                        tls.Certificate
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	issue := func(serial int64, usage x509.ExtKeyUsage) ([]byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{usage},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		require.NoError(t, err)
		keyDER, err := x509.MarshalECPrivateKey(key)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}

	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, data, 0o600))
		return p
	}

	pki := testPKI{pool: x509.NewCertPool()}
	pki.pool.AddCert(ca)
	pki.caCert = write("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	srvPEM, srvKey := issue(2, x509.ExtKeyUsageServerAuth)
	pki.serverCert = write("tls.crt", srvPEM)
	pki.serverKey = write("tls.key", srvKey)
	cliPEM, cliKey := issue(3, x509.ExtKeyUsageClientAuth)
	pki.client, err = tls.X509KeyPair(cliPEM, cliKey)
	require.NoError(t, err)
	return pki
}

// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/dsx-ai-factory/nvke/controller/internal/config"
	"github.com/dsx-ai-factory/nvke/controller/internal/db"
)

// fakeWorkloadAPI serves one X.509 SVID per FetchX509SVID stream and counts
// how many streams were opened and how many are still open.
type fakeWorkloadAPI struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	resp   *workload.X509SVIDResponse
	opened atomic.Int32
	open   atomic.Int32
}

func (s *fakeWorkloadAPI) FetchX509SVID(_ *workload.X509SVIDRequest, stream grpc.ServerStreamingServer[workload.X509SVIDResponse]) error {
	s.opened.Add(1)
	s.open.Add(1)
	defer s.open.Add(-1)
	if err := stream.Send(s.resp); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func newFakeWorkloadAPI(t *testing.T) *fakeWorkloadAPI {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		URIs: []*url.URL{{Scheme: "spiffe", Host: "example.org"}}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	id := &url.URL{Scheme: "spiffe", Host: "example.org", Path: "/controller"}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		URIs: []*url.URL{id}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	return &fakeWorkloadAPI{resp: &workload.X509SVIDResponse{Svids: []*workload.X509SVID{{
		SpiffeId: id.String(), X509Svid: leafDER, X509SvidKey: keyDER, Bundle: caDER,
	}}}}
}

func (s *fakeWorkloadAPI) serve(t *testing.T, sock string) {
	t.Helper()
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	srv := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(srv, s)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
}

func TestTransportSharesSpiffeSourceAcrossDials(t *testing.T) {
	tests := []struct {
		name string
		// startAfterTransport starts the Workload API only after NewTransport
		// returns, so the source must be created by a later dial.
		startAfterTransport bool
		dials               int
		// cancelTransport cancels the transport context after the dials.
		cancelTransport bool
		wantOpened      int32
	}{
		{name: "five dials share one source", dials: 5, wantOpened: 1},
		{name: "source unavailable at startup is created on a later dial", startAfterTransport: true, dials: 3, wantOpened: 1},
		{name: "closing the transport context closes the source", dials: 2, cancelTransport: true, wantOpened: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := newFakeWorkloadAPI(t)
			sock := filepath.Join(t.TempDir(), "agent.sock")
			if !tt.startAfterTransport {
				api.serve(t, sock)
			}

			dialCtx, cancelDial := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancelDial()
			transportCtx, cancelTransport := context.WithCancel(dialCtx)
			defer cancelTransport()

			cfg := config.Config{
				SpiffeEnabled:            true,
				SpiffeEndpointSocket:     "unix://" + sock,
				SpireAgentStartupTimeout: 200 * time.Millisecond,
			}
			cfg.NodeAgent.Port = "9443"
			transport, err := NewTransport(transportCtx, cfg, "example.org", nil)
			require.NoError(t, err)
			if tt.startAfterTransport {
				api.serve(t, sock)
			}

			node := db.Node{IP: "127.0.0.1", SpiffeEnabled: true}
			for range tt.dials {
				conn, cleanup, err := transport.Dial(dialCtx, node)
				require.NoError(t, err)
				require.NotNil(t, conn)
				t.Cleanup(cleanup)
			}
			require.Equal(t, tt.wantOpened, api.opened.Load(), "FetchX509SVID streams opened across %d dials", tt.dials)

			if tt.cancelTransport {
				cancelTransport()
				require.Eventually(t, func() bool { return api.open.Load() == 0 }, 5*time.Second, 10*time.Millisecond,
					"shared source still streaming after the transport context was cancelled")
				_, _, err := transport.Dial(dialCtx, node)
				require.Error(t, err, "dial after the transport context was cancelled")
			}
		})
	}
}

// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package config_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dsx-ai-factory/nvke/controller/internal/config"
)

// Validate rejects an API TLS setup the server could not start with: a cert
// without its key (or the reverse), or a client CA without a server cert.
func TestValidateRejectsIncompleteAPITLSSettings(t *testing.T) {
	t.Parallel()

	base := config.Config{
		CertRenewalInterval:           12 * time.Hour,
		CertRenewalThresholdDays:      30,
		CertificateInspectionInterval: time.Hour,
		CertificateObservationMaxAge:  3 * time.Hour,
		CertificateWarningDays:        45,
		MetricsListenAddress:          "127.0.0.1:9090",
		SpireServerAPIAddress:         "spire-server.spire-server.svc.cluster.local:8081",
		SpireJoinTokenTTL:             time.Hour,
		NodeAgent:                     config.NodeAgentConfig{SpireAttestationMethod: config.SpireAttestationMethodTPM},
		DBConnectionString:            "postgres://postgres:postgres@localhost:5432/postgres?sslmode=disable",
	}

	tests := []struct {
		name, cert, key, clientCA string
		wantErr                   string
	}{
		{name: "no TLS settings"},
		{name: "cert and key", cert: "tls.crt", key: "tls.key"},
		{name: "cert, key and client CA", cert: "tls.crt", key: "tls.key", clientCA: "ca.crt"},
		{name: "cert without key", cert: "tls.crt", wantErr: "SERVER_TLS_KEY_FILE"},
		{name: "key without cert", key: "tls.key", wantErr: "SERVER_TLS_CERT_FILE"},
		{name: "client CA without cert and key", clientCA: "ca.crt", wantErr: "SERVER_TLS_CLIENT_CA_FILE"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := base
			cfg.ServerTLSCertFile = tt.cert
			cfg.ServerTLSKeyFile = tt.key
			cfg.ServerTLSClientCAFile = tt.clientCA

			err := cfg.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

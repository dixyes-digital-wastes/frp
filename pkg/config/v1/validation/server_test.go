// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package validation

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func TestValidateServerConfigMaxPoolCount(t *testing.T) {
	for _, tc := range []struct {
		name         string
		maxPoolCount int64
		wantErr      bool
	}{
		{name: "negative", maxPoolCount: -1, wantErr: true},
		{name: "zero", maxPoolCount: 0},
		{name: "positive", maxPoolCount: 5},
		{name: "maximum int64", maxPoolCount: math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
			cfg.Transport.MaxPoolCount = tc.maxPoolCount
			require.NoError(t, cfg.Complete())

			_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
			if tc.wantErr {
				require.ErrorContains(t, err, "invalid transport.maxPoolCount")
				require.ErrorContains(t, err, "must be non-negative")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateServerConfigTransportTLSCertKeyPair(t *testing.T) {
	for _, tc := range []struct {
		name     string
		certFile string
		keyFile  string
		wantErr  bool
	}{
		{name: "both empty"},
		{name: "both set", certFile: "/tmp/cert.pem", keyFile: "/tmp/key.pem"},
		{name: "cert only", certFile: "/tmp/cert.pem", wantErr: true},
		{name: "key only", keyFile: "/tmp/key.pem", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
			cfg.Transport.TLS.CertFile = tc.certFile
			cfg.Transport.TLS.KeyFile = tc.keyFile
			if tc.certFile != "" && tc.keyFile != "" {
				cfg.Transport.TLS.Force = true
			}
			require.NoError(t, cfg.Complete())

			_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
			if tc.wantErr {
				require.ErrorContains(t, err, "must be set together")
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidateServerConfigTransportTLSForceWithCert(t *testing.T) {
	cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
	cfg.Transport.TLS.CertFile = "/tmp/cert.pem"
	cfg.Transport.TLS.KeyFile = "/tmp/key.pem"
	require.NoError(t, cfg.Complete())

	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "transport.tls.force must be true")

	cfg.Transport.TLS.Force = true
	_, err = NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
}

func TestValidateServerConfigMaxConnections(t *testing.T) {
	cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
	cfg.Transport.MaxConnections = -1
	require.NoError(t, cfg.Complete())

	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "invalid transport.maxConnections")
}

func TestValidateServerConfigRequiresNewWorkConnScope(t *testing.T) {
	cfg := &v1.ServerConfig{Auth: v1.AuthServerConfig{Method: v1.AuthMethodToken, Token: "secret"}}
	require.NoError(t, cfg.Complete())

	warnings, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
	require.ErrorContains(t, warnings, "should include NewWorkConns")

	cfg.Auth.AdditionalScopes = []v1.AuthScope{v1.AuthScopeNewWorkConns}
	warnings, err = NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
	require.NoError(t, warnings)
}

func TestValidateServerConfigMaxProxiesPerClient(t *testing.T) {
	cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
	cfg.MaxProxiesPerClient = -1
	require.NoError(t, cfg.Complete())

	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "invalid maxProxiesPerClient")
}

func TestValidateServerConfigMaxLoginRate(t *testing.T) {
	cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
	cfg.Transport.MaxLoginRate = -1
	require.NoError(t, cfg.Complete())

	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "invalid transport.maxLoginRate")
}

func TestValidateServerConfigRequireWireProtocol(t *testing.T) {
	cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
	cfg.Transport.RequireWireProtocol = "v3"
	require.NoError(t, cfg.Complete())

	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "requireWireProtocol")

	cfg.Transport.RequireWireProtocol = "v2"
	_, err = NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
}

// Copyright 2023 The frp Authors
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

package v1

import (
	"testing"

	"github.com/samber/lo"
	"github.com/stretchr/testify/require"
)

func TestServerConfigComplete(t *testing.T) {
	require := require.New(t)
	c := &ServerConfig{}
	err := c.Complete()
	require.NoError(err)

	require.EqualValues("token", c.Auth.Method)
	require.Equal(true, lo.FromPtr(c.Transport.TCPMux))
	require.Equal(false, lo.FromPtr(c.DetailedErrorsToClient))
	require.EqualValues(100, c.Transport.MaxLoginRate)
}

func TestAuthServerConfig_Complete(t *testing.T) {
	require := require.New(t)
	cfg := &AuthServerConfig{}
	err := cfg.Complete()
	require.NoError(err)
	require.EqualValues("token", cfg.Method)
}

func TestAuthServerConfig_CompleteEnforcesNewWorkConnsForToken(t *testing.T) {
	require := require.New(t)

	cfg := &AuthServerConfig{Token: "secret"}
	require.NoError(cfg.Complete())
	require.Contains(cfg.AdditionalScopes, AuthScopeNewWorkConns)

	// Idempotent: completing twice must not duplicate the scope.
	require.NoError(cfg.Complete())
	require.Len(lo.Filter(cfg.AdditionalScopes, func(s AuthScope, _ int) bool {
		return s == AuthScopeNewWorkConns
	}), 1)

	// Explicit user-provided scopes are preserved.
	cfg = &AuthServerConfig{Token: "secret", AdditionalScopes: []AuthScope{AuthScopeHeartBeats}}
	require.NoError(cfg.Complete())
	require.Contains(cfg.AdditionalScopes, AuthScopeHeartBeats)
	require.Contains(cfg.AdditionalScopes, AuthScopeNewWorkConns)

	// Non-token methods are not altered.
	cfg = &AuthServerConfig{Method: AuthMethodOIDC}
	require.NoError(cfg.Complete())
	require.NotContains(cfg.AdditionalScopes, AuthScopeNewWorkConns)
}

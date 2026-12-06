package validation

import (
	"testing"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func TestValidateServerConfigRejectsUnauthenticatedRemoteAdmin(t *testing.T) {
	cfg := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
	cfg.WebServer = v1.WebServerConfig{Addr: "0.0.0.0", Port: 7500}
	require.NoError(t, cfg.Complete())
	cfg.WebServer.Addr = "0.0.0.0"

	_, err := NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.ErrorContains(t, err, "requires authentication")

	cfg.WebServer.User, cfg.WebServer.Password = "admin", "admin"
	_, err = NewConfigValidator(nil).ValidateServerConfig(cfg)
	require.NoError(t, err)
}

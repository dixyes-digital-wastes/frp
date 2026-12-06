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

package validation

import (
	"fmt"
	"slices"

	"github.com/samber/lo"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/proto/wire"
)

func (v *ConfigValidator) ValidateServerConfig(c *v1.ServerConfig) (Warning, error) {
	var (
		warnings Warning
		errs     error
	)
	if !slices.Contains(SupportedAuthMethods, c.Auth.Method) {
		errs = AppendError(errs, fmt.Errorf("invalid auth method, optional values are %v", SupportedAuthMethods))
	}
	if !lo.Every(SupportedAuthAdditionalScopes, c.Auth.AdditionalScopes) {
		errs = AppendError(errs, fmt.Errorf("invalid auth additional scopes, optional values are %v", SupportedAuthAdditionalScopes))
	}
	if c.Auth.Method == v1.AuthMethodToken &&
		(c.Auth.Token != "" || c.Auth.TokenSource != nil) &&
		!lo.Contains(c.Auth.AdditionalScopes, v1.AuthScopeNewWorkConns) {
		warnings = AppendError(warnings, fmt.Errorf("auth.additionalScopes should include NewWorkConns for token auth"))
	}
	if c.Auth.Method == v1.AuthMethodOIDC {
		if c.Auth.OIDC.Audience == "" {
			errs = AppendError(errs, fmt.Errorf("auth.oidc.audience is required"))
		}
		if c.Auth.OIDC.Issuer == "" {
			errs = AppendError(errs, fmt.Errorf("auth.oidc.issuer is required"))
		}
		if c.Auth.OIDC.SkipExpiryCheck {
			warnings = AppendError(warnings, fmt.Errorf("auth.oidc.skipExpiryCheck disables token expiration checks"))
		}
		if c.Auth.OIDC.SkipIssuerCheck {
			warnings = AppendError(warnings, fmt.Errorf("auth.oidc.skipIssuerCheck disables issuer verification"))
		}
	}

	errs = AppendError(errs, v.validateAuthTokenSource(c.Auth.Token, c.Auth.TokenSource))

	if err := validateLogConfig(&c.Log); err != nil {
		errs = AppendError(errs, err)
	}

	if err := validateWebServerConfig(&c.WebServer); err != nil {
		errs = AppendError(errs, err)
	}
	if err := validateMetricsServerConfig(&c.MetricsServer, &c.WebServer); err != nil {
		errs = AppendError(errs, err)
	}
	if c.Transport.TLS.UseSystemCa {
		errs = AppendError(errs, fmt.Errorf("transport.tls.useSystemCa is only supported in frpc transport.tls"))
	}
	if (c.Transport.TLS.CertFile == "") != (c.Transport.TLS.KeyFile == "") {
		errs = AppendError(errs, fmt.Errorf("transport.tls.certFile and keyFile must be set together"))
	}
	if c.Transport.TLS.CertFile != "" && !c.Transport.TLS.Force {
		errs = AppendError(errs, fmt.Errorf("transport.tls.force must be true when certFile is set"))
	}

	errs = AppendError(errs, ValidatePort(c.BindPort, "bindPort"))
	errs = AppendError(errs, ValidatePort(c.KCPBindPort, "kcpBindPort"))
	errs = AppendError(errs, ValidatePort(c.QUICBindPort, "quicBindPort"))
	errs = AppendError(errs, ValidatePort(c.VhostHTTPPort, "vhostHTTPPort"))
	errs = AppendError(errs, ValidatePort(c.VhostHTTPSPort, "vhostHTTPSPort"))
	errs = AppendError(errs, ValidatePort(c.TCPMuxHTTPConnectPort, "tcpMuxHTTPConnectPort"))
	errs = AppendError(errs, ValidatePort(c.SSHTunnelGateway.BindPort, "sshTunnelGateway.bindPort"))
	if c.SSHTunnelGateway.HandshakeTimeout < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid sshTunnelGateway.handshakeTimeout, must be non-negative"))
	}
	if c.SSHTunnelGateway.MaxChannelsPerConn < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid sshTunnelGateway.maxChannelsPerConn, must be non-negative"))
	}
	for _, r := range c.AllowPorts {
		if r.Single > 0 {
			if r.Single > 65535 {
				errs = AppendError(errs, fmt.Errorf("invalid allowPorts single port %d, must be between 1 and 65535", r.Single))
			}
		} else if r.Start != 0 || r.End != 0 {
			if r.Start <= 0 || r.End <= 0 || r.Start > 65535 || r.End > 65535 || r.Start > r.End {
				errs = AppendError(errs, fmt.Errorf("invalid allowPorts range %d-%d, must satisfy 1 <= start <= end <= 65535", r.Start, r.End))
			}
		} else {
			errs = AppendError(errs, fmt.Errorf("invalid allowPorts entry: single or start/end must be set"))
		}
	}
	if c.Transport.MaxPoolCount < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.maxPoolCount, must be non-negative"))
	}
	if c.Transport.MaxConnections < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.maxConnections, must be non-negative"))
	} else if c.Transport.MaxConnections > 1000000 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.maxConnections, must be <= 1000000"))
	}
	if c.Transport.MaxLoginRate < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.maxLoginRate, must be non-negative"))
	} else if c.Transport.MaxLoginRate > 100000 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.maxLoginRate, must be <= 100000"))
	}
	if c.Transport.RequireWireProtocol != "" &&
		c.Transport.RequireWireProtocol != wire.ProtocolV1 &&
		c.Transport.RequireWireProtocol != wire.ProtocolV2 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.requireWireProtocol, optional values are %s and %s", wire.ProtocolV1, wire.ProtocolV2))
	}
	if c.MaxProxiesPerClient < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid maxProxiesPerClient, must be non-negative"))
	} else if c.MaxProxiesPerClient > 100000 {
		errs = AppendError(errs, fmt.Errorf("invalid maxProxiesPerClient, must be <= 100000"))
	}
	if c.MaxPortsPerClient < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid maxPortsPerClient, must be non-negative"))
	}
	if c.UserConnTimeout < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid userConnTimeout, must be non-negative"))
	}
	if c.VhostHTTPTimeout < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid vhostHTTPTimeout, must be non-negative"))
	}
	if c.UDPPacketSize < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid udpPacketSize, must be non-negative"))
	}
	if c.NatHoleAnalysisDataReserveHours < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid natHoleAnalysisDataReserveHours, must be non-negative"))
	}
	if c.Transport.QUIC.KeepalivePeriod < 0 || c.Transport.QUIC.MaxIdleTimeout < 0 || c.Transport.QUIC.MaxIncomingStreams < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.quic values, must be non-negative"))
	}

	for _, p := range c.HTTPPlugins {
		if !lo.Every(SupportedHTTPPluginOps, p.Ops) {
			errs = AppendError(errs, fmt.Errorf("invalid http plugin ops, optional values are %v", SupportedHTTPPluginOps))
		}
	}
	if c.Transport.WorkConnStartTimeout < 0 {
		errs = AppendError(errs, fmt.Errorf("invalid transport.workConnStartTimeout, must be non-negative"))
	}
	return warnings, errs
}

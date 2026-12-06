package validation

import (
	"testing"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func TestDisableRemotePortMapping(t *testing.T) {
	disabled := &v1.ServerConfig{DisableRemotePortMapping: true}
	enabled := &v1.ServerConfig{}

	if err := validateTCPProxyConfigForServer(&v1.TCPProxyConfig{}, disabled); err == nil {
		t.Fatal("tcp proxy was accepted with remote port mapping disabled")
	}
	if err := validateUDPProxyConfigForServer(&v1.UDPProxyConfig{}, disabled); err == nil {
		t.Fatal("udp proxy was accepted with remote port mapping disabled")
	}
	if err := validateTCPProxyConfigForServer(&v1.TCPProxyConfig{}, enabled); err != nil {
		t.Fatalf("tcp proxy was rejected with remote port mapping enabled: %v", err)
	}
	if err := validateUDPProxyConfigForServer(&v1.UDPProxyConfig{}, enabled); err != nil {
		t.Fatalf("udp proxy was rejected with remote port mapping enabled: %v", err)
	}
}

func TestDisableRemotePortMappingKeepsSTCP(t *testing.T) {
	disabled := &v1.ServerConfig{DisableRemotePortMapping: true}
	if err := validateSTCPProxyConfigForServer(&v1.STCPProxyConfig{}, disabled); err != nil {
		t.Fatalf("stcp proxy was rejected: %v", err)
	}
}

func TestValidateProxyNameForServerAndUser(t *testing.T) {
	// Server base config allows single user.name prefix, but rejects empty, extra dots, or control chars.
	if err := validateProxyBaseConfigForServer(&v1.ProxyBaseConfig{Name: "alice.web"}); err != nil {
		t.Fatalf("prefixed proxy name was rejected: %v", err)
	}
	for _, bad := range []string{"", "alice.", ".web", "alice.a.b", "bad\nname", "bad\x1bname"} {
		if err := validateProxyBaseConfigForServer(&v1.ProxyBaseConfig{Name: bad}); err == nil {
			t.Fatalf("invalid proxy name %q was accepted", bad)
		}
	}

	// Ownership checks enforce user prefix matching.
	if err := ValidateProxyNameForUser("web", ""); err != nil {
		t.Fatalf("unprefixed name for empty user rejected: %v", err)
	}
	if err := ValidateProxyNameForUser("bad.name", ""); err == nil {
		t.Fatal("dotted proxy name for empty user was accepted")
	}
	if err := ValidateProxyNameForUser("alice.web", "alice"); err != nil {
		t.Fatalf("matching user prefix rejected: %v", err)
	}
	for _, bad := range []string{"web", "bob.web", "alice.", "alice.a.b", "alice.web\r\n"} {
		if err := ValidateProxyNameForUser(bad, "alice"); err == nil {
			t.Fatalf("mismatched/invalid name %q for user alice was accepted", bad)
		}
	}
}

func TestValidateProxyGroupRequiresKey(t *testing.T) {
	cfg := &v1.ProxyBaseConfig{Name: "proxy"}
	cfg.LoadBalancer.Group = "group"
	if err := validateProxyBaseConfigForServer(cfg); err == nil {
		t.Fatal("group without group key was accepted")
	}

	cfg.LoadBalancer.GroupKey = "key"
	if err := validateProxyBaseConfigForServer(cfg); err != nil {
		t.Fatalf("group with key was rejected: %v", err)
	}
}

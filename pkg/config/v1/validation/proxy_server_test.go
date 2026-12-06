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

func TestValidateProxyNameRejectsDot(t *testing.T) {
	cfg := &v1.ProxyBaseConfig{Name: "bad.name"}
	if err := validateProxyBaseConfigForServer(cfg); err == nil {
		t.Fatal("proxy name containing a dot was accepted")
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

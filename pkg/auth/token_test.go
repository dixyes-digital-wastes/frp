package auth

import (
	"math"
	"testing"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/util/util"
)

func loginAt(ts int64) *msg.Login {
	return &msg.Login{
		Timestamp:    ts,
		PrivilegeKey: util.GetAuthKey("secret", ts),
	}
}

func TestTokenAuthTimestampWindow(t *testing.T) {
	verifier := NewTokenAuth(nil, "secret")
	now := time.Now().Unix()

	for _, ts := range []int64{now, now - 60, now + 60} {
		if err := verifier.VerifyLogin(loginAt(ts)); err != nil {
			t.Fatalf("timestamp %d was rejected: %v", ts, err)
		}
	}

	for _, ts := range []int64{0, -1, math.MinInt64, now - 3600, now + 3600, 1000000000000, math.MaxInt64} {
		if err := verifier.VerifyLogin(loginAt(ts)); err == nil {
			t.Fatalf("timestamp %d was accepted", ts)
		}
	}
}

func TestTokenAuthTimestampWindowScopes(t *testing.T) {
	scopes := []v1.AuthScope{v1.AuthScopeHeartBeats, v1.AuthScopeNewWorkConns}
	verifier := NewTokenAuth(scopes, "secret")
	stale := time.Now().Add(-time.Hour).Unix()

	if err := verifier.VerifyPing(&msg.Ping{
		Timestamp:    stale,
		PrivilegeKey: util.GetAuthKey("secret", stale),
	}); err == nil {
		t.Fatal("stale ping timestamp was accepted")
	}
	if err := verifier.VerifyNewWorkConn(&msg.NewWorkConn{
		Timestamp:    stale,
		PrivilegeKey: util.GetAuthKey("secret", stale),
	}); err == nil {
		t.Fatal("stale work connection timestamp was accepted")
	}
}

func TestNewAuthVerifierRejectsUnknownMethod(t *testing.T) {
	verifier, err := NewAuthVerifier(v1.AuthServerConfig{Method: "unknown"})
	if err == nil {
		t.Fatal("unknown auth method was accepted")
	}
	if verifier != nil {
		t.Fatal("expected nil verifier on error")
	}
}

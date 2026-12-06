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

package server

import (
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIPRateLimiterIsolationAndIPv6Prefix(t *testing.T) {
	limiter := newIPRateLimiter(1)
	limiter.burst = 2
	limiter.maxEntries = 4

	addrA := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1000}
	addrB := &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 2000}
	require.True(t, limiter.Allow(addrA))
	require.True(t, limiter.Allow(addrA))
	require.False(t, limiter.Allow(addrA))

	// Different IPv4 client is unaffected by addrA's exhaustion.
	require.True(t, limiter.Allow(addrB))

	// IPv6 clients sharing the same /64 share one rate limit bucket.
	v6a := &net.TCPAddr{IP: net.ParseIP("2001:db8:1:2::1"), Port: 1000}
	v6b := &net.TCPAddr{IP: net.ParseIP("2001:db8:1:2::9999"), Port: 1001}
	require.True(t, limiter.Allow(v6a))
	require.True(t, limiter.Allow(v6b))
	require.False(t, limiter.Allow(v6b))

	// Bound memory even under many distinct source IPs.
	for i := range 20 {
		addr := &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("198.51.100.%d", i+1)), Port: 1000}
		_ = limiter.Allow(addr)
	}
	require.LessOrEqual(t, len(limiter.entries), limiter.maxEntries)
}

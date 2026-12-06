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
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultMaxIPRateLimitEntries = 65536
	ipRateLimiterIdleTTL         = 5 * time.Minute
)

type ipRateEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// ipRateLimiter enforces a per-IP (IPv4 /32, IPv6 /64) rate limit with bounded memory.
type ipRateLimiter struct {
	mu         sync.Mutex
	entries    map[string]*ipRateEntry
	limit      rate.Limit
	burst      int
	maxEntries int
}

func newIPRateLimiter(perSecond int64) *ipRateLimiter {
	if perSecond <= 0 {
		return nil
	}
	burst := 10
	if perSecond < 1<<20 {
		if b := int(perSecond * 2); b > burst {
			burst = b
		}
	} else {
		burst = 1 << 20
	}
	return &ipRateLimiter{
		entries:    make(map[string]*ipRateEntry),
		limit:      rate.Limit(perSecond),
		burst:      burst,
		maxEntries: defaultMaxIPRateLimitEntries,
	}
}

func (l *ipRateLimiter) Allow(addr net.Addr) bool {
	if l == nil {
		return true
	}
	key := clientIPBucketKey(addr)
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if entry, ok := l.entries[key]; ok {
		entry.lastSeen = now
		return entry.limiter.AllowN(now, 1)
	}

	if len(l.entries) >= l.maxEntries {
		l.evictLocked(now)
	}
	entry := &ipRateEntry{
		limiter:  rate.NewLimiter(l.limit, l.burst),
		lastSeen: now,
	}
	l.entries[key] = entry
	return entry.limiter.AllowN(now, 1)
}

func (l *ipRateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-ipRateLimiterIdleTTL)
	for k, e := range l.entries {
		if e.lastSeen.Before(cutoff) {
			delete(l.entries, k)
		}
	}
	if len(l.entries) < l.maxEntries {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, e := range l.entries {
		if first || e.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.entries, oldestKey)
	}
}

func clientIPBucketKey(addr net.Addr) string {
	if addr == nil {
		return "unknown"
	}
	raw := addr.String()
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

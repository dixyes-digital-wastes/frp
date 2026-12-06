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

package http

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

// securityHandler adds browser security headers, caps request bodies, and
// rejects cross-origin state-changing/sensitive requests from browsers.
func securityHandler(next http.Handler) http.Handler {
	return securityHandlerForAddr(next, "")
}

func securityHandlerForAddr(next http.Handler, bindAddr string) http.Handler {
	loopbackOnly := isLoopbackHost(bindAddr)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// Defend loopback-bound admin/metrics servers against DNS rebinding.
		if loopbackOnly && r.Host != "" && !isLoopbackHost(r.Host) {
			http.Error(w, "invalid host header", http.StatusForbidden)
			return
		}

		if requiresSameOriginCheck(r) && !sameOrigin(r) {
			http.Error(w, "cross-origin request rejected", http.StatusForbidden)
			return
		}

		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
		}
		next.ServeHTTP(w, r)
	})
}

func requiresSameOriginCheck(r *http.Request) bool {
	if isStateChangingMethod(r.Method) {
		return true
	}
	// Protect state-changing GET /api/reload and expensive /debug/pprof/ triggers.
	if r.URL.Path == "/api/reload" || strings.HasPrefix(r.URL.Path, "/debug/pprof/") {
		return true
	}
	return false
}

func isStateChangingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func sameOrigin(r *http.Request) bool {
	// Reject explicit cross-site browser requests via Sec-Fetch-Site.
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return false
		}
	}

	origins := r.Header.Values("Origin")
	if len(origins) > 1 {
		return false
	}
	if len(origins) == 1 && origins[0] != "" {
		return originMatchesRequest(origins[0], r)
	}

	if referer := r.Header.Get("Referer"); referer != "" {
		return originMatchesRequest(referer, r)
	}
	return true
}

func originMatchesRequest(rawOrigin string, r *http.Request) bool {
	u, err := url.Parse(rawOrigin)
	if err != nil || u.Host == "" {
		return false
	}
	expectedScheme := "http"
	if r.TLS != nil {
		expectedScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, expectedScheme) {
		return false
	}
	return strings.EqualFold(normalizeDefaultPort(u.Host, expectedScheme), normalizeDefaultPort(r.Host, expectedScheme))
}

func normalizeDefaultPort(hostport, scheme string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.Trim(hostport, "[]")
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		return host
	}
	return net.JoinHostPort(host, port)
}

func isLoopbackHost(hostport string) bool {
	if hostport == "" {
		return false
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

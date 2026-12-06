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
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSecurityHandlerRejectsCrossOriginMutation(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := securityHandler(next)

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7500/api/stop", nil)
	req.Host = "127.0.0.1:7500"
	req.Header.Set("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)
}

func TestSecurityHandlerAllowsSameOriginAndSetsHeaders(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := securityHandler(next)

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7500/api/stop", nil)
	req.Host = "127.0.0.1:7500"
	req.Header.Set("Origin", "http://127.0.0.1:7500")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNoContent, rec.Code)
	require.Equal(t, "DENY", rec.Header().Get("X-Frame-Options"))
	require.NotEmpty(t, rec.Header().Get("Content-Security-Policy"))
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

func TestSecurityHandlerHardeningChecks(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handler := securityHandlerForAddr(next, "127.0.0.1")

	// Reject DNS rebinding Host header on loopback listener.
	rebindReq := httptest.NewRequest(http.MethodPost, "http://rebind.example:7500/api/stop", nil)
	rebindReq.Host = "rebind.example:7500"
	rebindReq.Header.Set("Origin", "http://rebind.example:7500")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, rebindReq)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Reject cross-site GET /api/reload via Sec-Fetch-Site.
	reloadReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7500/api/reload", nil)
	reloadReq.Host = "127.0.0.1:7500"
	reloadReq.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, reloadReq)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Reject scheme mismatch (http origin against TLS request).
	schemeReq := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:7500/api/stop", nil)
	schemeReq.Host = "127.0.0.1:7500"
	schemeReq.TLS = &tls.ConnectionState{}
	schemeReq.Header.Set("Origin", "http://127.0.0.1:7500")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, schemeReq)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// Cap request body at middleware level for all routes.
	bigReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7500/debug/pprof/symbol", strings.NewReader(strings.Repeat("x", maxRequestBodySize+10)))
	bigReq.Host = "127.0.0.1:7500"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, bigReq)
	require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
}

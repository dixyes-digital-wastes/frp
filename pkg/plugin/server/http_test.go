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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func TestHTTPPluginRejectsNullContentWithoutPanic(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"unchange": false, "content": null}`))
	}))
	defer ts.Close()

	m := NewManager()
	m.Register(NewHTTPPluginOptions(v1.HTTPPluginOptions{
		Name: "null-content",
		Addr: ts.URL,
		Path: "/handler",
		Ops:  []string{OpLogin},
	}))

	_, err := m.Login(&LoginContent{})
	require.Error(t, err)
}

func TestHTTPPluginRejectsRedirectsAndOversizedBodies(t *testing.T) {
	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/steal", http.StatusTemporaryRedirect)
	}))
	defer redirectServer.Close()

	p := NewHTTPPluginOptions(v1.HTTPPluginOptions{
		Name: "redirect",
		Addr: redirectServer.URL,
		Path: "/handler",
		Ops:  []string{OpLogin},
	})
	m := NewManager()
	m.Register(p)
	_, err := m.Login(&LoginContent{})
	require.Error(t, err)

	bigServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", maxHTTPPluginResponseBytes+16)))
	}))
	defer bigServer.Close()

	m2 := NewManager()
	m2.Register(NewHTTPPluginOptions(v1.HTTPPluginOptions{
		Name: "oversized",
		Addr: bigServer.URL,
		Path: "/handler",
		Ops:  []string{OpLogin},
	}))
	_, err = m2.Login(&LoginContent{})
	require.Error(t, err)
}

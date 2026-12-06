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

package vhost

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHandleAuthenticatesPasswordOnlyRouteBeforeSuccessHook(t *testing.T) {
	mux := &Muxer{
		timeout:        time.Second,
		registryRouter: NewRouters(),
	}
	mux.vhostFunc = func(c net.Conn) (net.Conn, map[string]string, error) {
		return c, map[string]string{"Host": "example.com", "Path": "/"}, nil
	}
	mux.SetCheckAuthFunc(func(net.Conn, string, string, map[string]string) (bool, error) {
		return false, nil
	})
	mux.SetSuccessHookFunc(func(c net.Conn, _ map[string]string) error {
		_, err := c.Write([]byte("200"))
		return err
	})
	_, err := mux.Listen(context.Background(), &RouteConfig{
		Domain:   "example.com",
		Location: "/",
		Password: "secret",
	})
	require.NoError(t, err)

	server, client := net.Pipe()
	defer client.Close()
	go mux.handle(server)

	require.NoError(t, client.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, 3)
	n, err := client.Read(buf)
	require.Error(t, err)
	require.Zero(t, n)
}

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

package net

import (
	"io"
	stdnet "net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkConnCryptoReadWriterRoundTrip(t *testing.T) {
	clientConn, serverConn := stdnet.Pipe()
	key := []byte("work-conn-key")

	client, err := NewWorkConnCryptoReadWriter(clientConn, key, AEADCryptoRoleClient)
	require.NoError(t, err)
	server, err := NewWorkConnCryptoReadWriter(serverConn, key, AEADCryptoRoleServer)
	require.NoError(t, err)

	go func() {
		_, _ = client.Write([]byte("ping"))
	}()

	buf := make([]byte, len("ping"))
	_, err = io.ReadFull(server, buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))
}

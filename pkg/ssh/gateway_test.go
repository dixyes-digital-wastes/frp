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

package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func writeAuthorizedKeysFile(t *testing.T, line string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorized_keys")
	require.NoError(t, os.WriteFile(path, []byte(line+"\n"), 0o600))
	return path
}

func testAuthorizedKeyLine(t *testing.T) string {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	publicKey, err := ssh.NewPublicKey(privateKey.Public())
	require.NoError(t, err)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey)))
}

func TestLoadAuthorizedKeysRejectsMissingComment(t *testing.T) {
	path := writeAuthorizedKeysFile(t, testAuthorizedKeyLine(t))

	_, err := loadAuthorizedKeysFromFile(path)
	require.ErrorContains(t, err, "no comment")
}

func TestLoadAuthorizedKeysRejectsOptions(t *testing.T) {
	path := writeAuthorizedKeysFile(t, `command="true" `+testAuthorizedKeyLine(t)+" user")

	_, err := loadAuthorizedKeysFromFile(path)
	require.ErrorContains(t, err, "options are not supported")
}

func TestLoadAuthorizedKeysAllowsCommentsAndBlankLinesAndRejectsDottedUsers(t *testing.T) {
	key1 := testAuthorizedKeyLine(t)
	content := "# header comment\n\n" + key1 + " alice\n# trailing comment\n\n"
	path := filepath.Join(t.TempDir(), "authorized_keys")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	keys, err := loadAuthorizedKeysFromFile(path)
	require.NoError(t, err)
	require.Len(t, keys, 1)

	dottedPath := writeAuthorizedKeysFile(t, testAuthorizedKeyLine(t)+" alice@host.local")
	_, err = loadAuthorizedKeysFromFile(dottedPath)
	require.ErrorContains(t, err, "must not contain '.'")

	require.Equal(t, "a\\nb\\rc\\x1b[31m", sanitizeLogText("a\nb\rc\x1b[31m"))
}

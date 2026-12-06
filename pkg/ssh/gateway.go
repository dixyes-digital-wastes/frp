// Copyright 2023 The frp Authors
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
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/pkg/util/log"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

const (
	maxAuthorizedKeysFileBytes = 1 << 20 // 1 MiB
	maxSSHGatewayConns         = 1024
)

type Gateway struct {
	bindPort int
	ln       net.Listener

	peerServerListener *netpkg.InternalListener

	sshConfig          *ssh.ServerConfig
	handshakeTimeout   time.Duration
	maxChannelsPerConn int
	connSem            chan struct{}
}

func NewGateway(
	cfg v1.SSHTunnelGateway, bindAddr string,
	peerServerListener *netpkg.InternalListener,
) (*Gateway, error) {
	sshConfig := &ssh.ServerConfig{}

	// privateKey
	var (
		privateKeyBytes []byte
		err             error
	)
	if cfg.PrivateKeyFile != "" {
		privateKeyBytes, err = os.ReadFile(cfg.PrivateKeyFile)
	} else {
		if cfg.AutoGenPrivateKeyPath != "" {
			privateKeyBytes, err = os.ReadFile(cfg.AutoGenPrivateKeyPath)
			if err != nil && errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		}
		if err == nil && len(privateKeyBytes) == 0 {
			privateKeyBytes, err = transport.NewRandomPrivateKey()
			if err == nil && cfg.AutoGenPrivateKeyPath != "" {
				err = writePrivateKeyExclusive(cfg.AutoGenPrivateKeyPath, privateKeyBytes)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	privateKey, err := ssh.ParsePrivateKey(privateKeyBytes)
	if err != nil {
		return nil, err
	}
	sshConfig.AddHostKey(privateKey)

	var authorizedKeysMap map[string]string
	if cfg.AuthorizedKeysFile != "" {
		authorizedKeysMap, err = loadAuthorizedKeysFromFile(cfg.AuthorizedKeysFile)
		if err != nil {
			return nil, fmt.Errorf("load authorized keys: %w", err)
		}
	}
	sshConfig.NoClientAuth = cfg.AuthorizedKeysFile == ""
	sshConfig.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		user, ok := authorizedKeysMap[string(key.Marshal())]
		if !ok {
			return nil, fmt.Errorf("unknown public key for remoteAddr %q", conn.RemoteAddr())
		}
		return &ssh.Permissions{
			Extensions: map[string]string{
				"user": user,
			},
		}, nil
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(bindAddr, strconv.Itoa(cfg.BindPort)))
	if err != nil {
		return nil, err
	}
	handshakeTimeout := time.Duration(cfg.HandshakeTimeout) * time.Second
	if handshakeTimeout <= 0 {
		handshakeTimeout = 10 * time.Second
	}
	maxChannelsPerConn := int(cfg.MaxChannelsPerConn)
	if maxChannelsPerConn <= 0 {
		maxChannelsPerConn = 16
	}
	return &Gateway{
		bindPort:           cfg.BindPort,
		ln:                 ln,
		peerServerListener: peerServerListener,
		sshConfig:          sshConfig,
		handshakeTimeout:   handshakeTimeout,
		maxChannelsPerConn: maxChannelsPerConn,
		connSem:            make(chan struct{}, maxSSHGatewayConns),
	}, nil
}

func writePrivateKeyExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

func (g *Gateway) Run() {
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return
		}
		select {
		case g.connSem <- struct{}{}:
			go func() {
				defer func() { <-g.connSem }()
				g.handleConn(conn)
			}()
		default:
			log.Warnf("ssh tunnel gateway max connections reached, dropping connection from %s", conn.RemoteAddr().String())
			_ = conn.Close()
		}
	}
}

func (g *Gateway) Close() error {
	return g.ln.Close()
}

func (g *Gateway) handleConn(conn net.Conn) {
	defer conn.Close()

	ts, err := NewTunnelServer(conn, g.sshConfig, g.peerServerListener, g.handshakeTimeout, g.maxChannelsPerConn)
	if err != nil {
		return
	}
	if err := ts.Run(); err != nil {
		log.Errorf("ssh tunnel server run error: %s", sanitizeLogText(err.Error()))
	}
}

func sanitizeLogText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString("\\n")
		case r == '\r':
			b.WriteString("\\r")
		case unicode.IsControl(r) || r == '\u2028' || r == '\u2029':
			fmt.Fprintf(&b, "\\x%02x", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func loadAuthorizedKeysFromFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	authorizedKeysBytes, err := io.ReadAll(io.LimitReader(f, maxAuthorizedKeysFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(authorizedKeysBytes) > maxAuthorizedKeysFileBytes {
		return nil, fmt.Errorf("authorized_keys file exceeds %d bytes", maxAuthorizedKeysFileBytes)
	}

	authorizedKeysMap := make(map[string]string) // value is username
	for len(authorizedKeysBytes) > 0 {
		trimmed := bytes.TrimLeft(authorizedKeysBytes, " \t\r\n")
		if len(trimmed) == 0 {
			break
		}
		if trimmed[0] == '#' {
			idx := bytes.IndexByte(trimmed, '\n')
			if idx < 0 {
				break
			}
			authorizedKeysBytes = trimmed[idx+1:]
			continue
		}

		pubKey, comment, options, rest, err := ssh.ParseAuthorizedKey(trimmed)
		if err != nil {
			return nil, err
		}
		if len(options) > 0 {
			return nil, fmt.Errorf("authorized_keys options are not supported")
		}

		user := strings.TrimSpace(comment)
		if user == "" {
			return nil, fmt.Errorf("authorized key has no comment for user mapping")
		}
		if len(user) > 128 || !utf8.ValidString(user) || strings.Contains(user, ".") {
			return nil, fmt.Errorf("authorized key user %q is invalid (must not contain '.' or exceed 128 bytes)", sanitizeLogText(user))
		}
		for _, r := range user {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return nil, fmt.Errorf("authorized key user %q contains invalid characters", sanitizeLogText(user))
			}
		}

		keyID := string(pubKey.Marshal())
		if _, exists := authorizedKeysMap[keyID]; exists {
			return nil, fmt.Errorf("duplicate authorized key in %s", path)
		}
		authorizedKeysMap[keyID] = user
		authorizedKeysBytes = rest
	}
	return authorizedKeysMap, nil
}

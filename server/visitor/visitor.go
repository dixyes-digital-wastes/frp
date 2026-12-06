// Copyright 2019 fatedier, fatedier@gmail.com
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

package visitor

import (
	"fmt"
	"io"
	"net"
	"slices"
	"sync"

	libio "github.com/fatedier/golib/io"

	"github.com/fatedier/frp/pkg/auth"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/pkg/util/util"
)

type listenerBundle struct {
	l          *netpkg.InternalListener
	sk         string
	allowUsers []string
}

// Manager for visitor listeners.
type Manager struct {
	listeners map[string]*listenerBundle

	mu sync.RWMutex
}

func NewManager() *Manager {
	return &Manager{
		listeners: make(map[string]*listenerBundle),
	}
}

func (vm *Manager) Listen(name string, sk string, allowUsers []string) (*netpkg.InternalListener, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	if sk == "" {
		return nil, fmt.Errorf("visitor secret key for [%s] is empty", name)
	}

	if _, ok := vm.listeners[name]; ok {
		return nil, fmt.Errorf("custom listener for [%s] is repeated", name)
	}

	l := netpkg.NewInternalListener()
	vm.listeners[name] = &listenerBundle{
		l:          l,
		sk:         sk,
		allowUsers: allowUsers,
	}
	return l, nil
}

func (vm *Manager) NewConn(name string, conn net.Conn, timestamp int64, signKey string,
	useEncryption bool, useCompression bool, visitorUser string,
	wireProtocol string, udpPacketCodecs ...string,
) (err error) {
	return vm.NewConnWithCallback(name, conn, timestamp, signKey, useEncryption, useCompression, visitorUser, wireProtocol, nil, udpPacketCodecs...)
}

func (vm *Manager) NewConnWithCallback(name string, conn net.Conn, timestamp int64, signKey string,
	useEncryption bool, useCompression bool, visitorUser string,
	wireProtocol string, beforePut func() error, udpPacketCodecs ...string,
) (err error) {
	udpPacketCodec := ""
	if len(udpPacketCodecs) > 0 {
		udpPacketCodec = udpPacketCodecs[0]
	}

	vm.mu.RLock()
	l, ok := vm.listeners[name]
	if !ok {
		vm.mu.RUnlock()
		return fmt.Errorf("custom listener for [%s] doesn't exist", name)
	}
	sk := l.sk
	allowUsers := l.allowUsers
	internalListener := l.l
	vm.mu.RUnlock()

	if err := auth.VerifyAuthTimestamp(timestamp); err != nil {
		return err
	}
	if !util.ConstantTimeEqString(util.GetAuthKey(sk, timestamp), signKey) {
		return fmt.Errorf("visitor connection of [%s] auth failed", name)
	}
	if !slices.Contains(allowUsers, visitorUser) && !slices.Contains(allowUsers, "*") {
		return fmt.Errorf("visitor connection of [%s] user [%s] not allowed", name, visitorUser)
	}

	if beforePut != nil {
		if err := beforePut(); err != nil {
			return err
		}
	}

	var rwc io.ReadWriteCloser = conn
	if useEncryption {
		if rwc, err = netpkg.NewWorkConnCryptoReadWriter(rwc, []byte(sk), netpkg.AEADCryptoRoleServer); err != nil {
			return fmt.Errorf("create encryption connection failed: %v", err)
		}
	}
	if useCompression {
		var recycleFn func()
		rwc, recycleFn = libio.WithCompressionFromPool(rwc)
		var closeOnce sync.Once
		orig := rwc
		rwc = libio.WrapReadWriteCloser(orig, orig, func() error {
			err := orig.Close()
			closeOnce.Do(recycleFn)
			return err
		})
	}
	visitorConn := netpkg.WrapReadWriteCloserToConn(rwc, conn)
	return internalListener.PutConn(&wireProtocolConn{
		Conn:           visitorConn,
		wireProtocol:   wireProtocol,
		udpPacketCodec: udpPacketCodec,
	})
}

type wireProtocolConn struct {
	net.Conn
	wireProtocol   string
	udpPacketCodec string
}

func (c *wireProtocolConn) WireProtocol() string {
	return c.wireProtocol
}

func (c *wireProtocolConn) UDPPacketCodec() string {
	return c.udpPacketCodec
}

func (vm *Manager) CloseListener(name string) {
	vm.mu.Lock()
	defer vm.mu.Unlock()

	delete(vm.listeners, name)
}

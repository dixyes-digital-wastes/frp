// Copyright 2017 fatedier, fatedier@gmail.com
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

package udp

import (
	"net"
	"sync"
	"time"

	"github.com/fatedier/golib/errors"
	"github.com/fatedier/golib/pool"

	"github.com/fatedier/frp/pkg/msg"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func NewUDPPacket(buf []byte, laddr, raddr *net.UDPAddr) *msg.UDPPacket {
	content := make([]byte, len(buf))
	copy(content, buf)
	return &msg.UDPPacket{
		Content:    content,
		LocalAddr:  laddr,
		RemoteAddr: raddr,
	}
}

func GetContent(m *msg.UDPPacket) (buf []byte, err error) {
	return m.Content, nil
}

const (
	maxUDPForwardPeers = 4096
	udpForwardPeerTTL  = 60 * time.Second
)

func ForwardUserConn(udpConn *net.UDPConn, readCh <-chan *msg.UDPPacket, sendCh chan<- *msg.UDPPacket, bufSize int) {
	var (
		peersMu sync.Mutex
		peers   = make(map[string]time.Time)
	)
	recordPeer := func(addr *net.UDPAddr, now time.Time) {
		if addr == nil {
			return
		}
		key := addr.String()
		peersMu.Lock()
		defer peersMu.Unlock()
		if _, ok := peers[key]; ok {
			peers[key] = now
			return
		}
		if len(peers) >= maxUDPForwardPeers {
			cutoff := now.Add(-udpForwardPeerTTL)
			for k, ts := range peers {
				if ts.Before(cutoff) {
					delete(peers, k)
				}
			}
			if len(peers) >= maxUDPForwardPeers {
				var oldestKey string
				var oldestTime time.Time
				first := true
				for k, ts := range peers {
					if first || ts.Before(oldestTime) {
						oldestKey = k
						oldestTime = ts
						first = false
					}
				}
				if !first {
					delete(peers, oldestKey)
				}
			}
		}
		peers[key] = now
	}
	isActivePeer := func(addr *net.UDPAddr, now time.Time) bool {
		if addr == nil {
			return false
		}
		key := addr.String()
		peersMu.Lock()
		defer peersMu.Unlock()
		ts, ok := peers[key]
		if !ok {
			return false
		}
		if now.Sub(ts) > udpForwardPeerTTL {
			delete(peers, key)
			return false
		}
		return true
	}

	// read
	go func() {
		for udpMsg := range readCh {
			if udpMsg == nil || udpMsg.RemoteAddr == nil {
				continue
			}
			buf, err := GetContent(udpMsg)
			if err != nil {
				continue
			}
			if bufSize > 0 && len(buf) > bufSize {
				continue
			}
			if !isActivePeer(udpMsg.RemoteAddr, time.Now()) {
				continue
			}
			_, _ = udpConn.WriteToUDP(buf, udpMsg.RemoteAddr)
		}
	}()

	// write
	buf := pool.GetBuf(bufSize)
	defer pool.PutBuf(buf)
	for {
		n, remoteAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		recordPeer(remoteAddr, time.Now())
		// NewUDPPacket copies buf[:n], so the read buffer can be reused
		udpMsg := NewUDPPacket(buf[:n], nil, remoteAddr)

		if err = errors.PanicToError(func() {
			select {
			case sendCh <- udpMsg:
			default:
			}
		}); err != nil {
			return
		}
	}
}

func Forwarder(dstAddr *net.UDPAddr, readCh <-chan *msg.UDPPacket, sendCh chan<- msg.Message, bufSize int, proxyProtocolVersion string) {
	var mu sync.RWMutex
	udpConnMap := make(map[string]*net.UDPConn)

	// read from dstAddr and write to sendCh
	writerFn := func(raddr *net.UDPAddr, udpConn *net.UDPConn) {
		addr := raddr.String()
		defer func() {
			mu.Lock()
			delete(udpConnMap, addr)
			mu.Unlock()
			udpConn.Close()
		}()

		buf := pool.GetBuf(bufSize)
		defer pool.PutBuf(buf)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, _, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}

			udpMsg := NewUDPPacket(buf[:n], nil, raddr)
			if err = errors.PanicToError(func() {
				select {
				case sendCh <- udpMsg:
				default:
				}
			}); err != nil {
				return
			}
		}
	}

	// read from readCh
	go func() {
		for udpMsg := range readCh {
			buf, err := GetContent(udpMsg)
			if err != nil {
				continue
			}

			mu.Lock()
			udpConn, ok := udpConnMap[udpMsg.RemoteAddr.String()]
			if !ok {
				udpConn, err = net.DialUDP("udp", nil, dstAddr)
				if err != nil {
					mu.Unlock()
					continue
				}
				udpConnMap[udpMsg.RemoteAddr.String()] = udpConn
			}
			mu.Unlock()

			// Add proxy protocol header if configured (only for the first packet of a new connection)
			if !ok && proxyProtocolVersion != "" && udpMsg.RemoteAddr != nil {
				ppBuf, err := netpkg.BuildProxyProtocolHeader(udpMsg.RemoteAddr, dstAddr, proxyProtocolVersion)
				if err == nil {
					// Prepend proxy protocol header to the UDP payload
					finalBuf := make([]byte, len(ppBuf)+len(buf))
					copy(finalBuf, ppBuf)
					copy(finalBuf[len(ppBuf):], buf)
					buf = finalBuf
				}
			}

			_, err = udpConn.Write(buf)
			if err != nil {
				udpConn.Close()
			} else {
				_ = udpConn.SetReadDeadline(time.Now().Add(30 * time.Second))
			}

			if !ok {
				go writerFn(udpMsg.RemoteAddr, udpConn)
			}
		}
	}()
}

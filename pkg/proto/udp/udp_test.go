package udp

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/msg"
)

func TestUdpPacket(t *testing.T) {
	require := require.New(t)

	buf := []byte("hello world")
	udpMsg := NewUDPPacket(buf, nil, nil)

	newBuf, err := GetContent(udpMsg)
	require.NoError(err)
	require.EqualValues(buf, newBuf)
}

func TestForwardUserConnReturnsWhenSendChannelIsClosed(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	readCh := make(chan *msg.UDPPacket)
	sendCh := make(chan *msg.UDPPacket)
	close(sendCh)
	t.Cleanup(func() { close(readCh) })

	done := make(chan struct{})
	go func() {
		ForwardUserConn(listener, readCh, sendCh, 1500)
		close(done)
	}()

	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sender.Close() })

	_, err = sender.Write([]byte("trigger"))
	require.NoError(t, err)

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ForwardUserConn did not return after sending to a closed channel")
	}
}

func TestForwardUserConnDropsUnknownPeersAndOversizedPackets(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	victim, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = victim.Close() })

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	readCh := make(chan *msg.UDPPacket, 4)
	sendCh := make(chan *msg.UDPPacket, 4)
	t.Cleanup(func() { close(readCh) })

	go ForwardUserConn(listener, readCh, sendCh, 32)

	// Unsolicited packet to victim must be dropped.
	readCh <- NewUDPPacket([]byte("ssrf"), nil, victim.LocalAddr().(*net.UDPAddr))
	_ = victim.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, 64)
	_, _, err = victim.ReadFromUDP(buf)
	require.Error(t, err)

	// Active peer sends a packet first, then receives valid reply (oversized reply dropped).
	_, err = client.WriteToUDP([]byte("ping"), listener.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	select {
	case pkt := <-sendCh:
		require.Equal(t, []byte("ping"), pkt.Content)
	case <-time.After(time.Second):
		t.Fatal("did not receive incoming udp packet")
	}

	readCh <- NewUDPPacket(make([]byte, 64), nil, client.LocalAddr().(*net.UDPAddr))
	readCh <- NewUDPPacket([]byte("pong"), nil, client.LocalAddr().(*net.UDPAddr))

	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := client.ReadFromUDP(buf)
	require.NoError(t, err)
	require.Equal(t, []byte("pong"), buf[:n])
}

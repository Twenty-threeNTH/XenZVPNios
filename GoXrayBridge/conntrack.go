package xray

import (
	"context"
	"net"
	"sync"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// connTracker wraps Xray's DefaultSystemDialer and keeps weak references to
// dialed TCP and UDP sockets so ResetNetwork() can immediately close stale
// sockets across Wi-Fi/Cellular switches or critical Jetsam memory pressure
// without preventing GC of finished connections.
const minConnCompactThreshold = 64

type connTracker struct {
	base internet.DefaultSystemDialer

	mu             sync.Mutex
	tcpConns       []weak.Pointer[net.TCPConn]
	udpConns       []weak.Pointer[net.UDPConn]
	nextTCPCompact int
	nextUDPCompact int
}

var (
	globalConnTracker     = &connTracker{}
	installConnTrackerOne sync.Once
)

func installConnTrackerOnce() {
	installConnTrackerOne.Do(func() {
		internet.UseAlternativeSystemDialer(globalConnTracker)
	})
}

func (t *connTracker) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	conn, err := t.base.Dial(ctx, src, dest, sockopt)
	if err != nil {
		return nil, err
	}
	t.trackConn(conn)
	return conn, nil
}

func (t *connTracker) DestIpAddress() xnet.IP {
	return t.base.DestIpAddress()
}

func (t *connTracker) trackConn(conn net.Conn) {
	if conn == nil {
		return
	}
	switch c := conn.(type) {
	case *net.TCPConn:
		t.trackTCP(c)
	case *net.UDPConn:
		t.trackUDP(c)
	case *xnet.PacketConnWrapper:
		if u, ok := c.PacketConn.(*net.UDPConn); ok {
			t.trackUDP(u)
		}
	}
}

func (t *connTracker) trackTCP(c *net.TCPConn) {
	if c == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.nextTCPCompact < minConnCompactThreshold {
		t.nextTCPCompact = minConnCompactThreshold
	}
	if len(t.tcpConns) >= t.nextTCPCompact {
		t.compactTCPLocked()
		t.nextTCPCompact = max(minConnCompactThreshold, len(t.tcpConns)*2)
	}
	t.tcpConns = append(t.tcpConns, weak.Make(c))
}

func (t *connTracker) trackUDP(c *net.UDPConn) {
	if c == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.nextUDPCompact < minConnCompactThreshold {
		t.nextUDPCompact = minConnCompactThreshold
	}
	if len(t.udpConns) >= t.nextUDPCompact {
		t.compactUDPLocked()
		t.nextUDPCompact = max(minConnCompactThreshold, len(t.udpConns)*2)
	}
	t.udpConns = append(t.udpConns, weak.Make(c))
}

func (t *connTracker) compactTCPLocked() {
	kept := t.tcpConns[:0]
	for _, wp := range t.tcpConns {
		if wp.Value() != nil {
			kept = append(kept, wp)
		}
	}
	clear(t.tcpConns[len(kept):])
	t.tcpConns = kept
}

func (t *connTracker) compactUDPLocked() {
	kept := t.udpConns[:0]
	for _, wp := range t.udpConns {
		if wp.Value() != nil {
			kept = append(kept, wp)
		}
	}
	clear(t.udpConns[len(kept):])
	t.udpConns = kept
}

// CloseAll closes every still-live tracked TCP and UDP socket and clears the slices.
func (t *connTracker) CloseAll() int {
	t.mu.Lock()
	tcps := t.tcpConns
	udps := t.udpConns
	t.tcpConns = nil
	t.udpConns = nil
	t.nextTCPCompact = minConnCompactThreshold
	t.nextUDPCompact = minConnCompactThreshold
	t.mu.Unlock()

	closed := 0
	for _, wp := range tcps {
		if c := wp.Value(); c != nil {
			_ = c.Close()
			closed++
		}
	}
	for _, wp := range udps {
		if c := wp.Value(); c != nil {
			_ = c.Close()
			closed++
		}
	}
	return closed
}

// TrackedCount returns the number of currently live tracked sockets (for tests).
func (t *connTracker) TrackedCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.compactTCPLocked()
	t.compactUDPLocked()
	return len(t.tcpConns) + len(t.udpConns)
}

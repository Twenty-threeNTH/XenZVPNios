package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/pion/stun/v3"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

const (
	defaultSTUNServer    = "stun.l.google.com:19302"
	stunSingleReqTimeout = 2500 * time.Millisecond
	stunTotalTimeout     = 10 * time.Second
)

type stunResult struct {
	ExternalAddr     string `json:"externalAddr"`
	LatencyMs        int64  `json:"latencyMs"`
	NATMapping       string `json:"natMapping"`
	NATFiltering     string `json:"natFiltering"`
	NATTypeSupported bool   `json:"natTypeSupported"`
	Error            string `json:"error"`
}

func normalizeSTUNServer(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultSTUNServer
	}
	s = strings.TrimPrefix(s, "stun:")
	s = strings.TrimPrefix(s, "stuns:")
	if _, _, err := net.SplitHostPort(s); err != nil {
		return net.JoinHostPort(s, "3478")
	}
	return s
}

func runDirectSTUNTestJSON(server string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), stunTotalTimeout)
	defer cancel()

	res := runDirectSTUNTest(ctx, server)
	return json.Marshal(res)
}

func runDirectSTUNTest(ctx context.Context, server string) stunResult {
	target := normalizeSTUNServer(server)
	primaryAddr, err := resolveUDP4Or6(ctx, target)
	if err != nil {
		return stunResult{Error: fmt.Sprintf("resolve %s: %v", target, err)}
	}

	var conn *net.UDPConn
	if primaryAddr.IP.To4() != nil {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	} else {
		conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})
	}
	if err != nil {
		return stunResult{Error: fmt.Sprintf("open UDP socket: %v", err)}
	}
	defer conn.Close()

	return runRFC5780STUN(ctx, conn, primaryAddr, true)
}

func runInTunnelSTUNTest(parentCtx context.Context, server, outboundTag string) stunResult {
	inst, _ := globalEngine.getInstanceAndProxyTags()
	if inst == nil || !inst.IsRunning() {
		return stunResult{Error: "xray instance is not running"}
	}

	target := normalizeSTUNServer(server)
	ctx, cancel := context.WithTimeout(parentCtx, stunTotalTimeout)
	defer cancel()

	primaryAddr, err := resolveUDP4Or6WithDNS(ctx, target, inst.DNS)
	if err != nil {
		return stunResult{Error: fmt.Sprintf("resolve %s: %v", target, err)}
	}

	dialCtx := ctx
	outTag := strings.TrimSpace(outboundTag)
	if outTag != "" && outTag != "proxy" && inst.Outbound != nil && inst.Outbound.GetHandler(outTag) != nil {
		dialCtx = session.SetForcedOutboundTagToContext(dialCtx, outTag)
	}

	pconn, err := core.DialUDP(dialCtx, inst)
	if err != nil {
		return stunResult{Error: fmt.Sprintf("dial in-tunnel UDP: %v", err)}
	}
	defer pconn.Close()

	// core.DialUDP's udpPacketConn has no-op SetReadDeadline, so pass hasDeadline=false
	// to use a single shared reader goroutine racing against context timeouts.
	return runRFC5780STUN(ctx, pconn, primaryAddr, false)
}

func resolveUDP4Or6(ctx context.Context, addr string) (*net.UDPAddr, error) {
	return resolveUDP4Or6WithDNS(ctx, addr, nil)
}

func resolveUDP4Or6WithDNS(ctx context.Context, addr string, dnsClient dnstypes.Client) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	if dnsClient != nil {
		if ips, _, lErr := dnsClient.LookupIP(ctx, host, dnstypes.IPOption{
			IPv4Enable: true,
			IPv6Enable: false,
			FakeEnable: false,
		}); lErr == nil && len(ips) > 0 {
			return &net.UDPAddr{IP: ips[0], Port: port}, nil
		}
		if ips, _, lErr := dnsClient.LookupIP(ctx, host, dnstypes.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		}); lErr == nil && len(ips) > 0 {
			return &net.UDPAddr{IP: ips[0], Port: port}, nil
		}
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses for %s", host)
		}
	}
	return &net.UDPAddr{IP: ips[0], Port: port}, nil
}

type stunExchangeReply struct {
	mappedAddr string
	otherAddr  *net.UDPAddr
	rttMs      int64
}

type stunReadResult struct {
	data []byte
	err  error
}

type stunPacketReader struct {
	conn        net.PacketConn
	hasDeadline bool
	ch          chan stunReadResult
	done        chan struct{}
}

func newSTUNPacketReader(conn net.PacketConn, hasDeadline bool) *stunPacketReader {
	r := &stunPacketReader{
		conn:        conn,
		hasDeadline: hasDeadline,
	}
	if !hasDeadline {
		r.ch = make(chan stunReadResult, 8)
		r.done = make(chan struct{})
		go func() {
			for {
				buf := make([]byte, 1500)
				n, _, err := conn.ReadFrom(buf)
				if err != nil {
					select {
					case r.ch <- stunReadResult{err: err}:
					case <-r.done:
					}
					return
				}
				select {
				case r.ch <- stunReadResult{data: buf[:n]}:
				case <-r.done:
					return
				}
			}
		}()
	}
	return r
}

func (r *stunPacketReader) close() {
	if r.done != nil {
		close(r.done)
	}
}

func (r *stunPacketReader) read(ctx context.Context) ([]byte, error) {
	if r.hasDeadline {
		if dl, ok := ctx.Deadline(); ok {
			_ = r.conn.SetReadDeadline(dl)
		}
		buf := make([]byte, 1500)
		n, _, err := r.conn.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-r.ch:
		return res.data, res.err
	}
}

func runRFC5780STUN(ctx context.Context, conn net.PacketConn, primary *net.UDPAddr, hasDeadline bool) stunResult {
	reader := newSTUNPacketReader(conn, hasDeadline)
	defer reader.close()

	// Test I: basic Binding Request to primary server IP:port.
	rep1, err := stunBindingExchange(ctx, conn, reader, primary, 0)
	if err != nil {
		return stunResult{Error: fmt.Sprintf("STUN binding failed: %v", err)}
	}

	res := stunResult{
		ExternalAddr: rep1.mappedAddr,
		LatencyMs:    rep1.rttMs,
	}

	if rep1.otherAddr == nil || rep1.otherAddr.IP == nil || rep1.otherAddr.Port == 0 ||
		rep1.otherAddr.IP.Equal(primary.IP) || rep1.otherAddr.Port == primary.Port {
		res.NATTypeSupported = false
		res.NATMapping = "Server lacks OTHER-ADDRESS (RFC 5780)"
		res.NATFiltering = "Unsupported by server"
		return res
	}

	res.NATTypeSupported = true

	// RFC 5780 Mapping Behavior:
	// Test II: same primary IP, alternate port.
	altPortAddr := &net.UDPAddr{IP: primary.IP, Port: rep1.otherAddr.Port}
	rep2, err2 := stunBindingExchange(ctx, conn, reader, altPortAddr, 0)
	if err2 != nil {
		res.NATMapping = "Unknown"
		if ctx.Err() != nil {
			res.NATFiltering = "Unknown"
			return res
		}
	} else if rep2.mappedAddr == rep1.mappedAddr {
		res.NATMapping = "Endpoint-Independent"
	} else {
		// Test III: alternate IP and alternate port.
		rep3, err3 := stunBindingExchange(ctx, conn, reader, rep1.otherAddr, 0)
		if err3 != nil {
			if ctx.Err() != nil {
				res.NATMapping = "Unknown"
				res.NATFiltering = "Unknown"
				return res
			}
			res.NATMapping = "Address and Port-Dependent"
		} else if rep3.mappedAddr == rep2.mappedAddr {
			res.NATMapping = "Address-Dependent"
		} else {
			res.NATMapping = "Address and Port-Dependent"
		}
	}

	// RFC 5780 Filtering Behavior:
	// CHANGE-REQUEST flags: bit 2 (0x04) = change IP, bit 1 (0x02) = change port.
	if _, err := stunBindingExchange(ctx, conn, reader, primary, 0x06); err == nil {
		res.NATFiltering = "Endpoint-Independent"
	} else if ctx.Err() != nil {
		res.NATFiltering = "Unknown"
	} else if _, err := stunBindingExchange(ctx, conn, reader, primary, 0x02); err == nil {
		res.NATFiltering = "Address-Dependent"
	} else if ctx.Err() != nil {
		res.NATFiltering = "Unknown"
	} else {
		res.NATFiltering = "Address and Port-Dependent"
	}

	return res
}

func stunBindingExchange(ctx context.Context, conn net.PacketConn, reader *stunPacketReader, target *net.UDPAddr, changeFlags byte) (*stunExchangeReply, error) {
	reqCtx, cancel := context.WithTimeout(ctx, stunSingleReqTimeout)
	defer cancel()

	var setters []stun.Setter
	setters = append(setters, stun.TransactionID, stun.BindingRequest)
	if changeFlags != 0 {
		setters = append(setters, stun.RawAttribute{
			Type:  stun.AttrChangeRequest,
			Value: []byte{0, 0, 0, changeFlags},
		})
	}
	msg, err := stun.Build(setters...)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	if _, err := conn.WriteTo(msg.Raw, target); err != nil {
		return nil, err
	}

	for {
		raw, err := reader.read(reqCtx)
		if err != nil {
			return nil, err
		}
		resp := new(stun.Message)
		resp.Raw = raw
		if err := resp.Decode(); err != nil {
			continue
		}
		if resp.TransactionID != msg.TransactionID {
			continue
		}

		mapped := ""
		var xorAddr stun.XORMappedAddress
		if err := xorAddr.GetFrom(resp); err == nil {
			mapped = xorAddr.String()
		} else {
			var plainAddr stun.MappedAddress
			if err := plainAddr.GetFrom(resp); err == nil {
				mapped = plainAddr.String()
			}
		}
		if mapped == "" {
			return nil, fmt.Errorf("STUN response missing mapped address")
		}

		var other *net.UDPAddr
		var oa stun.OtherAddress
		if err := oa.GetFrom(resp); err == nil && oa.IP != nil && oa.Port > 0 {
			other = &net.UDPAddr{IP: oa.IP, Port: oa.Port}
		} else {
			var ca stun.MappedAddress
			if err := ca.GetFromAs(resp, stun.AttrChangedAddress); err == nil && ca.IP != nil && ca.Port > 0 {
				other = &net.UDPAddr{IP: ca.IP, Port: ca.Port}
			}
		}

		rtt := time.Since(start).Milliseconds()
		if rtt < 1 {
			rtt = 1
		}
		return &stunExchangeReply{
			mappedAddr: mapped,
			otherAddr:  other,
			rttMs:      rtt,
		}, nil
	}
}

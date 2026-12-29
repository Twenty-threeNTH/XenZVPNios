package xray

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsQueryBufferCapacity = 500
	dnsInspectorMaxPending = 32
	dnsInspectorMaxTCPBuf  = 4096
)

var (
	fakeDNSv4Prefix = netip.MustParsePrefix("198.18.0.0/15")
	fakeDNSv6Prefix = netip.MustParsePrefix("fc00::/18")
)

type dnsQueryRecord struct {
	Seq         int64  `json:"seq"`
	TimestampMs int64  `json:"timestampMs"`
	Domain      string `json:"domain"`
	QType       string `json:"qType"`
	Action      string `json:"action"`
	Resolver    string `json:"resolver"`
	Outbound    string `json:"outbound"`
	Answer      string `json:"answer"`
	RCode       string `json:"rcode"`
	LatencyMs   int    `json:"latencyMs"`
}

type dnsQueryBuffer struct {
	mu       sync.Mutex
	capacity int
	entries  []dnsQueryRecord
	head     int
	count    int
	lastSeq  int64
}

func newDNSQueryBuffer(capacity int) *dnsQueryBuffer {
	if capacity <= 0 {
		capacity = dnsQueryBufferCapacity
	}
	return &dnsQueryBuffer{
		capacity: capacity,
		entries:  make([]dnsQueryRecord, capacity),
	}
}

func (b *dnsQueryBuffer) Append(rec dnsQueryRecord) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.entries) == 0 {
		b.entries = make([]dnsQueryRecord, b.capacity)
	}
	b.lastSeq++
	rec.Seq = b.lastSeq
	if rec.TimestampMs == 0 {
		rec.TimestampMs = time.Now().UnixMilli()
	}
	if b.count < len(b.entries) {
		idx := (b.head + b.count) % len(b.entries)
		b.entries[idx] = rec
		b.count++
	} else {
		b.entries[b.head] = rec
		b.head = (b.head + 1) % len(b.entries)
	}
	return b.lastSeq
}

func (b *dnsQueryBuffer) Since(since int64) ([]dnsQueryRecord, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.count == 0 {
		return []dnsQueryRecord{}, b.lastSeq
	}
	if since < 0 || since > b.lastSeq {
		since = 0
	}
	firstSeq := b.lastSeq - int64(b.count) + 1
	startOffset := 0
	if since >= firstSeq {
		delta := since - firstSeq + 1
		if delta >= int64(b.count) {
			return []dnsQueryRecord{}, b.lastSeq
		}
		startOffset = int(delta)
	}
	n := b.count - startOffset
	out := make([]dnsQueryRecord, n)
	capLen := len(b.entries)
	for i := 0; i < n; i++ {
		out[i] = b.entries[(b.head+startOffset+i)%capLen]
	}
	return out, b.lastSeq
}

func (b *dnsQueryBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.entries)
	b.head = 0
	b.count = 0
}

var globalDNSQueryBuffer = newDNSQueryBuffer(dnsQueryBufferCapacity)

type pendingDNSQuery struct {
	domain    string
	qType     string
	startedAt time.Time
}

// dnsFlowInspector observes raw port-53 DNS query/response payloads on a single
// tracked connection and emits structured records into dnsQueryBuffer without
// mutating or retaining Xray MultiBuffers.
type dnsFlowInspector struct {
	buf      *dnsQueryBuffer
	entry    *trackedConnection
	resolver string
	isTCP    bool

	mu         sync.Mutex
	pending    map[uint16]pendingDNSQuery
	tcpUpBuf   []byte
	tcpDownBuf []byte
	finished   bool
}

func newDNSFlowInspector(targetBuf *dnsQueryBuffer, dest xnet.Destination, entry *trackedConnection) *dnsFlowInspector {
	if targetBuf == nil {
		targetBuf = globalDNSQueryBuffer
	}
	return &dnsFlowInspector{
		buf:      targetBuf,
		entry:    entry,
		resolver: dest.NetAddr(),
		isTCP:    dest.Network == xnet.Network_TCP,
		pending:  make(map[uint16]pendingDNSQuery, 2),
	}
}

func (i *dnsFlowInspector) observeQuery(mb buf.MultiBuffer) {
	if i == nil || mb.IsEmpty() {
		return
	}
	if i.isTCP {
		for _, b := range mb {
			if b == nil || b.IsEmpty() {
				continue
			}
			i.observeTCPChunk(b.Bytes(), true)
		}
		return
	}
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		i.parseQueryPacket(b.Bytes())
	}
}

func (i *dnsFlowInspector) observeResponse(mb buf.MultiBuffer) {
	if i == nil || mb.IsEmpty() {
		return
	}
	if i.isTCP {
		for _, b := range mb {
			if b == nil || b.IsEmpty() {
				continue
			}
			i.observeTCPChunk(b.Bytes(), false)
		}
		return
	}
	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		i.parseResponsePacket(b.Bytes())
	}
}

func (i *dnsFlowInspector) observeTCPChunk(chunk []byte, isQuery bool) {
	var packets [][]byte

	i.mu.Lock()
	if i.finished {
		i.mu.Unlock()
		return
	}
	var stream *[]byte
	if isQuery {
		stream = &i.tcpUpBuf
	} else {
		stream = &i.tcpDownBuf
	}
	if len(*stream)+len(chunk) > dnsInspectorMaxTCPBuf {
		// Prevent unbounded buffering on malformed non-DNS TCP port 53 traffic.
		*stream = (*stream)[:0]
		i.mu.Unlock()
		return
	}
	*stream = append(*stream, chunk...)

	consumed := 0
	for len(*stream)-consumed >= 2 {
		msgLen := int(binary.BigEndian.Uint16((*stream)[consumed : consumed+2]))
		if msgLen == 0 || msgLen > dnsInspectorMaxTCPBuf-2 {
			consumed = len(*stream)
			break
		}
		if len(*stream)-consumed < 2+msgLen {
			break
		}
		pkt := make([]byte, msgLen)
		copy(pkt, (*stream)[consumed+2:consumed+2+msgLen])
		consumed += 2 + msgLen
		packets = append(packets, pkt)
	}
	if consumed == len(*stream) {
		*stream = (*stream)[:0]
	} else if consumed > 0 {
		remaining := copy(*stream, (*stream)[consumed:])
		*stream = (*stream)[:remaining]
	}
	i.mu.Unlock()

	for _, pkt := range packets {
		if isQuery {
			i.parseQueryPacket(pkt)
		} else {
			i.parseResponsePacket(pkt)
		}
	}
}

func (i *dnsFlowInspector) parseQueryPacket(pkt []byte) {
	if len(pkt) < 12 {
		return
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil || hdr.Response {
		return
	}
	q, err := p.Question()
	if err != nil {
		return
	}
	domain := normalizeDNSDomain(q.Name.String())
	if domain == "" {
		return
	}
	qType := formatDNSType(q.Type)

	i.mu.Lock()
	if !i.finished {
		if len(i.pending) >= dnsInspectorMaxPending {
			// Evict oldest pending query if a single flow pipelines excessively.
			var oldestID uint16
			var oldestAt time.Time
			first := true
			for id, pq := range i.pending {
				if first || pq.startedAt.Before(oldestAt) {
					oldestID = id
					oldestAt = pq.startedAt
					first = false
				}
			}
			delete(i.pending, oldestID)
		}
		i.pending[hdr.ID] = pendingDNSQuery{
			domain:    domain,
			qType:     qType,
			startedAt: time.Now(),
		}
	}
	i.mu.Unlock()
}

func (i *dnsFlowInspector) parseResponsePacket(pkt []byte) {
	if len(pkt) < 12 {
		return
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil || !hdr.Response {
		return
	}

	var respDomain, respQType string
	if q, qErr := p.Question(); qErr == nil {
		respDomain = normalizeDNSDomain(q.Name.String())
		respQType = formatDNSType(q.Type)
	}
	_ = p.SkipAllQuestions()

	answers := make([]string, 0, 4)
	isFakeDNS := false
	hasIPAnswer := false
	allIPsUnspecified := true

	for {
		ah, aErr := p.AnswerHeader()
		if aErr == dnsmessage.ErrSectionDone {
			break
		}
		if aErr != nil {
			break
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			if r, rErr := p.AResource(); rErr == nil {
				addr := netip.AddrFrom4(r.A)
				answers = append(answers, addr.String())
				hasIPAnswer = true
				if isFakeDNSIP(addr) {
					isFakeDNS = true
				}
				if !addr.IsUnspecified() {
					allIPsUnspecified = false
				}
			}
		case dnsmessage.TypeAAAA:
			if r, rErr := p.AAAAResource(); rErr == nil {
				addr := netip.AddrFrom16(r.AAAA)
				answers = append(answers, addr.String())
				hasIPAnswer = true
				if isFakeDNSIP(addr) {
					isFakeDNS = true
				}
				if !addr.IsUnspecified() {
					allIPsUnspecified = false
				}
			}
		case dnsmessage.TypeCNAME:
			if r, rErr := p.CNAMEResource(); rErr == nil {
				if name := normalizeDNSDomain(r.CNAME.String()); name != "" {
					answers = append(answers, name)
				}
			}
		case dnsmessage.TypeTXT:
			if r, rErr := p.TXTResource(); rErr == nil && len(r.TXT) > 0 {
				answers = append(answers, strings.Join(r.TXT, ""))
			}
		case dnsmessage.TypeMX:
			if r, rErr := p.MXResource(); rErr == nil {
				answers = append(answers, normalizeDNSDomain(r.MX.String()))
			}
		case dnsmessage.TypeNS:
			if r, rErr := p.NSResource(); rErr == nil {
				answers = append(answers, normalizeDNSDomain(r.NS.String()))
			}
		case dnsmessage.TypePTR:
			if r, rErr := p.PTRResource(); rErr == nil {
				answers = append(answers, normalizeDNSDomain(r.PTR.String()))
			}
		case dnsmessage.TypeSRV:
			if r, rErr := p.SRVResource(); rErr == nil {
				answers = append(answers, fmt.Sprintf("%s:%d", normalizeDNSDomain(r.Target.String()), r.Port))
			}
		default:
			_ = p.SkipAnswer()
		}
		if len(answers) >= 6 {
			break
		}
	}

	i.mu.Lock()
	finished := i.finished
	pq, found := i.pending[hdr.ID]
	if found {
		delete(i.pending, hdr.ID)
	}
	i.mu.Unlock()
	if finished {
		return
	}

	domain := pq.domain
	if domain == "" {
		domain = respDomain
	}
	qType := pq.qType
	if qType == "" {
		qType = respQType
	}
	if domain == "" {
		return
	}

	latencyMs := 0
	if found && !pq.startedAt.IsZero() {
		latencyMs = int(time.Since(pq.startedAt).Milliseconds())
		if latencyMs < 0 {
			latencyMs = 0
		}
	}

	outbound := i.currentOutbound()
	rcode := formatDNSRCode(hdr.RCode)
	action := classifyDNSResponseAction(hdr.RCode, outbound, isFakeDNS, hasIPAnswer && allIPsUnspecified)

	i.buf.Append(dnsQueryRecord{
		TimestampMs: time.Now().UnixMilli(),
		Domain:      domain,
		QType:       qType,
		Action:      action,
		Resolver:    i.resolver,
		Outbound:    outbound,
		Answer:      strings.Join(answers, ", "),
		RCode:       rcode,
		LatencyMs:   latencyMs,
	})
}

func (i *dnsFlowInspector) finish(dispatchErr error) {
	if i == nil {
		return
	}

	i.mu.Lock()
	if i.finished {
		i.mu.Unlock()
		return
	}
	i.finished = true
	remaining := make([]pendingDNSQuery, 0, len(i.pending))
	for _, pq := range i.pending {
		remaining = append(remaining, pq)
	}
	i.pending = nil
	i.tcpUpBuf = nil
	i.tcpDownBuf = nil
	i.mu.Unlock()

	if len(remaining) == 0 {
		return
	}

	outbound := i.currentOutbound()
	action := "dropped"
	rcode := "DROPPED"
	answer := ""

	if strings.EqualFold(outbound, "block") {
		action = "blocked"
		rcode = "BLOCKED"
	} else if dispatchErr != nil && !errors.Is(dispatchErr, context.Canceled) {
		action = "error"
		rcode = "ERROR"
		answer = dispatchErr.Error()
		if len(answer) > 120 {
			answer = answer[:120]
		}
	}

	now := time.Now()
	nowMs := now.UnixMilli()
	for _, pq := range remaining {
		latencyMs := 0
		if !pq.startedAt.IsZero() {
			latencyMs = int(now.Sub(pq.startedAt).Milliseconds())
			if latencyMs < 0 {
				latencyMs = 0
			}
		}
		i.buf.Append(dnsQueryRecord{
			TimestampMs: nowMs,
			Domain:      pq.domain,
			QType:       pq.qType,
			Action:      action,
			Resolver:    i.resolver,
			Outbound:    outbound,
			Answer:      answer,
			RCode:       rcode,
			LatencyMs:   latencyMs,
		})
	}
}

func (i *dnsFlowInspector) currentOutbound() string {
	if i.entry == nil {
		return ""
	}
	i.entry.mu.Lock()
	out := i.entry.outbound
	i.entry.mu.Unlock()
	return out
}

func isFakeDNSIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.Is4() {
		return fakeDNSv4Prefix.Contains(addr)
	}
	if addr.Is4In6() {
		return fakeDNSv4Prefix.Contains(addr.Unmap())
	}
	return fakeDNSv6Prefix.Contains(addr)
}

func classifyDNSResponseAction(rcode dnsmessage.RCode, outbound string, isFakeDNS bool, isZeroSinkhole bool) string {
	if isFakeDNS {
		return "fakedns"
	}
	if strings.EqualFold(outbound, "block") {
		return "blocked"
	}
	switch rcode {
	case dnsmessage.RCodeSuccess:
		if isZeroSinkhole {
			return "blocked"
		}
		return "resolved"
	case dnsmessage.RCodeRefused:
		return "blocked"
	case dnsmessage.RCodeNameError:
		return "resolved"
	default:
		return "error"
	}
}

func normalizeDNSDomain(raw string) string {
	return strings.TrimSuffix(strings.TrimSpace(raw), ".")
}

func formatDNSType(t dnsmessage.Type) string {
	switch uint16(t) {
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	}
	s := t.String()
	if strings.HasPrefix(s, "Type") {
		return strings.TrimPrefix(s, "Type")
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}

func formatDNSRCode(rc dnsmessage.RCode) string {
	switch rc {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	default:
		return strings.ToUpper(strings.TrimPrefix(rc.String(), "RCode"))
	}
}

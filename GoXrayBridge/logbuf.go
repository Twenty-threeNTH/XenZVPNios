package xray

import (
	"strings"
	"sync"
	"time"

	applog "github.com/xtls/xray-core/app/log"
	commonlog "github.com/xtls/xray-core/common/log"
)

const (
	logLevelError   int32 = 2
	logLevelWarning int32 = 3
	logLevelInfo    int32 = 4
	logLevelDebug   int32 = 5
)

type logEntry struct {
	Seq         int64  `json:"seq"`
	Level       int32  `json:"level"`
	TimestampMs int64  `json:"timestampMs"`
	Message     string `json:"message"`
}

const maxLogMessageBytes = 4096

type logRingBuffer struct {
	mu       sync.Mutex
	maxLines int
	entries  []logEntry
	head     int
	count    int
	lastSeq  int64
}

func newLogRingBuffer(maxLines int) *logRingBuffer {
	if maxLines <= 0 {
		maxLines = 350
	}
	return &logRingBuffer{
		maxLines: maxLines,
		entries:  make([]logEntry, maxLines),
	}
}

func (b *logRingBuffer) SetMaxLines(n int) {
	if n < 50 {
		n = 50
	}
	if n > 2000 {
		n = 2000
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n == b.maxLines && len(b.entries) == n {
		return
	}
	next := make([]logEntry, n)
	keep := min(b.count, n)
	startOffset := b.count - keep
	for i := 0; i < keep; i++ {
		next[i] = b.entries[(b.head+startOffset+i)%len(b.entries)]
	}
	b.entries = next
	b.maxLines = n
	b.head = 0
	b.count = keep
}

func (b *logRingBuffer) Append(level int32, msg string) {
	cleaned := strings.TrimSpace(msg)
	if cleaned == "" {
		return
	}
	if level == logLevelWarning && strings.Contains(cleaned, "The feature gRPC transport") {
		return
	}
	if len(cleaned) > maxLogMessageBytes {
		cleaned = cleaned[:maxLogMessageBytes] + "..."
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.entries) == 0 {
		b.entries = make([]logEntry, b.maxLines)
	}
	b.lastSeq++
	entry := logEntry{
		Seq:         b.lastSeq,
		Level:       level,
		TimestampMs: time.Now().UnixMilli(),
		Message:     cleaned,
	}
	if b.count < len(b.entries) {
		idx := (b.head + b.count) % len(b.entries)
		b.entries[idx] = entry
		b.count++
	} else {
		b.entries[b.head] = entry
		b.head = (b.head + 1) % len(b.entries)
	}
}

func (b *logRingBuffer) Since(since int64) ([]logEntry, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.count == 0 {
		return []logEntry{}, b.lastSeq
	}
	if since < 0 || since > b.lastSeq {
		since = 0
	}
	firstSeq := b.lastSeq - int64(b.count) + 1
	startOffset := 0
	if since >= firstSeq {
		delta := since - firstSeq + 1
		if delta >= int64(b.count) {
			return []logEntry{}, b.lastSeq
		}
		startOffset = int(delta)
	}
	n := b.count - startOffset
	out := make([]logEntry, n)
	capLen := len(b.entries)
	for i := 0; i < n; i++ {
		out[i] = b.entries[(b.head+startOffset+i)%capLen]
	}
	return out, b.lastSeq
}

func (b *logRingBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.entries)
	b.head = 0
	b.count = 0
}

var (
	globalLogBuffer         = newLogRingBuffer(350)
	xrayLogHandlerOnce      sync.Once
	xrayLogHandlerCreatorMu sync.Mutex
)

type ringLogHandler struct {
	buf *logRingBuffer
}

func (h *ringLogHandler) Handle(msg commonlog.Message) {
	if msg == nil {
		return
	}
	level, text := classifyLogMessage(msg)
	if text == "" {
		return
	}
	h.buf.Append(level, text)
}

func (h *ringLogHandler) Close() error {
	return nil
}

func classifyLogMessage(msg commonlog.Message) (int32, string) {
	if wrapped, ok := msg.(*applog.MaskedMsgWrapper); ok && wrapped != nil && wrapped.Message != nil {
		level, _ := classifyLogMessage(wrapped.Message)
		return level, strings.TrimSpace(wrapped.String())
	}
	switch m := msg.(type) {
	case *commonlog.GeneralMessage:
		return severityToLevel(m.Severity), strings.TrimSpace(m.String())
	case *commonlog.AccessMessage:
		return logLevelInfo, strings.TrimSpace(m.String())
	case *commonlog.DNSLog:
		return logLevelDebug, strings.TrimSpace(m.String())
	default:
		return logLevelInfo, strings.TrimSpace(msg.String())
	}
}

func severityToLevel(sev commonlog.Severity) int32 {
	switch sev {
	case commonlog.Severity_Error:
		return logLevelError
	case commonlog.Severity_Warning:
		return logLevelWarning
	case commonlog.Severity_Info:
		return logLevelInfo
	case commonlog.Severity_Debug:
		return logLevelDebug
	default:
		return logLevelInfo
	}
}

func registerXrayLogHandlersOnce() {
	xrayLogHandlerOnce.Do(func() {
		xrayLogHandlerCreatorMu.Lock()
		defer xrayLogHandlerCreatorMu.Unlock()

		handler := &ringLogHandler{buf: globalLogBuffer}
		applog.HandlerCreators[applog.LogType_Console] = func(_ applog.LogType, _ applog.HandlerCreatorOptions) (commonlog.Handler, error) {
			return handler, nil
		}
		commonlog.RegisterHandler(handler)
	})
}

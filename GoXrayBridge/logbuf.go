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

type logRingBuffer struct {
	mu       sync.Mutex
	maxLines int
	entries  []logEntry
	lastSeq  int64
}

func newLogRingBuffer(maxLines int) *logRingBuffer {
	if maxLines <= 0 {
		maxLines = 350
	}
	return &logRingBuffer{
		maxLines: maxLines,
		entries:  make([]logEntry, 0, maxLines),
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
	b.maxLines = n
	if len(b.entries) > b.maxLines {
		drop := len(b.entries) - b.maxLines
		b.entries = append([]logEntry(nil), b.entries[drop:]...)
	}
}

func (b *logRingBuffer) Append(level int32, msg string) {
	cleaned := strings.TrimSpace(msg)
	if cleaned == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastSeq++
	entry := logEntry{
		Seq:         b.lastSeq,
		Level:       level,
		TimestampMs: time.Now().UnixMilli(),
		Message:     cleaned,
	}
	if len(b.entries) >= b.maxLines {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = entry
	} else {
		b.entries = append(b.entries, entry)
	}
}

func (b *logRingBuffer) Since(since int64) ([]logEntry, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if since < 0 || since > b.lastSeq {
		since = 0
	}
	out := make([]logEntry, 0, len(b.entries))
	for _, entry := range b.entries {
		if entry.Seq > since {
			out = append(out, entry)
		}
	}
	return out, b.lastSeq
}

func (b *logRingBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries = b.entries[:0]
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

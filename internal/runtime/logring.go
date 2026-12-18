package runtime

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	defaultLogRingCap    = 4000
	defaultLogQueryLimit = 200
	maxLogQueryLimit     = 2000
)

// ansiEscapeRe matches ANSI CSI, OSC, 8-bit CSI, and 2-byte ESC terminal control sequences.
var ansiEscapeRe = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b[@-Z\\\\-_]|\u009b[0-9;?]*[ -/]*[@-~]")

// sanitizeLogText strips ANSI CSI/OSC escape sequences and escapes all C0/C1 control characters
// (< 0x20, 0x7f, 0x80..0x9f including NEL \u0085) and Unicode line/paragraph separators (\u2028, \u2029).
func sanitizeLogText(s string) string {
	if s == "" {
		return ""
	}
	if strings.IndexByte(s, 0x1b) >= 0 || strings.ContainsRune(s, '\u009b') {
		s = ansiEscapeRe.ReplaceAllString(s, "")
	}
	var b strings.Builder
	dirty := false
	for i, r := range s {
		var esc string
		switch {
		case r == '\r':
			esc = `\r`
		case r == '\n':
			esc = `\n`
		case r == '\t':
			esc = `\t`
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			esc = fmt.Sprintf(`\x%02x`, r)
		case r == '\u2028' || r == '\u2029':
			esc = fmt.Sprintf(`\u%04x`, r)
		}
		if esc != "" {
			if !dirty {
				b.Grow(len(s) + 8)
				b.WriteString(s[:i])
				dirty = true
			}
			b.WriteString(esc)
		} else if dirty {
			b.WriteRune(r)
		}
	}
	if !dirty {
		return s
	}
	return b.String()
}

func sanitizeLogFields(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[sanitizeLogText(k)] = sanitizeLogValue(v, 0)
	}
	return out
}

func sanitizeLogValue(v any, depth int) any {
	if v == nil {
		return nil
	}
	if depth > 8 {
		return "[redacted:max-depth]"
	}
	switch val := v.(type) {
	case string:
		return sanitizeLogText(val)
	case map[string]any:
		if len(val) == 0 {
			return nil
		}
		cp := make(map[string]any, len(val))
		for k, elem := range val {
			cp[sanitizeLogText(k)] = sanitizeLogValue(elem, depth+1)
		}
		return cp
	case map[string]string:
		if len(val) == 0 {
			return nil
		}
		cp := make(map[string]string, len(val))
		for k, s := range val {
			cp[sanitizeLogText(k)] = sanitizeLogText(s)
		}
		return cp
	case map[string][]string:
		if len(val) == 0 {
			return nil
		}
		cp := make(map[string][]string, len(val))
		for k, list := range val {
			sanList := make([]string, len(list))
			for i, s := range list {
				sanList[i] = sanitizeLogText(s)
			}
			cp[sanitizeLogText(k)] = sanList
		}
		return cp
	case []string:
		if val == nil {
			return nil
		}
		cp := make([]string, len(val))
		for i, s := range val {
			cp[i] = sanitizeLogText(s)
		}
		return cp
	case []any:
		if val == nil {
			return nil
		}
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = sanitizeLogValue(elem, depth+1)
		}
		return cp
	default:
		return v
	}
}

// ParseLogLevel validates and normalizes a log level string ("debug", "info", "warn", "error")
// returning the canonical lowercase level name and its numeric severity rank.
func ParseLogLevel(raw string) (string, int, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return "debug", 0, true
	case "info":
		return "info", 1, true
	case "warn":
		return "warn", 2, true
	case "error":
		return "error", 3, true
	default:
		return "", 0, false
	}
}

func normalizeLoggingConfig(cfg v1.LoggingConfig) v1.LoggingConfig {
	lvl, _, ok := ParseLogLevel(cfg.Level)
	if !ok {
		lvl = "info"
	}
	maxMB := cfg.MaxFileMB
	if maxMB == 0 {
		maxMB = 10
	} else if maxMB < 1 {
		maxMB = 1
	} else if maxMB > 100 {
		maxMB = 100
	}
	maxBackups := cfg.MaxBackups
	if maxBackups == 0 {
		maxBackups = 5
	} else if maxBackups < 1 {
		maxBackups = 1
	} else if maxBackups > 20 {
		maxBackups = 20
	}
	return v1.LoggingConfig{
		Level:       lvl,
		FileEnabled: cfg.FileEnabled,
		MaxFileMB:   maxMB,
		MaxBackups:  maxBackups,
	}
}

// LogFilter specifies query criteria for LogRing.QueryFilter.
type LogFilter struct {
	Level     string // exact level match (debug | info | warn | error)
	MinLevel  string // minimum severity threshold (debug | info | warn | error)
	Component string // case-insensitive component match
	Search    string // case-insensitive substring match against message, component, and formatted fields
	Limit     int    // default 200, max 2000
	SinceSeq  int64  // only entries with Seq > SinceSeq
}

// LogRing retains bounded structured daemon logs in memory, mirrors formatted lines to an optional
// io.Writer and private rotating log file, scrubs secrets, and forwards entries to EventBus.
type LogRing struct {
	minRank atomic.Int32

	mu              sync.Mutex
	sinkMu          sync.Mutex
	seq             int64
	totalLogged     int64
	entries         []v1.LogEntry
	head            int
	count           int
	cap             int
	cfg             v1.LoggingConfig
	componentCounts map[string]int
	bus             *EventBus
	logBus          *EventBus
	mirror          io.Writer
	fileSink        *rotatingLogFile
}

// NewLogRing builds an in-memory bounded structured logger (default level "info").
func NewLogRing(bus *EventBus, mirror io.Writer) *LogRing {
	return NewLogRingWithFile(bus, mirror, "", v1.LoggingConfig{
		Level:       "info",
		FileEnabled: false,
		MaxFileMB:   10,
		MaxBackups:  5,
	})
}

// NewLogRingWithFile builds a bounded structured logger with an optional persistent rotating file sink.
func NewLogRingWithFile(bus *EventBus, mirror io.Writer, logDir string, cfg v1.LoggingConfig) *LogRing {
	norm := normalizeLoggingConfig(cfg)
	_, rank, _ := ParseLogLevel(norm.Level)
	l := &LogRing{
		cap:             defaultLogRingCap,
		entries:         make([]v1.LogEntry, defaultLogRingCap),
		cfg:             norm,
		componentCounts: make(map[string]int),
		bus:             bus,
		logBus:          NewEventBus(),
		mirror:          mirror,
		fileSink:        newRotatingLogFile(logDir, norm),
	}
	l.minRank.Store(int32(rank))
	return l
}

// Configure live-updates the minimum log level and rotating file settings without restarting Core.
func (l *LogRing) Configure(cfg v1.LoggingConfig) {
	if l == nil {
		return
	}
	norm := normalizeLoggingConfig(cfg)
	_, rank, _ := ParseLogLevel(norm.Level)

	l.mu.Lock()
	l.cfg = norm
	sink := l.fileSink
	l.mu.Unlock()

	l.minRank.Store(int32(rank))
	if sink != nil {
		sink.Configure(norm)
	}
}

// Status returns live telemetry for the structured log ring and rotating file sink.
func (l *LogRing) Status() v1.LoggingStatus {
	if l == nil {
		return v1.LoggingStatus{}
	}
	l.mu.Lock()
	cfg := l.cfg
	ringCount := l.count
	ringCap := l.cap
	totalLogged := l.totalLogged
	comps := make([]string, 0, len(l.componentCounts))
	for c, count := range l.componentCounts {
		if count > 0 {
			comps = append(comps, c)
		}
	}
	sink := l.fileSink
	l.mu.Unlock()

	sort.Strings(comps)

	st := v1.LoggingStatus{
		Level:       cfg.Level,
		FileEnabled: cfg.FileEnabled && sink != nil,
		MaxFileMB:   cfg.MaxFileMB,
		MaxBackups:  cfg.MaxBackups,
		RingCount:   ringCount,
		RingCap:     ringCap,
		TotalLogged: totalLogged,
		Components:  comps,
	}
	if sink != nil {
		fp, fsize, ferr := sink.Status()
		st.FilePath = fp
		st.FileSize = fsize
		st.LastError = ferr
	}
	return st
}

// Clear empties the in-memory log ring while preserving monotonic sequence counters.
func (l *LogRing) Clear() {
	if l == nil {
		return
	}
	l.mu.Lock()
	clear(l.entries)
	l.head = 0
	l.count = 0
	clear(l.componentCounts)
	bus := l.bus
	l.mu.Unlock()
	if bus != nil {
		bus.Publish("logs.cleared", "", map[string]bool{"cleared": true})
	}
}

// Close flushes and closes the persistent rotating log file handle, if open.
func (l *LogRing) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	sink := l.fileSink
	logBus := l.logBus
	l.mu.Unlock()
	if logBus != nil {
		logBus.Close()
	}
	if sink != nil {
		return sink.Close()
	}
	return nil
}

// SubscribeStream subscribes to the dedicated log-only SSE event bus so verbose debug logs
// never compete with control-plane state/job events on the main EventBus.
func (l *LogRing) SubscribeStream(afterSeq int64) (*EventSubscription, error) {
	if l == nil || l.logBus == nil {
		return nil, ErrEventBusClosed
	}
	return l.logBus.Subscribe(afterSeq)
}

// LogBus returns the dedicated log-only EventBus backing GET /api/v1/logs/stream.
func (l *LogRing) LogBus() *EventBus {
	if l == nil {
		return nil
	}
	return l.logBus
}

// ReadLogFile returns the raw contents of the active or rotated daemon log file (bounded to 16 MiB).
// If name is empty and the file sink is unavailable, returns an empty error of os.ErrNotExist.
func (l *LogRing) ReadLogFile(name string) (string, []byte, error) {
	if l == nil {
		return "", nil, fmt.Errorf("log sink unavailable")
	}
	l.mu.Lock()
	sink := l.fileSink
	l.mu.Unlock()
	return sink.ReadFile(name)
}

func (l *LogRing) Info(component, msg string, fields map[string]any) {
	l.log("info", component, msg, fields)
}
func (l *LogRing) Warn(component, msg string, fields map[string]any) {
	l.log("warn", component, msg, fields)
}
func (l *LogRing) Error(component, msg string, fields map[string]any) {
	l.log("error", component, msg, fields)
}
func (l *LogRing) Debug(component, msg string, fields map[string]any) {
	l.log("debug", component, msg, fields)
}

func (l *LogRing) log(level, component, msg string, fields map[string]any) {
	if l == nil {
		return
	}
	normLevel, rank, ok := ParseLogLevel(level)
	if !ok {
		normLevel, rank = "info", 1
	}
	if int32(rank) < l.minRank.Load() {
		return
	}

	comp := sanitizeLogText(strings.TrimSpace(component))
	if comp == "" {
		comp = "core"
	}
	cleanMsg := sanitizeLogText(scrubTextSecrets(msg))
	cleanFields := sanitizeLogFields(scrubMapSecrets(fields))

	// Acquire sinkMu before l.mu (strictly ordered; no reader acquires sinkMu) so mirror/file
	// sink writes are emitted in exact monotonic sequence order without holding l.mu during I/O.
	l.sinkMu.Lock()
	l.mu.Lock()
	if int32(rank) < l.minRank.Load() {
		l.mu.Unlock()
		l.sinkMu.Unlock()
		return
	}
	l.seq++
	l.totalLogged++
	entry := v1.LogEntry{
		Seq:       l.seq,
		Timestamp: time.Now().UTC(),
		Level:     normLevel,
		Component: comp,
		Message:   cleanMsg,
		Fields:    cleanFields,
	}
	if l.count >= l.cap {
		evicted := l.entries[l.head]
		if c := l.componentCounts[evicted.Component]; c <= 1 {
			delete(l.componentCounts, evicted.Component)
		} else {
			l.componentCounts[evicted.Component] = c - 1
		}
		l.entries[l.head] = entry
		l.head = (l.head + 1) % l.cap
	} else {
		l.entries[(l.head+l.count)%l.cap] = entry
		l.count++
	}
	l.componentCounts[comp]++
	w := l.mirror
	sink := l.fileSink
	bus := l.bus
	logBus := l.logBus
	l.mu.Unlock()

	if w != nil || sink != nil {
		line := formatLogLine(entry)
		if w != nil {
			_, _ = io.WriteString(w, line)
		}
		if sink != nil {
			sink.WriteLine([]byte(line))
		}
	}
	l.sinkMu.Unlock()
	if logBus != nil {
		logBus.Publish("log.entry", "", entry)
	}
	if bus != nil {
		bus.Publish("log.entry", "", entry)
	}
}

// Query filters recent log entries by exact level, sequence cursor, and limit.
func (l *LogRing) Query(level string, limit int, sinceSeq int64) []v1.LogEntry {
	return l.QueryFilter(LogFilter{
		Level:    level,
		Limit:    limit,
		SinceSeq: sinceSeq,
	})
}

// QueryFilter filters recent log entries by exact level, minimum severity, component,
// case-insensitive search substring (message, component, and formatted fields), sequence cursor, and limit.
func (l *LogRing) QueryFilter(filter LogFilter) []v1.LogEntry {
	if l == nil {
		return []v1.LogEntry{}
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = defaultLogQueryLimit
	} else if limit > maxLogQueryLimit {
		limit = maxLogQueryLimit
	}

	exactLevel := strings.ToLower(strings.TrimSpace(filter.Level))
	hasMinLevel := false
	minRank := 0
	if rawMin := strings.TrimSpace(filter.MinLevel); rawMin != "" {
		_, r, ok := ParseLogLevel(rawMin)
		if !ok {
			return []v1.LogEntry{}
		}
		hasMinLevel = true
		minRank = r
	}
	comp := strings.ToLower(strings.TrimSpace(filter.Component))
	search := strings.ToLower(strings.TrimSpace(filter.Search))

	l.mu.Lock()
	defer l.mu.Unlock()

	out := make([]v1.LogEntry, 0)
	for i := 0; i < l.count; i++ {
		e := l.entries[(l.head+i)%l.cap]
		if e.Seq <= filter.SinceSeq {
			continue
		}
		if exactLevel != "" && !strings.EqualFold(e.Level, exactLevel) {
			continue
		}
		if hasMinLevel {
			_, er, _ := ParseLogLevel(e.Level)
			if er < minRank {
				continue
			}
		}
		if comp != "" && !strings.EqualFold(e.Component, comp) {
			continue
		}
		if search != "" {
			matched := strings.Contains(strings.ToLower(e.Message), search) ||
				strings.Contains(strings.ToLower(e.Component), search)
			if !matched && len(e.Fields) > 0 {
				matched = strings.Contains(strings.ToLower(formatLogFields(e.Fields)), search)
			}
			if !matched {
				continue
			}
		}
		out = append(out, e)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

func formatLogLine(entry v1.LogEntry) string {
	ts := entry.Timestamp.UTC().Format("2006-01-02T15:04:05.000Z")
	comp := sanitizeLogText(entry.Component)
	msg := sanitizeLogText(entry.Message)
	fieldsStr := formatLogFields(entry.Fields)
	if fieldsStr != "" {
		return fmt.Sprintf("%s [%s] %s: %s %s\n", ts, strings.ToUpper(entry.Level), comp, msg, fieldsStr)
	}
	return fmt.Sprintf("%s [%s] %s: %s\n", ts, strings.ToUpper(entry.Level), comp, msg)
}

func formatLogFields(fields map[string]any) string {
	if len(fields) == 0 {
		return ""
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(sanitizeLogText(k))
		b.WriteByte('=')
		b.WriteString(formatLogFieldValue(fields[k]))
	}
	return b.String()
}

func formatLogFieldValue(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case string:
		return formatLogScalar(val)
	case bool:
		return strconv.FormatBool(val)
	case int:
		return strconv.Itoa(val)
	case int8:
		return strconv.FormatInt(int64(val), 10)
	case int16:
		return strconv.FormatInt(int64(val), 10)
	case int32:
		return strconv.FormatInt(int64(val), 10)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint:
		return strconv.FormatUint(uint64(val), 10)
	case uint8:
		return strconv.FormatUint(uint64(val), 10)
	case uint16:
		return strconv.FormatUint(uint64(val), 10)
	case uint32:
		return strconv.FormatUint(uint64(val), 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case float32:
		f := float64(val)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return strconv.Quote(fmt.Sprint(val))
		}
		return strconv.FormatFloat(f, 'f', -1, 32)
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return strconv.Quote(fmt.Sprint(val))
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case time.Time:
		return val.UTC().Format(time.RFC3339)
	case time.Duration:
		return val.String()
	default:
		if raw, err := json.Marshal(v); err == nil {
			return formatLogScalar(string(raw))
		}
		return formatLogScalar(fmt.Sprint(v))
	}
}

func formatLogScalar(s string) string {
	s = sanitizeLogText(s)
	if s == "" {
		return `""`
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == '"' || c == '=' || c == 0x7f {
			return strconv.Quote(s)
		}
	}
	return s
}

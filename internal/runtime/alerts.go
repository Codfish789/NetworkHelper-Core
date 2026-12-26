package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Codfish789/NetworkHelper-Core/internal/buildinfo"
	"github.com/Codfish789/NetworkHelper-Core/internal/config"
	"github.com/Codfish789/NetworkHelper-Core/internal/netguard"
	"github.com/Codfish789/NetworkHelper-Core/internal/redact"
	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

const (
	alertDeliveryTimeout = 10 * time.Second
	maxConcurrentAlerts  = 4
	maxCooldownKeys      = 256
	defaultTelegramBase  = "https://api.telegram.org"
)

// AlertManager handles cooldown-debounced, SSRF-protected async alert delivery and synchronous
// test delivery for headless NetworkHelper-Core deployments.
type AlertManager struct {
	daemon *Daemon
	ctx    context.Context
	cancel context.CancelFunc
	sem    chan struct{}
	wg     sync.WaitGroup

	mu          sync.Mutex
	sentCount   int64
	failedCount int64
	lastSentAt  time.Time
	lastError   string
	lastByKey   map[string]time.Time

	// Injectable hooks for deterministic unit testing.
	nowFn func() time.Time
}

// NewAlertManager creates an AlertManager bound to daemon.
func NewAlertManager(d *Daemon) *AlertManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &AlertManager{
		daemon:    d,
		ctx:       ctx,
		cancel:    cancel,
		sem:       make(chan struct{}, maxConcurrentAlerts),
		lastByKey: make(map[string]time.Time),
	}
}

// Close cancels in-flight alert deliveries and waits briefly for goroutines to exit cleanly.
func (m *AlertManager) Close() {
	if m == nil {
		return
	}
	m.cancel()
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func (m *AlertManager) nowUTC() time.Time {
	if m != nil && m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

// Status returns a secret-redacted runtime status snapshot of AlertManager.
func (m *AlertManager) Status() v1.AlertsStatus {
	var cfg v1.AlertsConfig
	if m != nil && m.daemon != nil && m.daemon.cfgStore != nil {
		c, _ := m.daemon.cfgStore.Snapshot()
		cfg = c.Alerts
	}
	urlConfigured := strings.TrimSpace(cfg.URL) != ""
	if cfg.Provider == "telegram" && !urlConfigured && strings.TrimSpace(cfg.Token) != "" && strings.TrimSpace(cfg.ChatID) != "" {
		urlConfigured = true
	}
	if m == nil {
		return v1.AlertsStatus{
			Enabled:         cfg.Enabled,
			Provider:        cfg.Provider,
			URLConfigured:   urlConfigured,
			TokenConfigured: strings.TrimSpace(cfg.Token) != "",
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return v1.AlertsStatus{
		Enabled:         cfg.Enabled,
		Provider:        cfg.Provider,
		URLConfigured:   urlConfigured,
		TokenConfigured: strings.TrimSpace(cfg.Token) != "",
		SentCount:       m.sentCount,
		FailedCount:     m.failedCount,
		LastSentAt:      m.lastSentAt,
		LastError:       m.lastError,
	}
}

func alertEventSubscribed(cfg v1.AlertsConfig, event string) bool {
	if len(cfg.Events) == 0 {
		return true
	}
	ev := strings.ToLower(strings.TrimSpace(event))
	for _, subscribed := range cfg.Events {
		if strings.EqualFold(strings.TrimSpace(subscribed), ev) {
			return true
		}
	}
	return false
}

// Notify asynchronously dispatches a cooldown-debounced alert when alerts are enabled and event is subscribed.
// Never blocks the caller and never logs or exposes configured tokens or URL query secrets.
func (m *AlertManager) Notify(event, dedupeKey, title, message string, details map[string]any) {
	if m == nil || m.daemon == nil || m.daemon.cfgStore == nil {
		return
	}
	fullCfg, _ := m.daemon.cfgStore.Snapshot()
	cfg := fullCfg.Alerts
	if !cfg.Enabled {
		return
	}
	if !alertEventSubscribed(cfg, event) {
		return
	}

	cooldownSec := cfg.CooldownSec
	if cooldownSec < config.MinAlertCooldownSec {
		cooldownSec = config.DefaultAlertCooldownSec
	}
	cooldown := time.Duration(cooldownSec) * time.Second
	now := m.nowUTC()
	key := strings.ToLower(strings.TrimSpace(event)) + "|" + strings.TrimSpace(dedupeKey)

	m.mu.Lock()
	if prev, ok := m.lastByKey[key]; ok && now.Sub(prev) < cooldown {
		m.mu.Unlock()
		return
	}
	if len(m.lastByKey) >= maxCooldownKeys {
		for k, ts := range m.lastByKey {
			if now.Sub(ts) >= cooldown {
				delete(m.lastByKey, k)
			}
		}
		if len(m.lastByKey) >= maxCooldownKeys {
			clear(m.lastByKey)
		}
	}
	m.lastByKey[key] = now
	m.mu.Unlock()

	select {
	case m.sem <- struct{}{}:
	default:
		return
	}
	if m.ctx.Err() != nil {
		<-m.sem
		return
	}

	scrubbedTitle := redact.Text(title)
	scrubbedMsg := redact.Text(message)
	scrubbedDetails := redact.Map(details)

	m.wg.Add(1)
	go func() {
		defer func() {
			<-m.sem
			m.wg.Done()
		}()
		ctx, cancel := context.WithTimeout(m.ctx, alertDeliveryTimeout)
		defer cancel()
		statusCode, err := m.deliver(ctx, cfg, fullCfg.OutboundInterface, event, scrubbedTitle, scrubbedMsg, scrubbedDetails)
		m.recordDelivery(cfg.Provider, event, statusCode, err)
	}()
}

// SendTest synchronously sends a test alert using current Alerts configuration and returns the delivery result.
func (m *AlertManager) SendTest(ctx context.Context) v1.AlertTestResponse {
	if m == nil || m.daemon == nil || m.daemon.cfgStore == nil {
		return v1.AlertTestResponse{Sent: false, Error: "alert manager unavailable"}
	}
	fullCfg, _ := m.daemon.cfgStore.Snapshot()
	cfg := fullCfg.Alerts
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider == "" {
		provider = "webhook"
	}

	runCtx, cancel := context.WithTimeout(ctx, alertDeliveryTimeout)
	defer cancel()
	statusCode, err := m.deliver(
		runCtx,
		cfg,
		fullCfg.OutboundInterface,
		"test",
		"NetworkHelper-Core Alert Test",
		fmt.Sprintf("Test notification from NetworkHelper-Core %s", buildinfo.Version),
		map[string]any{"test": true, "version": buildinfo.Version},
	)
	m.recordDelivery(provider, "test", statusCode, err)
	if err != nil {
		return v1.AlertTestResponse{
			Sent:       false,
			Provider:   provider,
			StatusCode: statusCode,
			Error:      sanitizeAlertError(err, cfg.Token),
		}
	}
	return v1.AlertTestResponse{
		Sent:       true,
		Provider:   provider,
		StatusCode: statusCode,
	}
}

func sanitizeAlertError(err error, token string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if tok := strings.TrimSpace(token); tok != "" {
		msg = strings.ReplaceAll(msg, tok, "[redacted]")
	}
	return redact.Text(msg)
}

func (m *AlertManager) recordDelivery(provider, event string, statusCode int, err error) {
	now := m.nowUTC()
	var errMsg string
	if err != nil {
		var tok string
		if m.daemon != nil && m.daemon.cfgStore != nil {
			c, _ := m.daemon.cfgStore.Snapshot()
			tok = c.Alerts.Token
		}
		errMsg = sanitizeAlertError(err, tok)
	}
	m.mu.Lock()
	if err != nil {
		m.failedCount++
		m.lastError = errMsg
	} else {
		m.sentCount++
		m.lastSentAt = now
		m.lastError = ""
	}
	m.mu.Unlock()

	if m.daemon != nil && m.daemon.logs != nil {
		if err != nil {
			m.daemon.logs.Warn("alerts", fmt.Sprintf("Alert delivery failed (%s/%s)", provider, event), map[string]any{
				"provider":   provider,
				"event":      event,
				"statusCode": statusCode,
				"error":      errMsg,
			})
		} else {
			m.daemon.logs.Info("alerts", fmt.Sprintf("Alert delivered (%s/%s)", provider, event), map[string]any{
				"provider":   provider,
				"event":      event,
				"statusCode": statusCode,
			})
		}
	}
}

func (m *AlertManager) deliver(
	ctx context.Context,
	cfg v1.AlertsConfig,
	outboundIface string,
	event, title, message string,
	details map[string]any,
) (int, error) {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider == "" {
		provider = "webhook"
	}
	rawURL := strings.TrimSpace(cfg.URL)
	token := strings.TrimSpace(cfg.Token)
	chatID := strings.TrimSpace(cfg.ChatID)

	if provider == "telegram" && rawURL == "" {
		rawURL = defaultTelegramBase
	}
	if rawURL == "" {
		return 0, fmt.Errorf("alerts.url is not configured")
	}
	if err := config.ValidateAlertURL(rawURL); err != nil {
		return 0, err
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return 0, fmt.Errorf("invalid alerts.url: %w", err)
	}
	isLoopbackTarget := netguard.IsLoopbackHost(parsed.Hostname())

	var (
		targetURL string
		bodyMap   map[string]any
		headers   = map[string]string{
			"Content-Type": "application/json",
			"User-Agent":   "NetworkHelper-Core/" + buildinfo.Version,
		}
	)

	switch provider {
	case "webhook":
		targetURL = rawURL
		bodyMap = map[string]any{
			"event":     event,
			"title":     title,
			"message":   message,
			"timestamp": m.nowUTC().Format(time.RFC3339),
			"source":    "networkhelper-core",
		}
		if len(details) > 0 {
			bodyMap["details"] = details
		}
		if token != "" {
			headers["Authorization"] = "Bearer " + token
		}

	case "telegram":
		if token == "" || chatID == "" {
			return 0, fmt.Errorf("telegram alerts require alerts.token and alerts.chatId")
		}
		base := strings.TrimRight(rawURL, "/")
		if strings.HasSuffix(base, "/sendMessage") {
			targetURL = base
		} else {
			targetURL = base + "/bot" + url.PathEscape(token) + "/sendMessage"
		}
		bodyMap = map[string]any{
			"chat_id": chatID,
			"text":    fmt.Sprintf("[%s] %s\n%s", event, title, message),
		}

	case "gotify":
		if token == "" {
			return 0, fmt.Errorf("gotify alerts require alerts.token")
		}
		base := strings.TrimRight(rawURL, "/")
		if strings.HasSuffix(base, "/message") {
			targetURL = base
		} else {
			targetURL = base + "/message"
		}
		headers["X-Gotify-Key"] = token
		bodyMap = map[string]any{
			"title":    title,
			"message":  message,
			"priority": 5,
		}

	case "bark":
		base := strings.TrimRight(rawURL, "/")
		uParsed, _ := url.Parse(base)
		if uParsed != nil && (uParsed.Path == "" || uParsed.Path == "/") {
			targetURL = base + "/push"
		} else {
			targetURL = base
		}
		bodyMap = map[string]any{
			"title": title,
			"body":  message,
			"group": "NetworkHelper",
		}
		if token != "" {
			bodyMap["device_key"] = token
		}

	default:
		return 0, fmt.Errorf("unsupported alerts.provider %q", provider)
	}

	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return 0, fmt.Errorf("marshal alert payload: %w", err)
	}

	// Enforce netguard SSRF dial guard: loopback targets allow loopback only with zero redirects;
	// non-loopback targets enforce strict public-only HTTPS policy with zero redirects.
	policy := netguard.Policy{
		AllowLoopback:     isLoopbackTarget,
		OutboundInterface: outboundIface,
	}
	client := policy.NewSafeHTTPClient(alertDeliveryTimeout, 0, isLoopbackTarget)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("alert HTTP request failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("alert endpoint returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

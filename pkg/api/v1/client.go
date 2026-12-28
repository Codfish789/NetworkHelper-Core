package v1

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client is a typed Go client for NetworkHelper-Core Control API v1.
// It supports loopback HTTP, Unix Domain Sockets, and custom DialContext transports.
type Client struct {
	baseURL    string
	secret     string
	httpClient *http.Client
	sseClient  *http.Client
}

// ClientOption configures a v1 Client.
type ClientOption func(*clientOptions)

type clientOptions struct {
	secret      string
	timeout     time.Duration
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// WithSecret sets the Bearer authentication secret.
func WithSecret(secret string) ClientOption {
	return func(o *clientOptions) { o.secret = secret }
}

// WithTimeout configures the default non-streaming request timeout.
func WithTimeout(d time.Duration) ClientOption {
	return func(o *clientOptions) { o.timeout = d }
}

// WithDialContext injects a custom transport dialer (e.g. Unix Domain Socket or Windows Named Pipe).
func WithDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) ClientOption {
	return func(o *clientOptions) { o.dialContext = fn }
}

// NewClient constructs a Control API v1 client targeting baseURL (e.g. "http://127.0.0.1:35566").
func NewClient(baseURL string, opts ...ClientOption) *Client {
	cfg := clientOptions{timeout: 30 * time.Second}
	for _, opt := range opts {
		opt(&cfg)
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:35566"
	}
	tr := &http.Transport{
		MaxIdleConns:       16,
		IdleConnTimeout:    60 * time.Second,
		DisableCompression: false,
		DialContext:        cfg.dialContext,
	}
	sseTr := tr.Clone()
	blockRedirects := func(req *http.Request, _ []*http.Request) error {
		return fmt.Errorf("redirects are disabled for Control API client (target: %s)", req.URL.Redacted())
	}
	return &Client{
		baseURL: baseURL,
		secret:  cfg.secret,
		httpClient: &http.Client{
			Transport:     tr,
			Timeout:       cfg.timeout,
			CheckRedirect: blockRedirects,
		},
		sseClient: &http.Client{
			Transport:     sseTr,
			CheckRedirect: blockRedirects,
		},
	}
}

// Close releases idle HTTP connections held by the client transports.
func (c *Client) Close() {
	if c == nil {
		return
	}
	if c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
	if c.sseClient != nil {
		c.sseClient.CloseIdleConnections()
	}
}

func (c *Client) doRaw(ctx context.Context, method, path, accept string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-NH-Control", "1")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("response body exceeds maximum allowed size (%d bytes)", limit)
	}
	if resp.StatusCode >= 400 {
		var env ErrorEnvelope
		if json.Unmarshal(raw, &env) == nil && env.Error.Code != "" {
			env.Error.Status = resp.StatusCode
			return nil, &env.Error
		}
		return nil, &APIError{
			Code:    ErrCodeInternalError,
			Message: strings.TrimSpace(string(raw)),
			Status:  resp.StatusCode,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			Code:    ErrCodeInternalError,
			Message: fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode),
			Status:  resp.StatusCode,
		}
	}
	return raw, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, dst any) error {
	return c.doJSONWithClient(ctx, c.httpClient, method, path, reqBody, dst)
}

func (c *Client) doJSONLong(ctx context.Context, method, path string, reqBody any, dst any) error {
	hc := c.httpClient
	if hc != nil && hc.Timeout > 0 && hc.Timeout < 120*time.Second {
		cp := *hc
		cp.Timeout = 120 * time.Second
		hc = &cp
	}
	return c.doJSONWithClient(ctx, hc, method, path, reqBody, dst)
}

func (c *Client) doJSONWithClient(ctx context.Context, hc *http.Client, method, path string, reqBody any, dst any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-NH-Control", "1")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	const maxJSONResponseBytes int64 = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if int64(len(raw)) > maxJSONResponseBytes {
		return fmt.Errorf("response body exceeds maximum allowed size (%d bytes)", maxJSONResponseBytes)
	}
	if resp.StatusCode >= 400 {
		var env ErrorEnvelope
		if json.Unmarshal(raw, &env) == nil && env.Error.Code != "" {
			env.Error.Status = resp.StatusCode
			return &env.Error
		}
		return &APIError{
			Code:    ErrCodeInternalError,
			Message: strings.TrimSpace(string(raw)),
			Status:  resp.StatusCode,
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{
			Code:    ErrCodeInternalError,
			Message: fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode),
			Status:  resp.StatusCode,
		}
	}
	if dst != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func (c *Client) Healthz(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodGet, "/api/v1/healthz", nil, nil)
}

func (c *Client) Info(ctx context.Context) (CoreInfo, error) {
	var out CoreInfo
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/info", nil, &out)
	return out, err
}

func (c *Client) Snapshot(ctx context.Context) (Snapshot, error) {
	var out Snapshot
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/snapshot", nil, &out)
	return out, err
}

func (c *Client) IssueSSETicket(ctx context.Context) (SSETicketResponse, error) {
	var out SSETicketResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/events/ticket", map[string]any{}, &out)
	return out, err
}

func (c *Client) ListJobs(ctx context.Context) ([]JobSnapshot, error) {
	var out []JobSnapshot
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/jobs", nil, &out)
	return out, err
}

func (c *Client) GetJob(ctx context.Context, id string) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/jobs/"+url.PathEscape(id), nil, &out)
	return out, err
}

func (c *Client) StartProbe(ctx context.Context, req ProbeJobRequest) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/jobs/probe", req, &out)
	return out, err
}

func (c *Client) StartPreview(ctx context.Context, req ProbeJobRequest) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/apply/previews", req, &out)
	return out, err
}

func (c *Client) GetPreview(ctx context.Context, planID string) (ApplyPlan, error) {
	var out ApplyPlan
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/apply/previews/"+url.PathEscape(planID), nil, &out)
	return out, err
}

func (c *Client) CommitPreview(ctx context.Context, planID string) (ApplyOutcome, error) {
	var out ApplyOutcome
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/apply/previews/"+url.PathEscape(planID)+"/commit", map[string]any{}, &out)
	return out, err
}

func (c *Client) StartApply(ctx context.Context, req ProbeJobRequest) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/hosts/apply", req, &out)
	return out, err
}

func (c *Client) GetHostsRaw(ctx context.Context) (HostsRawDocument, error) {
	var out HostsRawDocument
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/hosts/raw", nil, &out)
	return out, err
}

func (c *Client) WriteHostsRaw(ctx context.Context, req HostsRawWriteRequest) (ApplyOutcome, error) {
	var out ApplyOutcome
	err := c.doJSON(ctx, http.MethodPut, "/api/v1/hosts/raw", req, &out)
	return out, err
}

func (c *Client) ListHostsBackups(ctx context.Context) ([]HostsBackupInfo, error) {
	var out []HostsBackupInfo
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/hosts/backups", nil, &out)
	return out, err
}

func (c *Client) GetHostsBackup(ctx context.Context, backupID string) (HostsBackupDocument, error) {
	var out HostsBackupDocument
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/hosts/backups/"+url.PathEscape(backupID), nil, &out)
	return out, err
}

func (c *Client) FlushHosts(ctx context.Context) (FlushResult, error) {
	var out FlushResult
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/hosts/flush", map[string]any{}, &out)
	return out, err
}

func (c *Client) RestoreHostsBackupByID(ctx context.Context, backupID string) (ApplyOutcome, error) {
	var out ApplyOutcome
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/hosts/restore/"+url.PathEscape(backupID), map[string]any{}, &out)
	return out, err
}

func (c *Client) RestoreHosts(ctx context.Context, fromBackup bool) (ApplyOutcome, error) {
	return c.RestoreHostsWithOptions(ctx, RestoreRequest{FromBackup: fromBackup})
}

func (c *Client) RestoreHostsWithOptions(ctx context.Context, req RestoreRequest) (ApplyOutcome, error) {
	var out ApplyOutcome
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/hosts/restore", req, &out)
	return out, err
}

func (c *Client) StartHealthCheck(ctx context.Context, reqID string) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/jobs/health", map[string]string{"requestId": reqID}, &out)
	return out, err
}

func (c *Client) StartResolverBench(ctx context.Context, req ResolverBenchRequest) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/jobs/resolvers", req, &out)
	return out, err
}

func (c *Client) CancelJob(ctx context.Context, id string) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/jobs/"+url.PathEscape(id)+"/cancel", map[string]any{}, &out)
	return out, err
}

func (c *Client) ListRules(ctx context.Context) (RulesResponse, error) {
	var out RulesResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/rules", nil, &out)
	return out, err
}

func (c *Client) UpsertRule(ctx context.Context, r Rule) (RulesResponse, error) {
	var out RulesResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/rules", r, &out)
	return out, err
}

func (c *Client) PatchRule(ctx context.Context, id string, patch RulePatch) (RulesResponse, error) {
	var out RulesResponse
	err := c.doJSON(ctx, http.MethodPatch, "/api/v1/rules/"+url.PathEscape(id), patch, &out)
	return out, err
}

// ApplyRuleSelection replaces the enabled set in one version-checked transaction.
func (c *Client) ApplyRuleSelection(ctx context.Context, req RuleSelectionRequest) (RulesResponse, error) {
	var out RulesResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/rules/selection", req, &out)
	return out, err
}

func (c *Client) DeleteRule(ctx context.Context, id string) (RulesResponse, error) {
	var out RulesResponse
	err := c.doJSON(ctx, http.MethodDelete, "/api/v1/rules/"+url.PathEscape(id), nil, &out)
	return out, err
}

func (c *Client) ResetRule(ctx context.Context, id string) (RulesResponse, error) {
	var out RulesResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/rules/"+url.PathEscape(id)+"/reset", map[string]any{}, &out)
	return out, err
}

func (c *Client) ResetBuiltinRules(ctx context.Context) (RulesResponse, error) {
	var out RulesResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/rules/reset-builtins", map[string]any{}, &out)
	return out, err
}

func (c *Client) ToggleGroup(ctx context.Context, group string, enabled bool) (GroupToggleResponse, error) {
	var out GroupToggleResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/rules/group-toggle", GroupToggleRequest{Group: group, Enabled: enabled}, &out)
	return out, err
}

func (c *Client) ImportRules(ctx context.Context, req RuleImportRequest) (RuleImportResponse, error) {
	var out RuleImportResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/rules/import", req, &out)
	return out, err
}

// RestoreRules commits a custom-rule backup in one version-checked write.
func (c *Client) RestoreRules(ctx context.Context, req RuleRestoreRequest) (RuleImportResponse, error) {
	var out RuleImportResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/rules/restore", req, &out)
	return out, err
}

func (c *Client) ExportRulesYAML(ctx context.Context) ([]byte, error) {
	return c.doRaw(ctx, http.MethodGet, "/api/v1/rules/export", "application/yaml", 16<<20)
}

func (c *Client) GetConfig(ctx context.Context) (ConfigResponse, error) {
	var out ConfigResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/config", nil, &out)
	return out, err
}

func (c *Client) PatchConfig(ctx context.Context, req ConfigPatchRequest) (ConfigResponse, error) {
	var out ConfigResponse
	err := c.doJSON(ctx, http.MethodPatch, "/api/v1/config", req, &out)
	return out, err
}

func (c *Client) ListNetworkInterfaces(ctx context.Context) (NetworkInterfacesResponse, error) {
	var out NetworkInterfacesResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/network/interfaces", nil, &out)
	return out, err
}

func (c *Client) ProxyStatus(ctx context.Context) (ProxyStatus, error) {
	var out ProxyStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/proxy/status", nil, &out)
	return out, err
}

func (c *Client) ProxyUpstreams(ctx context.Context) (ProxyUpstreamsResponse, error) {
	var out ProxyUpstreamsResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/proxy/upstreams", nil, &out)
	return out, err
}

func (c *Client) ProxySNICache(ctx context.Context) (ProxySNICacheResponse, error) {
	var out ProxySNICacheResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/proxy/sni-cache", nil, &out)
	return out, err
}

func (c *Client) ProxyStats(ctx context.Context, limit int) (ProxyDomainStatsResponse, error) {
	path := "/api/v1/proxy/stats"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out ProxyDomainStatsResponse
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ResetProxyStats(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/proxy/stats", nil, nil)
}

func (c *Client) ProxyStart(ctx context.Context) (ProxyStatus, error) {
	var out ProxyStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/proxy/start", map[string]any{}, &out)
	return out, err
}

func (c *Client) ProxyStop(ctx context.Context) (ProxyStatus, error) {
	var out ProxyStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/proxy/stop", map[string]any{}, &out)
	return out, err
}

func (c *Client) ProxyRestart(ctx context.Context) (ProxyStatus, error) {
	var out ProxyStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/proxy/restart", map[string]any{}, &out)
	return out, err
}

func (c *Client) CAStatus(ctx context.Context) (CAStatus, error) {
	var out CAStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/ca/status", nil, &out)
	return out, err
}

func (c *Client) DownloadCACert(ctx context.Context) ([]byte, error) {
	return c.doRaw(ctx, http.MethodGet, "/api/v1/ca/cert", "application/x-pem-file", 1<<20)
}

func (c *Client) DownloadCABundle(ctx context.Context) ([]byte, error) {
	return c.doRaw(ctx, http.MethodGet, "/api/v1/ca/bundle", "application/x-pem-file", 8<<20)
}

func (c *Client) CAFirefoxPolicy(ctx context.Context) (FirefoxPolicyResponse, error) {
	var out FirefoxPolicyResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/ca/firefox-policy", nil, &out)
	return out, err
}

func (c *Client) ApplyFirefoxPolicy(ctx context.Context) (FirefoxPolicyApplyResponse, error) {
	var out FirefoxPolicyApplyResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ca/firefox-policy/apply", map[string]any{}, &out)
	return out, err
}

func (c *Client) RemoveFirefoxPolicy(ctx context.Context) (FirefoxPolicyApplyResponse, error) {
	var out FirefoxPolicyApplyResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ca/firefox-policy/remove", map[string]any{}, &out)
	return out, err
}

func (c *Client) ResolveDNS(ctx context.Context, domain string, fresh bool) (DNSResolveResponse, error) {
	q := url.Values{}
	q.Set("domain", strings.TrimSpace(domain))
	if fresh {
		q.Set("fresh", "true")
	}
	var out DNSResolveResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/dns/resolve?"+q.Encode(), nil, &out)
	return out, err
}

func (c *Client) ClearDNSCache(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/dns/cache/clear", map[string]any{}, nil)
}

func (c *Client) ApplySystemDNS(ctx context.Context) (SystemDNSResult, error) {
	var out SystemDNSResult
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/dns/system/apply", map[string]any{}, &out)
	return out, err
}

func (c *Client) RestoreSystemDNS(ctx context.Context) (SystemDNSResult, error) {
	var out SystemDNSResult
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/dns/system/restore", map[string]any{}, &out)
	return out, err
}

func (c *Client) CAInit(ctx context.Context) (CAStatus, error) {
	var out CAStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ca/init", map[string]any{}, &out)
	return out, err
}

func (c *Client) CAInstall(ctx context.Context) (CAStatus, error) {
	var out CAStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ca/install", map[string]any{}, &out)
	return out, err
}

func (c *Client) CARemove(ctx context.Context) (CAStatus, error) {
	var out CAStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ca/remove", map[string]any{}, &out)
	return out, err
}

func (c *Client) CARotate(ctx context.Context, reinstallTrust bool) (CAStatus, error) {
	var out CAStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ca/rotate", CARotateRequest{ReinstallTrust: reinstallTrust}, &out)
	return out, err
}

func (c *Client) RedirectStatus(ctx context.Context) (RedirectStatus, error) {
	var out RedirectStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/redirect/status", nil, &out)
	return out, err
}

func (c *Client) RedirectInstall(ctx context.Context) (RedirectStatus, error) {
	var out RedirectStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/redirect/install", map[string]any{}, &out)
	return out, err
}

func (c *Client) RedirectRemove(ctx context.Context) (RedirectStatus, error) {
	var out RedirectStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/redirect/remove", map[string]any{}, &out)
	return out, err
}

func (c *Client) SchedulerStatus(ctx context.Context) (SchedulerStatus, error) {
	var out SchedulerStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/scheduler/status", nil, &out)
	return out, err
}

func (c *Client) SchedulerStart(ctx context.Context, req SchedulerStartRequest) (SchedulerStatus, error) {
	var out SchedulerStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/scheduler/start", req, &out)
	return out, err
}

func (c *Client) SchedulerStop(ctx context.Context) (SchedulerStatus, error) {
	var out SchedulerStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/scheduler/stop", map[string]any{}, &out)
	return out, err
}

func (c *Client) CloudflareStatus(ctx context.Context) (CloudflarePoolStatus, error) {
	var out CloudflarePoolStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/cloudflare/status", nil, &out)
	return out, err
}

func (c *Client) CloudflareRefresh(ctx context.Context) (CloudflarePoolStatus, error) {
	return c.CloudflareRefreshProvider(ctx, "")
}

func (c *Client) CloudflareRefreshProvider(ctx context.Context, providerID string) (CloudflarePoolStatus, error) {
	path := "/api/v1/cloudflare/refresh"
	if providerID = strings.TrimSpace(providerID); providerID != "" {
		path += "?provider=" + url.QueryEscape(providerID)
	}
	var out CloudflarePoolStatus
	err := c.doJSON(ctx, http.MethodPost, path, map[string]any{}, &out)
	return out, err
}

func (c *Client) ListSubscriptions(ctx context.Context) (SubscriptionsResponse, error) {
	var out SubscriptionsResponse
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/subscriptions", nil, &out)
	return out, err
}

func (c *Client) UpsertSubscription(ctx context.Context, sub Subscription) (SubscriptionsResponse, error) {
	var out SubscriptionsResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/subscriptions", sub, &out)
	return out, err
}

func (c *Client) PatchSubscription(ctx context.Context, id string, patch SubscriptionPatch) (SubscriptionsResponse, error) {
	var out SubscriptionsResponse
	err := c.doJSON(ctx, http.MethodPatch, "/api/v1/subscriptions/"+url.PathEscape(id), patch, &out)
	return out, err
}

func (c *Client) DeleteSubscription(ctx context.Context, id string, removeRules bool) (SubscriptionsResponse, error) {
	path := "/api/v1/subscriptions/" + url.PathEscape(id)
	if !removeRules {
		path += "?removeRules=false"
	}
	var out SubscriptionsResponse
	err := c.doJSON(ctx, http.MethodDelete, path, nil, &out)
	return out, err
}

func (c *Client) PreviewSubscription(ctx context.Context, id string) (SubscriptionPreviewResult, error) {
	var out SubscriptionPreviewResult
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/subscriptions/"+url.PathEscape(id)+"/preview", map[string]any{}, &out)
	return out, err
}

func (c *Client) SyncSubscription(ctx context.Context, id string, req SubscriptionSyncRequest) (SubscriptionSyncResult, error) {
	var out SubscriptionSyncResult
	err := c.doJSONLong(ctx, http.MethodPost, "/api/v1/subscriptions/"+url.PathEscape(id)+"/sync", req, &out)
	return out, err
}

func (c *Client) SyncSubscriptionAsync(ctx context.Context, id string, req SubscriptionSyncRequest) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/subscriptions/"+url.PathEscape(id)+"/sync?async=true", req, &out)
	return out, err
}

func (c *Client) SyncAllSubscriptions(ctx context.Context, req SubscriptionSyncRequest) ([]SubscriptionSyncResult, error) {
	var out []SubscriptionSyncResult
	err := c.doJSONLong(ctx, http.MethodPost, "/api/v1/subscriptions/sync-all", req, &out)
	return out, err
}

func (c *Client) SyncAllSubscriptionsAsync(ctx context.Context, req SubscriptionSyncRequest) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/subscriptions/sync-all?async=true", req, &out)
	return out, err
}

func (c *Client) IPAutoUpdateStatus(ctx context.Context) (IPAutoUpdateStatus, error) {
	var out IPAutoUpdateStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/ip-update/status", nil, &out)
	return out, err
}

func (c *Client) IPAutoUpdateStart(ctx context.Context) (IPAutoUpdateStatus, error) {
	var out IPAutoUpdateStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ip-update/start", map[string]any{}, &out)
	return out, err
}

func (c *Client) IPAutoUpdateStop(ctx context.Context) (IPAutoUpdateStatus, error) {
	var out IPAutoUpdateStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ip-update/stop", map[string]any{}, &out)
	return out, err
}

func (c *Client) IPAutoUpdateRunNow(ctx context.Context) (IPAutoUpdateStatus, error) {
	var out IPAutoUpdateStatus
	err := c.doJSONLong(ctx, http.MethodPost, "/api/v1/ip-update/run", map[string]any{}, &out)
	return out, err
}

func (c *Client) IPAutoUpdateRunAsync(ctx context.Context) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/ip-update/run?async=true", map[string]any{}, &out)
	return out, err
}

func (c *Client) SpeedTestStatus(ctx context.Context) (SpeedTestScheduleStatus, error) {
	var out SpeedTestScheduleStatus
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/speed-test/status", nil, &out)
	return out, err
}

func (c *Client) SpeedTestStart(ctx context.Context) (SpeedTestScheduleStatus, error) {
	var out SpeedTestScheduleStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/speed-test/start", map[string]any{}, &out)
	return out, err
}

func (c *Client) SpeedTestStop(ctx context.Context) (SpeedTestScheduleStatus, error) {
	var out SpeedTestScheduleStatus
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/speed-test/stop", map[string]any{}, &out)
	return out, err
}

func (c *Client) SpeedTestRunNow(ctx context.Context) (JobSnapshot, error) {
	return c.SpeedTestRunWithRequest(ctx, SpeedTestRunRequest{})
}

func (c *Client) SpeedTestRunWithRequest(ctx context.Context, req SpeedTestRunRequest) (JobSnapshot, error) {
	var out JobSnapshot
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/speed-test/run", req, &out)
	return out, err
}

func (c *Client) Doctor(ctx context.Context) (DoctorReport, error) {
	return c.DoctorWithLang(ctx, "")
}

func (c *Client) DoctorWithLang(ctx context.Context, lang string) (DoctorReport, error) {
	path := "/api/v1/doctor"
	if lang = strings.TrimSpace(lang); lang != "" {
		path += "?lang=" + url.QueryEscape(lang)
	}
	var out DoctorReport
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) DiagnoseDomain(ctx context.Context, req DomainDiagnoseRequest) (DomainDiagnoseReport, error) {
	var out DomainDiagnoseReport
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/diagnostics/domain", req, &out)
	return out, err
}

func (c *Client) DiagnosticsHistory(ctx context.Context, limit int) (DiagnosticsHistoryResponse, error) {
	path := "/api/v1/diagnostics/history"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out DiagnosticsHistoryResponse
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) TestAlerts(ctx context.Context) (AlertTestResponse, error) {
	var out AlertTestResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/alerts/test", map[string]any{}, &out)
	return out, err
}

func (c *Client) Locales(ctx context.Context) (LocalesResponse, error) {
	return c.LocalesWithLang(ctx, "")
}

func (c *Client) LocalesWithLang(ctx context.Context, lang string) (LocalesResponse, error) {
	path := "/api/v1/locales"
	if lang = strings.TrimSpace(lang); lang != "" {
		path += "?lang=" + url.QueryEscape(lang)
	}
	var out LocalesResponse
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

// LogsQuery configures structured filtering parameters for GET /api/v1/logs.
type LogsQuery struct {
	Level     string
	MinLevel  string
	Component string
	Query     string
	Limit     int
	SinceSeq  int64
}

func (c *Client) Logs(ctx context.Context, level string, limit int, sinceSeq int64) ([]LogEntry, error) {
	return c.LogsWithQuery(ctx, LogsQuery{
		Level:    level,
		Limit:    limit,
		SinceSeq: sinceSeq,
	})
}

func (c *Client) LogsWithQuery(ctx context.Context, filter LogsQuery) ([]LogEntry, error) {
	q := url.Values{}
	if level := strings.TrimSpace(filter.Level); level != "" {
		q.Set("level", level)
	}
	if minLevel := strings.TrimSpace(filter.MinLevel); minLevel != "" {
		q.Set("minLevel", minLevel)
	}
	if comp := strings.TrimSpace(filter.Component); comp != "" {
		q.Set("component", comp)
	}
	if search := strings.TrimSpace(filter.Query); search != "" {
		q.Set("q", search)
	}
	if filter.Limit > 0 {
		q.Set("limit", strconv.Itoa(filter.Limit))
	}
	if filter.SinceSeq > 0 {
		q.Set("sinceSeq", strconv.FormatInt(filter.SinceSeq, 10))
	}
	path := "/api/v1/logs"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out []LogEntry
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) ClearLogs(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/logs", nil, nil)
}

func (c *Client) DownloadLogFile(ctx context.Context, fileName string) ([]byte, error) {
	path := "/api/v1/logs/download"
	if fileName = strings.TrimSpace(fileName); fileName != "" {
		path += "?file=" + url.QueryEscape(fileName)
	}
	return c.doRaw(ctx, http.MethodGet, path, "text/plain", 16<<20)
}

func (c *Client) ResetState(ctx context.Context) (StateResetResponse, error) {
	var out StateResetResponse
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/state/reset", map[string]any{}, &out)
	return out, err
}

func (c *Client) AuditEntries(ctx context.Context, limit int) ([]AuditEntry, error) {
	path := "/api/v1/audit"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	var out []AuditEntry
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) SupportBundle(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/support-bundle", nil, &out)
	return out, err
}

func (c *Client) Metrics(ctx context.Context) (string, error) {
	raw, err := c.doRaw(ctx, http.MethodGet, "/api/v1/metrics", "text/plain", 4<<20)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (c *Client) Shutdown(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/shutdown", map[string]any{}, nil)
}

// StreamEvents subscribes to GET /api/v1/events starting after cursor and invokes handler for each event.
func (c *Client) StreamEvents(ctx context.Context, cursor int64, handler func(EventEnvelope) error) error {
	return c.StreamEventsWithOptions(ctx, cursor, true, handler)
}

// StreamEventsWithOptions subscribes to GET /api/v1/events with optional log filtering (?includeLogs=false).
func (c *Client) StreamEventsWithOptions(ctx context.Context, cursor int64, includeLogs bool, handler func(EventEnvelope) error) error {
	q := url.Values{}
	if cursor > 0 {
		q.Set("cursor", strconv.FormatInt(cursor, 10))
	}
	if !includeLogs {
		q.Set("includeLogs", "false")
	}
	path := "/api/v1/events"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return c.streamSSE(ctx, path, cursor, includeLogs, handler)
}

// StreamLogs subscribes to the dedicated log-only SSE stream GET /api/v1/logs/stream.
func (c *Client) StreamLogs(ctx context.Context, cursor int64, handler func(EventEnvelope) error) error {
	path := "/api/v1/logs/stream"
	if cursor > 0 {
		path += "?cursor=" + strconv.FormatInt(cursor, 10)
	}
	return c.streamSSE(ctx, path, cursor, true, handler)
}

func (c *Client) streamSSE(ctx context.Context, path string, cursor int64, detectSeqGap bool, handler func(EventEnvelope) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if cursor > 0 {
		req.Header.Set("Last-Event-ID", strconv.FormatInt(cursor, 10))
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.sseClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("SSE connect failed with HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var (
		dataBuf   strings.Builder
		eventType string
		eventID   int64
		hasID     bool
		lastSeq   = cursor
		hasSeq    = cursor > 0
	)
	dispatch := func() error {
		if dataBuf.Len() == 0 {
			eventType = ""
			eventID = 0
			hasID = false
			return nil
		}
		raw := dataBuf.String()
		dataBuf.Reset()
		evType := eventType
		evID := eventID
		evHasID := hasID
		eventType = ""
		eventID = 0
		hasID = false

		var ev EventEnvelope
		if uerr := json.Unmarshal([]byte(raw), &ev); uerr != nil {
			return nil
		}
		if ev.Type == "" && evType != "" {
			ev.Type = evType
		}
		if ev.Seq == 0 && evHasID && evID > 0 {
			ev.Seq = evID
		}
		seq := ev.Seq
		if seq <= 0 && evHasID && evID > 0 {
			seq = evID
		}
		if ev.Type == "resync_required" {
			if seq > lastSeq {
				lastSeq = seq
			}
			if seq > 0 {
				hasSeq = true
			}
			return handler(ev)
		}
		if seq > 0 {
			if detectSeqGap && hasSeq && seq > lastSeq+1 {
				// Surface detected sequence gap via a synthetic resync_required envelope
				// so callers resynchronize snapshot state instead of silently missing events.
				resyncEv := EventEnvelope{
					InstanceID: ev.InstanceID,
					Generation: ev.Generation,
					Seq:        seq - 1,
					Type:       "resync_required",
					Timestamp:  ev.Timestamp,
					Payload: map[string]any{
						"reason":      "sequence_gap",
						"expectedSeq": lastSeq + 1,
						"receivedSeq": seq,
					},
				}
				if herr := handler(resyncEv); herr != nil {
					return herr
				}
			}
			if seq > lastSeq {
				lastSeq = seq
			}
			hasSeq = true
		}
		return handler(ev)
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := dispatch(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "id:"):
			val := strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			if parsed, perr := strconv.ParseInt(val, 10, 64); perr == nil && parsed > 0 {
				eventID = parsed
				hasID = true
			}
		case strings.HasPrefix(line, "event:"):
			eventType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataBuf.WriteString(val)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return dispatch()
}

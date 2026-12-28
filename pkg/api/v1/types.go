package v1

import "time"

// CoreInfo describes a running NetworkHelper-Core instance.
type CoreInfo struct {
	Version            string       `json:"version"`
	Commit             string       `json:"commit"`
	BuildDate          string       `json:"buildDate"`
	ProtocolVersion    string       `json:"protocolVersion"`
	MinProtocolVersion string       `json:"minProtocolVersion"`
	InstanceID         string       `json:"instanceId"`
	Generation         int64        `json:"generation"`
	OS                 string       `json:"os"`
	Arch               string       `json:"arch"`
	PID                int          `json:"pid"`
	StartedAt          time.Time    `json:"startedAt"`
	Mode               string       `json:"mode"` // "user" | "service"
	Capabilities       Capabilities `json:"capabilities"`
	Paths              RuntimePaths `json:"paths"`
}

// Capabilities indicates host-level features supported by this core process.
type Capabilities struct {
	HostsWritable   bool `json:"hostsWritable"`
	ProxySupported  bool `json:"proxySupported"`
	CATrustManage   bool `json:"caTrustManage"`
	RedirectSupport bool `json:"redirectSupport"`
	ICMPSupport     bool `json:"icmpSupport"`
}

// RuntimePaths lists resolved file locations owned by Core.
type RuntimePaths struct {
	DataDir    string `json:"dataDir"`
	ConfigFile string `json:"configFile"`
	RulesFile  string `json:"rulesFile"`
	StateFile  string `json:"stateFile"`
	CADir      string `json:"caDir"`
	HostsFile  string `json:"hostsFile"`
	IPCAddress string `json:"ipcAddress,omitempty"`
}

// ResolverConfig defines a single DNS resolution upstream.
type ResolverConfig struct {
	Type       string `yaml:"type" json:"type"` // doh | dot | udp | system
	Address    string `yaml:"address" json:"address"`
	Name       string `yaml:"name,omitempty" json:"name,omitempty"`
	ServerName string `yaml:"serverName,omitempty" json:"serverName,omitempty"`
	Enabled    *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// ControlConfig configures Core's control plane transports.
type ControlConfig struct {
	Listen           string   `yaml:"listen" json:"listen"`
	IPCPath          string   `yaml:"ipcPath,omitempty" json:"ipcPath,omitempty"`
	Secret           string   `yaml:"secret,omitempty" json:"-"`
	SecretConfigured bool     `yaml:"-" json:"secretConfigured,omitempty"`
	AllowExternal    bool     `yaml:"allowExternal,omitempty" json:"allowExternal,omitempty"`
	AllowedOrigins   []string `yaml:"allowedOrigins,omitempty" json:"allowedOrigins,omitempty"`
}

// ProbeConfig tunes multi-round DNS and endpoint probing.
type ProbeConfig struct {
	TimeoutMs            int                 `yaml:"timeoutMs" json:"timeoutMs"`
	Concurrency          int                 `yaml:"concurrency" json:"concurrency"`
	Samples              int                 `yaml:"samples" json:"samples"`
	Rounds               int                 `yaml:"rounds" json:"rounds"`
	ResolveConcurrency   int                 `yaml:"resolveConcurrency" json:"resolveConcurrency"`
	ResolveTimeoutMs     int                 `yaml:"resolveTimeoutMs" json:"resolveTimeoutMs"`
	ResolveEarlyExitMs   int                 `yaml:"resolveEarlyExitMs" json:"resolveEarlyExitMs"`
	ICMP                 bool                `yaml:"icmp" json:"icmp"`
	ICMPTimeoutMs        int                 `yaml:"icmpTimeoutMs" json:"icmpTimeoutMs"`
	TLSCheck             bool                `yaml:"tlsCheck" json:"tlsCheck"`
	MaxCandidatesPerRule int                 `yaml:"maxCandidatesPerRule" json:"maxCandidatesPerRule"`
	MaxTLSProbes         int                 `yaml:"maxTlsProbes" json:"maxTlsProbes"`
	SNIRescue            bool                `yaml:"sniRescue" json:"sniRescue"`
	MaxRescueTLSProbes   int                 `yaml:"maxRescueTlsProbes" json:"maxRescueTlsProbes"`
	PreferFamily         string              `yaml:"preferFamily" json:"preferFamily"` // dual | ipv4 | ipv6 | ipv4_only | ipv6_only
	ReuseWithinMinutes   int                 `yaml:"reuseWithinMinutes" json:"reuseWithinMinutes"`
	CloudflareOptimize   bool                `yaml:"cloudflareOptimize" json:"cloudflareOptimize"`
	CloudflareSource     string              `yaml:"cloudflareSource" json:"cloudflareSource"`
	CloudflareCustomIPs  []string            `yaml:"cloudflareCustomIPs,omitempty" json:"cloudflareCustomIPs,omitempty"`
	CDNCustomIPs         map[string][]string `yaml:"cdnCustomIPs,omitempty" json:"cdnCustomIPs,omitempty"`
	CDNSources           map[string]string   `yaml:"cdnSources,omitempty" json:"cdnSources,omitempty"`
	CloudflareCacheDays  int                 `yaml:"cloudflareCacheDays" json:"cloudflareCacheDays"`
}

// SpeedConfig configures optional HTTP download throughput testing.
type SpeedConfig struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Seconds  int    `yaml:"seconds" json:"seconds"`
	MaxBytes int64  `yaml:"maxBytes" json:"maxBytes"`
	ProbeURL string `yaml:"probeUrl" json:"probeUrl"`
}

// ScoreConfig sets candidate selection weights.
type ScoreConfig struct {
	LatencyWeight float64 `yaml:"latencyWeight" json:"latencyWeight"`
	SpeedWeight   float64 `yaml:"speedWeight" json:"speedWeight"`
}

// HostsConfig configures system hosts file management.
type HostsConfig struct {
	Mode              string `yaml:"mode" json:"mode"` // ip | loopback
	LoopbackIP        string `yaml:"loopbackIP" json:"loopbackIP"`
	DualStackLoopback bool   `yaml:"dualStackLoopback,omitempty" json:"dualStackLoopback,omitempty"`
	Tag               string `yaml:"tag" json:"tag"`
	FlushDNS          bool   `yaml:"flushDns" json:"flushDns"`
	FlushTimes        int    `yaml:"flushTimes" json:"flushTimes"`
	Backup            bool   `yaml:"backup" json:"backup"`
}

// ProxyConfig configures the optional local MITM reverse proxy.
type ProxyConfig struct {
	Enabled                  bool     `yaml:"enabled" json:"enabled"`
	Listen                   string   `yaml:"listen" json:"listen"`
	HTTPListen               string   `yaml:"httpListen" json:"httpListen"`
	ForwardListen            string   `yaml:"forwardListen,omitempty" json:"forwardListen,omitempty"`
	ExtraPorts               []int    `yaml:"extraPorts,omitempty" json:"extraPorts,omitempty"`
	BlockQUIC                bool     `yaml:"blockQuic,omitempty" json:"blockQuic,omitempty"`
	CADir                    string   `yaml:"caDir,omitempty" json:"caDir,omitempty"`
	NSSUser                  string   `yaml:"nssUser,omitempty" json:"nssUser,omitempty"`         // Optional Linux username whose Chromium NSS DB (~/.pki/nssdb) is targeted in user mode; cleared in service mode
	NSSDataHome              string   `yaml:"nssDataHome,omitempty" json:"nssDataHome,omitempty"` // Optional Linux base directory containing .pki/nssdb or pki/nssdb in user mode; cleared in service mode
	InsecureUpstream         bool     `yaml:"insecureUpstream" json:"insecureUpstream"`
	SNIMode                  string   `yaml:"sniMode" json:"sniMode"` // auto | real | random | empty | fragment | passthrough | ech
	AllowedDomains           []string `yaml:"allowedDomains,omitempty" json:"allowedDomains,omitempty"`
	AllowAll                 bool     `yaml:"allowAll" json:"allowAll"`
	IdleTimeoutSec           int      `yaml:"idleTimeoutSec" json:"idleTimeoutSec"`
	MaxConnections           int      `yaml:"maxConnections" json:"maxConnections"`
	ResponseHeaderTimeoutSec int      `yaml:"responseHeaderTimeoutSec" json:"responseHeaderTimeoutSec"` // 0 = unlimited (for streaming)
}

// DNSServerConfig configures the optional lightweight loopback DNS forwarder (disabled by default).
type DNSServerConfig struct {
	Enabled                bool     `yaml:"enabled" json:"enabled"`
	Listen                 string   `yaml:"listen" json:"listen"`
	AutoConfigureSystemDNS bool     `yaml:"autoConfigureSystemDns" json:"autoConfigureSystemDns"`
	AllowPrivateForward    bool     `yaml:"allowPrivateForward" json:"allowPrivateForward"`
	PrivateDomains         []string `yaml:"privateDomains,omitempty" json:"privateDomains,omitempty"`
}

// DNSServerPatch applies explicit partial updates to DNSServerConfig.
type DNSServerPatch struct {
	Enabled                *bool     `json:"enabled,omitempty"`
	Listen                 *string   `json:"listen,omitempty"`
	AutoConfigureSystemDNS *bool     `json:"autoConfigureSystemDns,omitempty"`
	AllowPrivateForward    *bool     `json:"allowPrivateForward,omitempty"`
	PrivateDomains         *[]string `json:"privateDomains,omitempty"`
}

// DNSServerStatus reports live status of the optional loopback DNS forwarder.
type DNSServerStatus struct {
	Running                bool     `json:"running"`
	Enabled                bool     `json:"enabled"`
	Listen                 string   `json:"listen"`
	AutoConfigureSystemDNS bool     `json:"autoConfigureSystemDns"`
	AllowPrivateForward    bool     `json:"allowPrivateForward"`
	PrivateDomains         []string `json:"privateDomains,omitempty"`
	SystemDNSActive        bool     `json:"systemDnsActive"`
	SystemDNSInterfaces    []string `json:"systemDnsInterfaces,omitempty"`
	SystemDNSError         string   `json:"systemDnsError,omitempty"`
	Queries                int64    `json:"queries"`
	RuleHits               int64    `json:"ruleHits"`
	HTTPSSuppressed        int64    `json:"httpsSuppressed,omitempty"`
	PrivateForwarded       int64    `json:"privateForwarded"`
	LastError              string   `json:"lastError,omitempty"`
}

// SystemDNSResult reports the outcome of applying or restoring OS system DNS settings.
type SystemDNSResult struct {
	Applied         bool     `json:"applied"`
	Restored        bool     `json:"restored"`
	Active          bool     `json:"active"`
	Interfaces      []string `json:"interfaces,omitempty"`
	OriginalServers []string `json:"originalServers,omitempty"`
	BackupPath      string   `json:"backupPath,omitempty"`
	Message         string   `json:"message,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// ProbePatch applies explicit partial updates to ProbeConfig.
type ProbePatch struct {
	TimeoutMs            *int    `json:"timeoutMs,omitempty"`
	Concurrency          *int    `json:"concurrency,omitempty"`
	Samples              *int    `json:"samples,omitempty"`
	Rounds               *int    `json:"rounds,omitempty"`
	ResolveConcurrency   *int    `json:"resolveConcurrency,omitempty"`
	ResolveTimeoutMs     *int    `json:"resolveTimeoutMs,omitempty"`
	ResolveEarlyExitMs   *int    `json:"resolveEarlyExitMs,omitempty"`
	ICMP                 *bool   `json:"icmp,omitempty"`
	ICMPTimeoutMs        *int    `json:"icmpTimeoutMs,omitempty"`
	TLSCheck             *bool   `json:"tlsCheck,omitempty"`
	MaxCandidatesPerRule *int    `json:"maxCandidatesPerRule,omitempty"`
	MaxTLSProbes         *int    `json:"maxTlsProbes,omitempty"`
	SNIRescue            *bool   `json:"sniRescue,omitempty"`
	MaxRescueTLSProbes   *int    `json:"maxRescueTlsProbes,omitempty"`
	PreferFamily         *string `json:"preferFamily,omitempty"`
	ReuseWithinMinutes   *int    `json:"reuseWithinMinutes,omitempty"`
	CloudflareOptimize   *bool   `json:"cloudflareOptimize,omitempty"`
	CloudflareSource     *string `json:"cloudflareSource,omitempty"`
	CloudflareCacheDays  *int    `json:"cloudflareCacheDays,omitempty"`
}

// SpeedPatch applies explicit partial updates to SpeedConfig.
type SpeedPatch struct {
	Enabled  *bool   `json:"enabled,omitempty"`
	Seconds  *int    `json:"seconds,omitempty"`
	MaxBytes *int64  `json:"maxBytes,omitempty"`
	ProbeURL *string `json:"probeUrl,omitempty"`
}

// ScorePatch applies explicit partial updates to ScoreConfig.
type ScorePatch struct {
	LatencyWeight *float64 `json:"latencyWeight,omitempty"`
	SpeedWeight   *float64 `json:"speedWeight,omitempty"`
}

// HostsPatch applies explicit partial updates to HostsConfig.
type HostsPatch struct {
	LoopbackIP        *string `json:"loopbackIP,omitempty"`
	DualStackLoopback *bool   `json:"dualStackLoopback,omitempty"`
	Tag               *string `json:"tag,omitempty"`
	FlushDNS          *bool   `json:"flushDns,omitempty"`
	FlushTimes        *int    `json:"flushTimes,omitempty"`
	Backup            *bool   `json:"backup,omitempty"`
}

// AlertsConfig configures headless webhook / push alert notifications.
type AlertsConfig struct {
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	Provider        string   `yaml:"provider,omitempty" json:"provider,omitempty"` // webhook | telegram | gotify | bark
	URL             string   `yaml:"url,omitempty" json:"url,omitempty"`
	Token           string   `yaml:"token,omitempty" json:"-"`
	TokenConfigured bool     `yaml:"-" json:"tokenConfigured,omitempty"`
	ChatID          string   `yaml:"chatId,omitempty" json:"chatId,omitempty"`
	Events          []string `yaml:"events,omitempty" json:"events,omitempty"` // health_fail | ip_update_fail | subscription_fail | ca_expiring
	CooldownSec     int      `yaml:"cooldownSec,omitempty" json:"cooldownSec,omitempty"`
}

// AlertsPatch applies explicit partial updates to AlertsConfig without zeroing omitted fields.
type AlertsPatch struct {
	Enabled     *bool     `json:"enabled,omitempty"`
	Provider    *string   `json:"provider,omitempty"`
	URL         *string   `json:"url,omitempty"`
	Token       *string   `json:"token,omitempty"`
	ChatID      *string   `json:"chatId,omitempty"`
	Events      *[]string `json:"events,omitempty"`
	CooldownSec *int      `json:"cooldownSec,omitempty"`
}

// AlertsStatus reports live status & delivery counters for headless alerts.
type AlertsStatus struct {
	Enabled         bool      `json:"enabled"`
	Provider        string    `json:"provider,omitempty"`
	URLConfigured   bool      `json:"urlConfigured"`
	TokenConfigured bool      `json:"tokenConfigured"`
	SentCount       int64     `json:"sentCount"`
	FailedCount     int64     `json:"failedCount"`
	LastSentAt      time.Time `json:"lastSentAt,omitzero"`
	LastError       string    `json:"lastError,omitempty"`
}

// AlertTestResponse reports the synchronous outcome of POST /api/v1/alerts/test.
type AlertTestResponse struct {
	Sent       bool   `json:"sent"`
	Provider   string `json:"provider,omitempty"`
	StatusCode int    `json:"statusCode,omitempty"`
	Error      string `json:"error,omitempty"`
}

// SpeedTestRunRequest optionally configures an on-demand speed test run.
type SpeedTestRunRequest struct {
	RequestID      string   `json:"requestId,omitempty"`
	RuleIDs        []string `json:"ruleIds,omitempty"`
	ApplyOnSuccess *bool    `json:"applyOnSuccess,omitempty"`
	Source         string   `json:"source,omitempty"`
}

// SchedulerConfig configures background refresh and health checking.
type SchedulerConfig struct {
	RefreshIntervalSec int  `yaml:"refreshIntervalSec" json:"refreshIntervalSec"`
	HealthCheckSec     int  `yaml:"healthCheckSec" json:"healthCheckSec"`
	RefreshOnStartup   bool `yaml:"refreshOnStartup" json:"refreshOnStartup"`
	AutoStart          bool `yaml:"autoStart" json:"autoStart"`
}

// IPAutoUpdateConfig configures scheduled updates and test attempts for the acceleration IP list
// distributed within a configurable time interval.
type IPAutoUpdateConfig struct {
	Enabled               bool     `yaml:"enabled" json:"enabled"`
	IntervalSec           int      `yaml:"intervalSec" json:"intervalSec"`                     // Time window in seconds (e.g. 3600 = 1h)
	AttemptsPerInterval   int      `yaml:"attemptsPerInterval" json:"attemptsPerInterval"`     // Number of scheduled fetch/probe attempts within each interval
	RetryBackoffSec       int      `yaml:"retryBackoffSec" json:"retryBackoffSec"`             // Retry delay when an attempt encounters transient failure
	RefreshCloudflarePool bool     `yaml:"refreshCloudflarePool" json:"refreshCloudflarePool"` // Refresh remote Cloudflare CIDR/IP list
	ProbeOnUpdate         bool     `yaml:"probeOnUpdate" json:"probeOnUpdate"`                 // Run fresh latency/TLS probe on each scheduled attempt
	ApplyOnUpdate         bool     `yaml:"applyOnUpdate" json:"applyOnUpdate"`                 // Automatically apply optimal IPs to local hosts/upstream table
	CustomFeedURLs        []string `yaml:"customFeedUrls,omitempty" json:"customFeedUrls,omitempty"`
}

// IPAutoUpdatePatch applies explicit partial updates to IPAutoUpdateConfig without zeroing omitted fields.
type IPAutoUpdatePatch struct {
	Enabled               *bool     `json:"enabled,omitempty"`
	IntervalSec           *int      `json:"intervalSec,omitempty"`
	AttemptsPerInterval   *int      `json:"attemptsPerInterval,omitempty"`
	RetryBackoffSec       *int      `json:"retryBackoffSec,omitempty"`
	RefreshCloudflarePool *bool     `json:"refreshCloudflarePool,omitempty"`
	ProbeOnUpdate         *bool     `json:"probeOnUpdate,omitempty"`
	ApplyOnUpdate         *bool     `json:"applyOnUpdate,omitempty"`
	CustomFeedURLs        *[]string `json:"customFeedUrls,omitempty"`
}

// SpeedTestScheduleConfig configures periodic background download throughput benchmarking.
type SpeedTestScheduleConfig struct {
	Enabled        bool `yaml:"enabled" json:"enabled"`
	IntervalSec    int  `yaml:"intervalSec" json:"intervalSec"`
	ApplyOnSuccess bool `yaml:"applyOnSuccess" json:"applyOnSuccess"`
}

// SpeedTestSchedulePatch applies explicit partial updates to SpeedTestScheduleConfig without zeroing omitted fields.
type SpeedTestSchedulePatch struct {
	Enabled        *bool `json:"enabled,omitempty"`
	IntervalSec    *int  `json:"intervalSec,omitempty"`
	ApplyOnSuccess *bool `json:"applyOnSuccess,omitempty"`
}

// SpeedTestEvent records one scheduled or on-demand speed test lifecycle milestone.
type SpeedTestEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Kind      string    `json:"kind"` // started | stopped | completed | error
	AvgKBps   float64   `json:"avgKBps,omitempty"`
	MaxKBps   float64   `json:"maxKBps,omitempty"`
	Tested    int       `json:"tested,omitempty"`
	Message   string    `json:"message"`
}

// SpeedTestScheduleStatus reports live scheduling & telemetry for periodic speed testing.
type SpeedTestScheduleStatus struct {
	Running        bool             `json:"running"`
	Enabled        bool             `json:"enabled"`
	IntervalSec    int              `json:"intervalSec"`
	ApplyOnSuccess bool             `json:"applyOnSuccess"`
	RunCount       int64            `json:"runCount"`
	LastRunAt      time.Time        `json:"lastRunAt,omitzero"`
	NextRunAt      time.Time        `json:"nextRunAt,omitzero"`
	LastAvgKBps    float64          `json:"lastAvgKBps,omitempty"`
	LastMaxKBps    float64          `json:"lastMaxKBps,omitempty"`
	LastError      string           `json:"lastError,omitempty"`
	RecentEvents   []SpeedTestEvent `json:"recentEvents,omitempty"`
}

// Subscription defines a remote cloud acceleration source pulled periodically via HTTP(S).
type Subscription struct {
	ID                 string              `yaml:"id" json:"id"`
	Name               string              `yaml:"name" json:"name"`
	URL                string              `yaml:"url" json:"url"`
	Enabled            bool                `yaml:"enabled" json:"enabled"`
	UpdateIntervalSec  int                 `yaml:"updateIntervalSec" json:"updateIntervalSec"` // 0 = manual only
	AutoApply          bool                `yaml:"autoApply" json:"autoApply"`                 // automatically apply local hosts/upstream changes after pull
	GroupPrefix        string              `yaml:"groupPrefix,omitempty" json:"groupPrefix,omitempty"`
	ExpectedSHA256     string              `yaml:"expectedSha256,omitempty" json:"expectedSha256,omitempty"`
	Ed25519PublicKey   string              `yaml:"ed25519PublicKey,omitempty" json:"ed25519PublicKey,omitempty"`
	Signature          string              `yaml:"signature,omitempty" json:"signature,omitempty"`
	LastSyncAt         time.Time           `yaml:"lastSyncAt,omitempty" json:"lastSyncAt,omitzero"`
	LastSuccessAt      time.Time           `yaml:"lastSuccessAt,omitempty" json:"lastSuccessAt,omitzero"`
	NextSyncAt         time.Time           `yaml:"nextSyncAt,omitempty" json:"nextSyncAt,omitzero"`
	LastAppliedAt      time.Time           `yaml:"lastAppliedAt,omitempty" json:"lastAppliedAt,omitzero"`
	LastETag           string              `yaml:"lastEtag,omitempty" json:"lastEtag,omitempty"`
	LastHash           string              `yaml:"lastHash,omitempty" json:"lastHash,omitempty"`
	RuleCount          int                 `yaml:"ruleCount,omitempty" json:"ruleCount,omitempty"`
	CachedCustomIPs    []string            `yaml:"cachedCustomIps,omitempty" json:"cachedCustomIps,omitempty"`
	CachedCDNCustomIPs map[string][]string `yaml:"cachedCDNCustomIPs,omitempty" json:"cachedCDNCustomIPs,omitempty"`
	CachedIPFeeds      []string            `yaml:"cachedIpFeeds,omitempty" json:"cachedIpFeeds,omitempty"`
	LastError          string              `yaml:"lastError,omitempty" json:"lastError,omitempty"`
}

// SubscriptionPatch updates selected fields of an existing subscription.
type SubscriptionPatch struct {
	Name              *string `json:"name,omitempty"`
	URL               *string `json:"url,omitempty"`
	Enabled           *bool   `json:"enabled,omitempty"`
	UpdateIntervalSec *int    `json:"updateIntervalSec,omitempty"`
	AutoApply         *bool   `json:"autoApply,omitempty"`
	GroupPrefix       *string `json:"groupPrefix,omitempty"`
	ExpectedSHA256    *string `json:"expectedSha256,omitempty"`
	Ed25519PublicKey  *string `json:"ed25519PublicKey,omitempty"`
	Signature         *string `json:"signature,omitempty"`
}

// SubscriptionPreviewResult summarizes a dry-run diff before committing a cloud subscription sync.
type SubscriptionPreviewResult struct {
	SubscriptionID string    `json:"subscriptionId"`
	SHA256         string    `json:"sha256"`
	SignatureValid *bool     `json:"signatureValid,omitempty"`
	IncomingRules  int       `json:"incomingRules"`
	AddedIDs       []string  `json:"addedIds,omitempty"`
	UpdatedIDs     []string  `json:"updatedIds,omitempty"`
	RemovedIDs     []string  `json:"removedIds,omitempty"`
	CustomIPsCount int       `json:"customIpsCount,omitempty"`
	CheckedAt      time.Time `json:"checkedAt"`
}

// SubscriptionsResponse lists configured subscriptions and current store version.
type SubscriptionsResponse struct {
	Version       int64          `json:"version"`
	Subscriptions []Subscription `json:"subscriptions"`
}

// SubscriptionSyncRequest triggers an immediate cloud pull for a subscription.
type SubscriptionSyncRequest struct {
	Force bool `json:"force,omitempty"`
	Apply bool `json:"apply,omitempty"`
}

// SubscriptionSyncResult summarizes the outcome of pulling a cloud subscription.
type SubscriptionSyncResult struct {
	SubscriptionID string        `json:"subscriptionId"`
	Changed        bool          `json:"changed"`
	NotModified    bool          `json:"notModified,omitempty"`
	RuleCount      int           `json:"ruleCount"`
	Applied        bool          `json:"applied"`
	ApplyOutcome   *ApplyOutcome `json:"applyOutcome,omitempty"`
	SyncedAt       time.Time     `json:"syncedAt"`
	Error          string        `json:"error,omitempty"`
}

// IPAutoUpdateEvent records one scheduled IP-list update/probe attempt.
type IPAutoUpdateEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Kind       string    `json:"kind"` // started | stopped | attempt | updated | error
	AttemptNum int       `json:"attemptNum,omitempty"`
	PoolSize   int       `json:"poolSize,omitempty"`
	Message    string    `json:"message"`
}

// IPAutoUpdateStatus reports live scheduling & telemetry for automatic IP-list updates.
type IPAutoUpdateStatus struct {
	Running               bool                `json:"running"`
	Enabled               bool                `json:"enabled"`
	IntervalSec           int                 `json:"intervalSec"`
	AttemptsPerInterval   int                 `json:"attemptsPerInterval"`
	AttemptSpacingSec     int                 `json:"attemptSpacingSec"`
	RetryBackoffSec       int                 `json:"retryBackoffSec"`
	RefreshCloudflarePool bool                `json:"refreshCloudflarePool"`
	ProbeOnUpdate         bool                `json:"probeOnUpdate"`
	ApplyOnUpdate         bool                `json:"applyOnUpdate"`
	CustomFeedURLs        []string            `json:"customFeedUrls,omitempty"`
	AttemptsInWindow      int                 `json:"attemptsInWindow"`
	TotalAttempts         int64               `json:"totalAttempts"`
	LastAttemptAt         time.Time           `json:"lastAttemptAt,omitzero"`
	NextAttemptAt         time.Time           `json:"nextAttemptAt,omitzero"`
	LastSuccessAt         time.Time           `json:"lastSuccessAt,omitzero"`
	LastPoolSize          int                 `json:"lastPoolSize,omitempty"`
	LastError             string              `json:"lastError,omitempty"`
	RecentEvents          []IPAutoUpdateEvent `json:"recentEvents,omitempty"`
}

// ModeConfig selects which NetworkHelper capabilities are active.
//   - HostsOptimize only: writes fastest verified IPs directly to hosts (acceleration only).
//   - SNIGuard only: routes enabled domains via local anti-SNI proxy without latency optimization.
//   - Both enabled: optimizes fastest upstream IPs AND applies anti-SNI blocking through local proxy.
type ModeConfig struct {
	HostsOptimize bool `yaml:"hostsOptimize" json:"hostsOptimize"`
	SNIGuard      bool `yaml:"sniGuard" json:"sniGuard"`
}

// ModeStatus reports the currently active modes and derived effective mode.
type ModeStatus struct {
	HostsOptimize bool   `json:"hostsOptimize"`
	SNIGuard      bool   `json:"sniGuard"`
	EffectiveMode string `json:"effectiveMode"` // hosts_optimize | sni_guard | combined | disabled
}

// LoggingConfig configures structured runtime logging level and persistent file rotation.
type LoggingConfig struct {
	Level       string `json:"level" yaml:"level"`             // "debug" | "info" | "warn" | "error" (default "info")
	FileEnabled bool   `json:"fileEnabled" yaml:"fileEnabled"` // default true
	MaxFileMB   int    `json:"maxFileMB" yaml:"maxFileMB"`     // default 10 (clamped 1..100)
	MaxBackups  int    `json:"maxBackups" yaml:"maxBackups"`   // default 5 (clamped 1..20)
}

// LoggingStatus reports live logging configuration, ring telemetry, and rotating file status.
type LoggingStatus struct {
	Level       string   `json:"level"`
	FileEnabled bool     `json:"fileEnabled"`
	FilePath    string   `json:"filePath,omitempty"`
	FileSize    int64    `json:"fileSize"`
	MaxFileMB   int      `json:"maxFileMB"`
	MaxBackups  int      `json:"maxBackups"`
	RingCount   int      `json:"ringCount"`
	RingCap     int      `json:"ringCap"`
	TotalLogged int64    `json:"totalLogged"`
	Components  []string `json:"components,omitempty"`
	LastError   string   `json:"lastError,omitempty"`
}

// Config is the complete top-level NetworkHelper-Core configuration.
type Config struct {
	SchemaVersion     int                     `yaml:"schemaVersion,omitempty" json:"schemaVersion,omitempty"`
	Language          string                  `yaml:"language" json:"language"`
	OutboundInterface string                  `yaml:"outboundInterface,omitempty" json:"outboundInterface,omitempty"`
	Modes             ModeConfig              `yaml:"modes" json:"modes"`
	Control           ControlConfig           `yaml:"control" json:"control"`
	Logging           LoggingConfig           `yaml:"logging" json:"logging"`
	Probe             ProbeConfig             `yaml:"probe" json:"probe"`
	Speed             SpeedConfig             `yaml:"speed" json:"speed"`
	Score             ScoreConfig             `yaml:"score" json:"score"`
	Hosts             HostsConfig             `yaml:"hosts" json:"hosts"`
	Proxy             ProxyConfig             `yaml:"proxy" json:"proxy"`
	DNSServer         DNSServerConfig         `yaml:"dnsServer,omitempty" json:"dnsServer"`
	Alerts            AlertsConfig            `yaml:"alerts,omitempty" json:"alerts"`
	Scheduler         SchedulerConfig         `yaml:"scheduler" json:"scheduler"`
	IPAutoUpdate      IPAutoUpdateConfig      `yaml:"ipAutoUpdate" json:"ipAutoUpdate"`
	SpeedTestSchedule SpeedTestScheduleConfig `yaml:"speedTestSchedule,omitempty" json:"speedTestSchedule,omitempty"`
	Resolvers         []ResolverConfig        `yaml:"resolvers" json:"resolvers"`
	FallbackToSystem  bool                    `yaml:"fallbackToSystem" json:"fallbackToSystem"`
}

// ConfigResponse wraps Config with its optimistic concurrency version.
type ConfigResponse struct {
	Version int64  `json:"version"`
	Config  Config `json:"config"`
}

// ConfigPatchRequest applies explicit allowlisted partial updates to Core's configuration.
type ConfigPatchRequest struct {
	ExpectedVersion               *int64                  `json:"expectedVersion,omitempty"`
	Language                      *string                 `json:"language,omitempty"`
	OutboundInterface             *string                 `json:"outboundInterface,omitempty"`
	HostsOptimize                 *bool                   `json:"hostsOptimize,omitempty"`
	SNIGuard                      *bool                   `json:"sniGuard,omitempty"`
	HostsMode                     *string                 `json:"hostsMode,omitempty"`
	LoopbackIP                    *string                 `json:"loopbackIP,omitempty"`
	RefreshSec                    *int                    `json:"refreshIntervalSec,omitempty"`
	HealthSec                     *int                    `json:"healthCheckSec,omitempty"`
	RefreshStartup                *bool                   `json:"refreshOnStartup,omitempty"`
	AutoStart                     *bool                   `json:"autoStart,omitempty"`
	ProxyEnabled                  *bool                   `json:"proxyEnabled,omitempty"`
	ProxyListen                   *string                 `json:"proxyListen,omitempty"`
	ProxyHTTPListen               *string                 `json:"proxyHttpListen,omitempty"`
	ProxyForwardListen            *string                 `json:"proxyForwardListen,omitempty"`
	ProxyExtraPorts               *[]int                  `json:"proxyExtraPorts,omitempty"`
	ProxyBlockQUIC                *bool                   `json:"proxyBlockQuic,omitempty"`
	ProxySNIMode                  *string                 `json:"proxySniMode,omitempty"`
	ProxyAllowAll                 *bool                   `json:"proxyAllowAll,omitempty"`
	ProxyAllowed                  *[]string               `json:"proxyAllowedDomains,omitempty"`
	ControlAllowedOrigins         *[]string               `json:"controlAllowedOrigins,omitempty"`
	CFOptimize                    *bool                   `json:"cloudflareOptimize,omitempty"`
	CFCustomIPs                   *[]string               `json:"cloudflareCustomIPs,omitempty"`
	CDNCustomIPs                  *map[string][]string    `json:"cdnCustomIPs,omitempty"`
	CDNSources                    *map[string]string      `json:"cdnSources,omitempty"`
	SpeedEnabled                  *bool                   `json:"speedEnabled,omitempty"`
	PreferFamily                  *string                 `json:"preferFamily,omitempty"`
	IPAutoUpdate                  *IPAutoUpdatePatch      `json:"ipAutoUpdate,omitempty"`
	SpeedTestSchedule             *SpeedTestSchedulePatch `json:"speedTestSchedule,omitempty"`
	LogLevel                      *string                 `json:"logLevel,omitempty"`
	LogFileEnabled                *bool                   `json:"logFileEnabled,omitempty"`
	LogMaxFileMB                  *int                    `json:"logMaxFileMB,omitempty"`
	LogMaxBackups                 *int                    `json:"logMaxBackups,omitempty"`
	Resolvers                     *[]ResolverConfig       `json:"resolvers,omitempty"`
	FallbackToSystem              *bool                   `json:"fallbackToSystem,omitempty"`
	Probe                         *ProbePatch             `json:"probe,omitempty"`
	Speed                         *SpeedPatch             `json:"speed,omitempty"`
	Score                         *ScorePatch             `json:"score,omitempty"`
	Hosts                         *HostsPatch             `json:"hosts,omitempty"`
	ProxyIdleTimeoutSec           *int                    `json:"proxyIdleTimeoutSec,omitempty"`
	ProxyMaxConnections           *int                    `json:"proxyMaxConnections,omitempty"`
	ProxyResponseHeaderTimeoutSec *int                    `json:"proxyResponseHeaderTimeoutSec,omitempty"`
	DNSServer                     *DNSServerPatch         `json:"dnsServer,omitempty"`
	Alerts                        *AlertsPatch            `json:"alerts,omitempty"`
}

// CARotateRequest configures local Root CA rotation.
type CARotateRequest struct {
	ReinstallTrust bool `json:"reinstallTrust,omitempty"`
}

// Rule defines an acceleration rule targeting one or more domains (exact, prefix *.example.com, mid-wildcard globs, or RE2 re:...).
type Rule struct {
	ID              string   `yaml:"id" json:"id"`
	Name            string   `yaml:"name" json:"name"`
	Group           string   `yaml:"group" json:"group"`
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	Domains         []string `yaml:"domains" json:"domains"`
	ResolveDomains  []string `yaml:"resolveDomains,omitempty" json:"resolveDomains,omitempty"`
	StaticIPs       []string `yaml:"staticIPs,omitempty" json:"staticIPs,omitempty"`
	Port            int      `yaml:"port,omitempty" json:"port,omitempty"`
	ProbeURL        string   `yaml:"probeUrl,omitempty" json:"probeUrl,omitempty"`
	ForceCloudflare bool     `yaml:"forceCloudflare,omitempty" json:"forceCloudflare,omitempty"`
	SNIMode         string   `yaml:"sniMode,omitempty" json:"sniMode,omitempty"`
	Mode            string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	PreferFamily    string   `yaml:"preferFamily,omitempty" json:"preferFamily,omitempty"`
	TLSCheck        *bool    `yaml:"tlsCheck,omitempty" json:"tlsCheck,omitempty"`
	CDNProvider     string   `yaml:"cdnProvider,omitempty" json:"cdnProvider,omitempty"`
	CustomSNI       string   `yaml:"customSni,omitempty" json:"customSni,omitempty"`
	ExcludeDomains  []string `yaml:"excludeDomains,omitempty" json:"excludeDomains,omitempty"`
	Note            string   `yaml:"note,omitempty" json:"note,omitempty"`
	SubscriptionID  string   `yaml:"subscriptionId,omitempty" json:"subscriptionId,omitempty"`
	Builtin         bool     `yaml:"-" json:"builtin,omitempty"`
}

// RulePatch allows explicit partial updates including clearing optional fields.
type RulePatch struct {
	ExpectedVersion *int64    `json:"expectedVersion,omitempty"`
	ClearTLSCheck   bool      `json:"clearTlsCheck,omitempty"`
	Name            *string   `json:"name,omitempty"`
	Group           *string   `json:"group,omitempty"`
	Enabled         *bool     `json:"enabled,omitempty"`
	Domains         *[]string `json:"domains,omitempty"`
	ResolveDomains  *[]string `json:"resolveDomains,omitempty"`
	StaticIPs       *[]string `json:"staticIPs,omitempty"`
	Port            *int      `json:"port,omitempty"`
	ProbeURL        *string   `json:"probeUrl,omitempty"`
	ForceCloudflare *bool     `json:"forceCloudflare,omitempty"`
	SNIMode         *string   `json:"sniMode,omitempty"`
	Mode            *string   `json:"mode,omitempty"`
	PreferFamily    *string   `json:"preferFamily,omitempty"`
	TLSCheck        *bool     `json:"tlsCheck,omitempty"`
	CDNProvider     *string   `json:"cdnProvider,omitempty"`
	CustomSNI       *string   `json:"customSni,omitempty"`
	ExcludeDomains  *[]string `json:"excludeDomains,omitempty"`
	Note            *string   `json:"note,omitempty"`
}

// RuleSelectionRequest replaces the enabled set atomically against the observed catalog.
type RuleSelectionRequest struct {
	ExpectedVersion int64    `json:"expectedVersion"`
	EnabledRuleIDs  []string `json:"enabledRuleIds"`
}

// RuleGroup summarizes a logical group of rules.
type RuleGroup struct {
	Name    string `json:"name"`
	Total   int    `json:"total"`
	Enabled int    `json:"enabled"`
}

// RulesResponse wraps rules, group summaries, and optimistic version.
type RulesResponse struct {
	Version int64       `json:"version"`
	Rules   []Rule      `json:"rules"`
	Groups  []RuleGroup `json:"groups"`
}

// GroupToggleRequest toggles all rules within a group.
type GroupToggleRequest struct {
	Group   string `json:"group"`
	Enabled bool   `json:"enabled"`
}

// GroupToggleResponse reports the outcome of a batch group toggle.
type GroupToggleResponse struct {
	Version int64 `json:"version"`
	Changed int   `json:"changed"`
	Total   int   `json:"total"`
}

// RuleImportRequest imports YAML/JSON rule packs from raw content or URL.
type RuleImportRequest struct {
	Content          string `json:"content,omitempty"`
	URL              string `json:"url,omitempty"`
	ExpectedSHA256   string `json:"expectedSha256,omitempty"`
	Ed25519PublicKey string `json:"ed25519PublicKey,omitempty"`
	Signature        string `json:"signature,omitempty"`
	AllowOverwrite   bool   `json:"allowOverwrite,omitempty"`
}

// RuleRestoreRequest upserts only local custom rules against an observed
// catalog version. It cannot change ownership, fetch URLs or import IP pools.
type RuleRestoreRequest struct {
	ExpectedVersion int64  `json:"expectedVersion"`
	Rules           []Rule `json:"rules"`
}

// RuleImportResponse summarizes imported rules.
type RuleImportResponse struct {
	Version           int64    `json:"version"`
	Imported          int      `json:"imported"`
	Total             int      `json:"total"`
	CustomIPsImported int      `json:"customIpsImported,omitempty"`
	IPFeedsImported   int      `json:"ipFeedsImported,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
}

// HostsEntry represents one domain -> IP mapping managed by NetworkHelper.
type HostsEntry struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
	RuleID string `json:"ruleId,omitempty"`
}

// HostsStatus summarizes current managed hosts state.
type HostsStatus struct {
	DynamicEntryCount int          `json:"dynamicEntryCount"`
	Path              string       `json:"path"`
	Tag               string       `json:"tag"`
	Mode              string       `json:"mode"`
	LoopbackIP        string       `json:"loopbackIP"`
	Writable          bool         `json:"writable"`
	WriteError        string       `json:"writeError,omitempty"`
	HasBackup         bool         `json:"hasBackup"`
	Digest            string       `json:"digest"`
	EntryCount        int          `json:"entryCount"`
	Entries           []HostsEntry `json:"entries"`
	LockHolder        string       `json:"lockHolder,omitempty"`
}

// HostsRawDocument represents the raw system hosts file content and metadata for manual editing.
type HostsRawDocument struct {
	Path      string `json:"path"`
	Writable  bool   `json:"writable"`
	Digest    string `json:"digest"`
	SizeBytes int64  `json:"sizeBytes"`
	Content   string `json:"content"`
}

// HostsRawWriteRequest replaces the raw system hosts file with optimistic concurrency verification
// (ExpectedDigest is required when updating an existing hosts file).
type HostsRawWriteRequest struct {
	Content        string `json:"content"`
	ExpectedDigest string `json:"expectedDigest,omitempty"`
	CreateBackup   *bool  `json:"createBackup,omitempty"`
	FlushDNS       *bool  `json:"flushDns,omitempty"`
}

// ResolverNodeResult captures one upstream DNS server's response details.
type ResolverNodeResult struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Address   string   `json:"address"`
	Success   bool     `json:"success"`
	LatencyMs float64  `json:"latencyMs"`
	IPs       []string `json:"ips,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// CandidateMetric holds multi-round probe measurements for a candidate IP.
type CandidateMetric struct {
	IP              string          `json:"ip"`
	Family          string          `json:"family"` // ipv4 | ipv6
	Source          string          `json:"source"` // dns | static | cloudflare
	TCPReachable    bool            `json:"tcpReachable"`
	TCPLatencyMs    float64         `json:"tcpLatencyMs"`
	JitterMs        float64         `json:"jitterMs"`
	TCPSuccesses    int             `json:"tcpSuccesses,omitempty"`
	TCPAttempts     int             `json:"tcpAttempts,omitempty"`
	PacketLoss      float64         `json:"packetLoss,omitempty"`
	ICMPLatencyMs   float64         `json:"icmpLatencyMs,omitempty"`
	TLSChecked      bool            `json:"tlsChecked"`
	TLSValid        bool            `json:"tlsValid"`
	TLSLatencyMs    float64         `json:"tlsLatencyMs,omitempty"`
	TLSErrorKind    string          `json:"tlsErrorKind,omitempty"` // reset | timeout | cert | alert | http | refused | other
	TLSError        string          `json:"tlsError,omitempty"`
	HTTPStatus      int             `json:"httpStatus,omitempty"`
	DomainTLSValid  map[string]bool `json:"domainTlsValid,omitempty"`
	ResolvedDomains []string        `json:"resolvedDomains,omitempty"`
	SpeedBytesSec   float64         `json:"speedBytesSec,omitempty"`
	Score           float64         `json:"score"`
}

// DomainSelection records the winning IP(s) for a specific domain.
type DomainSelection struct {
	Domain      string  `json:"domain"`
	IPv4        string  `json:"ipv4,omitempty"`
	IPv6        string  `json:"ipv6,omitempty"`
	LatencyMs   float64 `json:"latencyMs"`
	JitterMs    float64 `json:"jitterMs"`
	SpeedKBps   float64 `json:"speedKBps,omitempty"`
	TLSVerified bool    `json:"tlsVerified"`
	Source      string  `json:"source,omitempty"`
}

// RuleProbeResult is the structured result of probing a single rule.
type RuleProbeResult struct {
	RuleID           string               `json:"ruleId"`
	RuleName         string               `json:"ruleName"`
	Group            string               `json:"group"`
	Signature        string               `json:"signature"`
	Status           string               `json:"status"` // ok | sni_blocked | no_candidate | failed | reused
	Reused           bool                 `json:"reused,omitempty"`
	SNIBlocked       bool                 `json:"sniBlocked,omitempty"`
	SNIRescued       bool                 `json:"sniRescued,omitempty"`
	SystemFallback   bool                 `json:"systemFallback,omitempty"`
	CloudflareActive bool                 `json:"cloudflareActive,omitempty"`
	CDNProviders     []string             `json:"cdnProviders,omitempty"`
	Reason           string               `json:"reason,omitempty"`
	SelectedIP       string               `json:"selectedIp,omitempty"`
	SelectedIPv6     string               `json:"selectedIpv6,omitempty"`
	BestLatencyMs    float64              `json:"bestLatencyMs,omitempty"`
	JitterMs         float64              `json:"jitterMs,omitempty"`
	SpeedKBps        float64              `json:"speedKBps,omitempty"`
	Selections       []DomainSelection    `json:"selections,omitempty"`
	Candidates       []CandidateMetric    `json:"candidates,omitempty"`
	ResolverStats    []ResolverNodeResult `json:"resolverStats,omitempty"`
	DurationMs       int64                `json:"durationMs"`
	MeasuredAt       time.Time            `json:"measuredAt"`
}

// HostsDiffEntry describes a single domain mapping change in a preview plan.
type HostsDiffEntry struct {
	Action string `json:"action"` // add | replace | remove | unchanged
	Domain string `json:"domain"`
	OldIP  string `json:"oldIp,omitempty"`
	NewIP  string `json:"newIp,omitempty"`
	RuleID string `json:"ruleId,omitempty"`
}

// ApplyPlan represents a single-use, time-bounded preview ready for commit.
type ApplyPlan struct {
	Force              bool              `json:"-"`
	SelectedRuleIDs    []string          `json:"-"`
	PlanID             string            `json:"planId"`
	CreatedAt          time.Time         `json:"createdAt"`
	ExpiresAt          time.Time         `json:"expiresAt"`
	Mode               string            `json:"mode"`
	Modes              ModeStatus        `json:"modes"`
	ConfigVersion      int64             `json:"configVersion"`
	RulesVersion       int64             `json:"rulesVersion"`
	HostsDigest        string            `json:"hostsDigest"`
	Consumed           bool              `json:"consumed"`
	Entries            []HostsEntry      `json:"entries"`
	Changes            []HostsDiffEntry  `json:"changes"`
	Results            []RuleProbeResult `json:"results"`
	Summary            PlanSummary       `json:"summary"`
	SkippedNoCandidate int               `json:"skippedNoCandidate,omitempty"`
	SkippedRules       []string          `json:"skippedRules,omitempty"`
	Warnings           []string          `json:"warnings,omitempty"`
}

// PlanSummary counts mapping transitions.
type PlanSummary struct {
	Added     int `json:"added"`
	Replaced  int `json:"replaced"`
	Removed   int `json:"removed"`
	Unchanged int `json:"unchanged"`
}

// FlushResult records DNS cache flush execution outcome.
type FlushResult struct {
	Status    string   `json:"status"` // ok | failed | skipped | unsupported
	Attempts  int      `json:"attempts"`
	Successes int      `json:"successes"`
	Commands  []string `json:"commands,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// ApplyOutcome captures full/partial completion semantics for hosts mutations.
type ApplyOutcome struct {
	DynamicEntryCount  int               `json:"dynamicEntryCount"`
	Action             string            `json:"action"` // apply | restore | manual
	Success            bool              `json:"success"`
	PartialSuccess     bool              `json:"partialSuccess"`
	HostsCommitted     bool              `json:"hostsCommitted"`
	EntryCount         int               `json:"entryCount"`
	SkippedNoCandidate int               `json:"skippedNoCandidate,omitempty"`
	SkippedRules       []string          `json:"skippedRules,omitempty"`
	Flush              FlushResult       `json:"flush"`
	StateUpdated       bool              `json:"stateUpdated"`
	StateError         string            `json:"stateError,omitempty"`
	PlanID             string            `json:"planId,omitempty"`
	Results            []RuleProbeResult `json:"results,omitempty"`
	Warnings           []string          `json:"warnings,omitempty"`
	AppliedAt          time.Time         `json:"appliedAt"`
}

// HealthCheckItem reports per-(domain, ip, port) reachability & TLS status.
type HealthCheckItem struct {
	Domain       string  `json:"domain"`
	RuleID       string  `json:"ruleId,omitempty"`
	IP           string  `json:"ip"`
	Port         int     `json:"port"`
	LoopbackOnly bool    `json:"loopbackOnly"`
	TCPReachable bool    `json:"tcpReachable"`
	TLSValid     bool    `json:"tlsValid"`
	LatencyMs    float64 `json:"latencyMs"`
	Healthy      bool    `json:"healthy"`
	Error        string  `json:"error,omitempty"`
}

// HealthReport aggregates health checks across all active hosts entries.
type HealthReport struct {
	CheckedAt time.Time         `json:"checkedAt"`
	Total     int               `json:"total"`
	Healthy   int               `json:"healthy"`
	Unhealthy int               `json:"unhealthy"`
	Items     []HealthCheckItem `json:"items"`
}

// ProxyStatus reports runtime status & telemetry of the local MITM reverse proxy.
type ProxyStatus struct {
	Running            bool      `json:"running"`
	Listen             string    `json:"listen"`
	HTTPListen         string    `json:"httpListen"`
	HTTPListenError    string    `json:"httpListenError,omitempty"`
	ForwardListen      string    `json:"forwardListen,omitempty"`
	ForwardListenError string    `json:"forwardListenError,omitempty"`
	ForwardConns       int64     `json:"forwardConns"`
	ExtraPorts         []int     `json:"extraPorts,omitempty"`
	BlockQUIC          bool      `json:"blockQuic,omitempty"`
	QUICBlockedCount   int64     `json:"quicBlockedCount,omitempty"`
	SNIMode            string    `json:"sniMode"`
	AllowAll           bool      `json:"allowAll"`
	AllowedCount       int       `json:"allowedCount"`
	RestartRequired    bool      `json:"restartRequired"`
	StartedAt          time.Time `json:"startedAt,omitzero"`
	ActiveConns        int64     `json:"activeConns"`
	HTTPSRequests      int64     `json:"httpsRequests"`
	HTTPRequests       int64     `json:"httpRequests"`
	TunneledConns      int64     `json:"tunneledConns"`
	BytesIn            int64     `json:"bytesIn,omitempty"`
	BytesOut           int64     `json:"bytesOut,omitempty"`
	CertCacheSize      int       `json:"certCacheSize"`
	LastUpstreamIP     string    `json:"lastUpstreamIp,omitempty"`
	LastError          string    `json:"lastError,omitempty"`
}

// DomainTrafficStat holds bounded per-domain real-time proxy telemetry.
type DomainTrafficStat struct {
	Host           string    `json:"host"`
	Requests       int64     `json:"requests"`
	Successes      int64     `json:"successes"`
	Errors         int64     `json:"errors"`
	CATrustErrors  int64     `json:"caTrustErrors"`
	BytesIn        int64     `json:"bytesIn"`
	BytesOut       int64     `json:"bytesOut"`
	AvgLatencyMs   float64   `json:"avgLatencyMs"`
	LastLatencyMs  float64   `json:"lastLatencyMs"`
	LastSNIMode    string    `json:"lastSniMode,omitempty"`
	LastUpstreamIP string    `json:"lastUpstreamIp,omitempty"`
	LastStatus     int       `json:"lastStatus,omitempty"`
	LastError      string    `json:"lastError,omitempty"`
	LastSeenAt     time.Time `json:"lastSeenAt,omitzero"`
}

// ProxyDomainStatsResponse reports per-domain and aggregate local proxy traffic telemetry.
type ProxyDomainStatsResponse struct {
	Items         []DomainTrafficStat `json:"items"`
	TotalBytesIn  int64               `json:"totalBytesIn"`
	TotalBytesOut int64               `json:"totalBytesOut"`
	SNIHits       map[string]int64    `json:"sniHits"`
}

// FirefoxPolicyResponse provides a ready-to-deploy Firefox Enterprise policies.json template.
type FirefoxPolicyResponse struct {
	PolicyJSON string            `json:"policyJson"`
	Paths      map[string]string `json:"paths"`
	CertPath   string            `json:"certPath"`
}

// FirefoxPolicyApplyResponse reports the outcome of applying or removing the Firefox Enterprise policy.
type FirefoxPolicyApplyResponse struct {
	Applied         bool   `json:"applied"`
	Removed         bool   `json:"removed"`
	Installed       bool   `json:"installed"`
	Path            string `json:"path,omitempty"`
	CertPath        string `json:"certPath,omitempty"`
	Message         string `json:"message,omitempty"`
	RestartRequired bool   `json:"restartRequired"`
}

// ProbeHistoryPoint records one historical summary sample from a probe, apply, speedtest, or health run.
type ProbeHistoryPoint struct {
	Timestamp    time.Time `json:"timestamp"`
	Kind         string    `json:"kind"` // probe | apply | speedtest | health
	TotalRules   int       `json:"totalRules"`
	OKRules      int       `json:"okRules"`
	NoCandidate  int       `json:"noCandidate"`
	AvgLatencyMs float64   `json:"avgLatencyMs"`
	AvgSpeedKBps float64   `json:"avgSpeedKBps,omitempty"`
	EntryCount   int       `json:"entryCount,omitempty"`
}

// DiagnosticsHistoryResponse wraps persisted probe/health/apply history points.
type DiagnosticsHistoryResponse struct {
	Points []ProbeHistoryPoint `json:"points"`
}

// CAStatus is a strictly read-only inspection snapshot of local root CA & trust.
type CAStatus struct {
	CADir                  string    `json:"caDir"`
	CertPath               string    `json:"certPath"`
	KeyPath                string    `json:"keyPath"`
	BundlePath             string    `json:"bundlePath,omitempty"`
	Exists                 bool      `json:"exists"`
	Valid                  bool      `json:"valid"`
	PermissionsSafe        bool      `json:"permissionsSafe"`
	FingerprintSHA256      string    `json:"fingerprintSha256,omitempty"`
	Subject                string    `json:"subject,omitempty"`
	NotBefore              time.Time `json:"notBefore,omitzero"`
	NotAfter               time.Time `json:"notAfter,omitzero"`
	SystemTrusted          bool      `json:"systemTrusted"`
	SystemUntrusted        bool      `json:"systemUntrusted,omitempty"`
	SystemTrustDetail      string    `json:"systemTrustDetail,omitempty"`
	NSSTrusted             bool      `json:"nssTrusted"`
	NSSDetail              string    `json:"nssDetail,omitempty"`
	FirefoxPolicyInstalled bool      `json:"firefoxPolicyInstalled"`
	FirefoxPolicyPath      string    `json:"firefoxPolicyPath,omitempty"`
	Error                  string    `json:"error,omitempty"`
}

// RedirectStatus describes loopback 443 redirection state.
type RedirectStatus struct {
	Supported  bool   `json:"supported"`
	Needed     bool   `json:"needed"`
	Installed  bool   `json:"installed"`
	LoopbackIP string `json:"loopbackIP"`
	TargetPort int    `json:"targetPort"`
	Command    string `json:"command,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// SchedulerEvent records a background scheduler execution milestone.
type SchedulerEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Kind      string    `json:"kind"` // started | stopped | refresh | healthy | unhealthy | recover | error
	Message   string    `json:"message"`
}

// SchedulerStatus reports dual-cycle background scheduler state.
type SchedulerStatus struct {
	Running            bool             `json:"running"`
	RefreshIntervalSec int              `json:"refreshIntervalSec"`
	HealthCheckSec     int              `json:"healthCheckSec"`
	RefreshOnStartup   bool             `json:"refreshOnStartup"`
	RunCount           int64            `json:"runCount"`
	HealthCount        int64            `json:"healthCount"`
	LastRefreshAt      time.Time        `json:"lastRefreshAt,omitzero"`
	NextRefreshAt      time.Time        `json:"nextRefreshAt,omitzero"`
	LastHealthAt       time.Time        `json:"lastHealthAt,omitzero"`
	LastError          string           `json:"lastError,omitempty"`
	RecentEvents       []SchedulerEvent `json:"recentEvents,omitempty"`
}

// CDNProviderStatus describes the edge IP pool for a single CDN provider.
type CDNProviderStatus struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Source    string    `json:"source,omitempty"`
	Origin    string    `json:"origin,omitempty"` // remote | cache | builtin
	PoolSize  int       `json:"poolSize"`
	CustomIPs []string  `json:"customIps,omitempty"`
	SampleIPs []string  `json:"sampleIps,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitzero"`
	LastError string    `json:"lastError,omitempty"`
}

// CloudflarePoolStatus describes the active CDN edge IP pools (Cloudflare primary plus additional providers).
type CloudflarePoolStatus struct {
	Enabled   bool                `json:"enabled"`
	Source    string              `json:"source"`
	Origin    string              `json:"origin"` // remote | cache | builtin | custom-only
	PoolSize  int                 `json:"poolSize"`
	CustomIPs []string            `json:"customIps,omitempty"`
	SampleIPs []string            `json:"sampleIps,omitempty"`
	Providers []CDNProviderStatus `json:"providers,omitempty"`
	UpdatedAt time.Time           `json:"updatedAt,omitzero"`
	LastError string              `json:"lastError,omitempty"`
}

// JobStatus enumerates async job lifecycle states.
type JobStatus string

const (
	JobQueued    JobStatus = "queued"
	JobRunning   JobStatus = "running"
	JobCanceling JobStatus = "canceling"
	JobCompleted JobStatus = "completed"
	JobFailed    JobStatus = "failed"
	JobCanceled  JobStatus = "canceled"
)

// JobSnapshot is an immutable snapshot of an async control-plane job.
type JobSnapshot struct {
	JobID       string    `json:"jobId"`
	RequestID   string    `json:"requestId,omitempty"`
	Kind        string    `json:"kind"` // probe | preview | apply | health | resolvers
	Source      string    `json:"source"`
	Status      JobStatus `json:"status"`
	Seq         int64     `json:"seq"`
	Phase       string    `json:"phase,omitempty"`
	Message     string    `json:"message,omitempty"`
	Done        int       `json:"done"`
	Total       int       `json:"total"`
	StartedAt   time.Time `json:"startedAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	CompletedAt time.Time `json:"completedAt,omitzero"`
	Error       *APIError `json:"error,omitempty"`
	Report      any       `json:"report,omitempty"`
}

// ProbeJobRequest starts an async probe or preview job.
type ProbeJobRequest struct {
	RequestID string   `json:"requestId,omitempty"`
	RuleIDs   []string `json:"ruleIds,omitempty"`
	Fresh     bool     `json:"fresh,omitempty"`
	WithSpeed bool     `json:"withSpeed,omitempty"`
	Force     bool     `json:"force,omitempty"`
	Source    string   `json:"source,omitempty"`
}

// ResolverBenchRequest tests all configured resolvers against a target domain.
type ResolverBenchRequest struct {
	RequestID string `json:"requestId,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Source    string `json:"source,omitempty"`
}

// RestoreRequest restores hosts entries.
type RestoreRequest struct {
	FromBackup     bool `json:"fromBackup,omitempty"`
	RestoreInitial bool `json:"restoreInitial,omitempty"`
}

// SchedulerStartRequest optionally overrides intervals at runtime.
type SchedulerStartRequest struct {
	RefreshIntervalSec *int  `json:"refreshIntervalSec,omitempty"`
	HealthCheckSec     *int  `json:"healthCheckSec,omitempty"`
	RefreshOnStartup   *bool `json:"refreshOnStartup,omitempty"`
}

// DoctorItem represents one read-only diagnostic check result.
type DoctorItem struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | fail | skip
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

// DoctorReport aggregates all system diagnostic checks.
type DoctorReport struct {
	CheckedAt time.Time    `json:"checkedAt"`
	Problems  int          `json:"problems"`
	Warnings  int          `json:"warnings"`
	Items     []DoctorItem `json:"items"`
}

// LogEntry is a single structured core daemon log line.
type LogEntry struct {
	Seq       int64          `json:"seq"`
	Timestamp time.Time      `json:"timestamp"`
	Level     string         `json:"level"` // debug | info | warn | error
	Component string         `json:"component"`
	Message   string         `json:"message"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// EventEnvelope is emitted over GET /api/v1/events (SSE).
type EventEnvelope struct {
	InstanceID string    `json:"instanceId"`
	Generation int64     `json:"generation"`
	Seq        int64     `json:"seq"`
	Type       string    `json:"type"`
	JobID      string    `json:"jobId,omitempty"`
	Timestamp  time.Time `json:"timestamp"`
	Payload    any       `json:"payload,omitempty"`
}

// LocaleInfo describes a supported BCP-47 UI/diagnostic locale.
type LocaleInfo struct {
	Code       string `json:"code"`
	Name       string `json:"name"`
	NativeName string `json:"nativeName"`
}

// LocalesResponse reports active and supported internationalization locales.
type LocalesResponse struct {
	Configured string       `json:"configured"` // auto | en-US | zh-CN | zh-TW | ja-JP
	Active     string       `json:"active"`
	Default    string       `json:"default"`
	Supported  []LocaleInfo `json:"supported"`
}

// HostsBackupInfo describes a stored hosts backup available for point-in-time rollback.
type HostsBackupInfo struct {
	ID         string    `json:"id"`
	CreatedAt  time.Time `json:"createdAt"`
	SizeBytes  int64     `json:"sizeBytes"`
	EntryCount int       `json:"entryCount"`
}

// AuditEntry records a privileged operational mutation inside NetworkHelper-Core.
type AuditEntry struct {
	Timestamp time.Time      `json:"timestamp"`
	Action    string         `json:"action"`
	Actor     string         `json:"actor"`
	Outcome   string         `json:"outcome"` // ok | error
	Detail    string         `json:"detail,omitempty"`
	Meta      map[string]any `json:"meta,omitempty"`
}

// HostsBackupDocument represents the raw content of a stored hosts backup snapshot.
type HostsBackupDocument struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	SizeBytes int64     `json:"sizeBytes"`
	Content   string    `json:"content"`
}

// DNSResolveResponse reports the result of resolving a single domain through Core's DNS cascade.
type DNSResolveResponse struct {
	Domain         string               `json:"domain"`
	IPs            []string             `json:"ips"`
	SystemFallback bool                 `json:"systemFallback,omitempty"`
	Stats          []ResolverNodeResult `json:"stats,omitempty"`
	DurationMs     int64                `json:"durationMs"`
}

// ProxyUpstreamsResponse reports the active domain -> upstream IP routing map used by the local proxy.
type ProxyUpstreamsResponse struct {
	Upstreams map[string][]string `json:"upstreams"`
}

// ProxySNICacheEntry reports one cached upstream SNI evasion strategy decision.
type ProxySNICacheEntry struct {
	Host      string    `json:"host"`
	Mode      string    `json:"mode"`
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
}

// ProxySNICacheResponse lists all non-expired SNI strategy cache entries.
type ProxySNICacheResponse struct {
	Entries []ProxySNICacheEntry `json:"entries"`
}

// StateResetResponse summarizes an explicit state.json reset/recovery action.
type StateResetResponse struct {
	Reset      bool   `json:"reset"`
	BackupPath string `json:"backupPath,omitempty"`
}

// SSETicketResponse returns a short-lived single-use SSE stream ticket so long-lived
// bearer secrets never appear in browser EventSource URLs.
type SSETicketResponse struct {
	Ticket    string    `json:"ticket"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// NetworkInterfaceInfo describes a host network adapter eligible for outbound interface binding.
type NetworkInterfaceInfo struct {
	Name    string   `json:"name"`
	Index   int      `json:"index"`
	IPv4    []string `json:"ipv4,omitempty"`
	IPv6    []string `json:"ipv6,omitempty"`
	Up      bool     `json:"up"`
	Virtual bool     `json:"virtual"`
}

// NetworkInterfacesResponse lists host network interfaces and the currently configured outboundInterface.
type NetworkInterfacesResponse struct {
	Interfaces []NetworkInterfaceInfo `json:"interfaces"`
	Configured string                 `json:"configured,omitempty"`
}

// DomainDiagnoseRequest requests a targeted single-domain end-to-end diagnostic check.
type DomainDiagnoseRequest struct {
	Domain string `json:"domain"`
	Fresh  bool   `json:"fresh,omitempty"`
}

// DomainStrategyCheck reports the handshake result of one SNI strategy against a candidate IP.
type DomainStrategyCheck struct {
	Strategy  string  `json:"strategy"`
	OK        bool    `json:"ok"`
	LatencyMs float64 `json:"latencyMs,omitempty"`
	ErrorKind string  `json:"errorKind,omitempty"`
	Error     string  `json:"error,omitempty"`
}

// DomainDiagnoseReport summarizes DNS, TCP, multi-strategy TLS/SNI, and HTTP reachability for one domain.
type DomainDiagnoseReport struct {
	AppliedIPs        []string              `json:"appliedIps,omitempty"`
	Domain            string                `json:"domain"`
	MatchedRuleID     string                `json:"matchedRuleId,omitempty"`
	MatchedRuleName   string                `json:"matchedRuleName,omitempty"`
	EffectiveMode     string                `json:"effectiveMode"`
	EffectiveSNIMode  string                `json:"effectiveSniMode"`
	HostsMappedIP     string                `json:"hostsMappedIp,omitempty"`
	ResolvedIPs       []string              `json:"resolvedIps"`
	SelectedIP        string                `json:"selectedIp,omitempty"`
	TCPLatencyMs      float64               `json:"tcpLatencyMs,omitempty"`
	Strategies        []DomainStrategyCheck `json:"strategies"`
	HTTPStatus        int                   `json:"httpStatus,omitempty"`
	ECHSupported      bool                  `json:"echSupported,omitempty"`
	Verdict           string                `json:"verdict"`
	RecommendedAction string                `json:"recommendedAction,omitempty"`
	Summary           string                `json:"summary"`
	DurationMs        int64                 `json:"durationMs"`
}

// Snapshot is the atomic full-state projection returned by GET /api/v1/snapshot.
type Snapshot struct {
	Info              CoreInfo                `json:"info"`
	ActiveLocale      string                  `json:"activeLocale"`
	Modes             ModeStatus              `json:"modes"`
	ConfigVersion     int64                   `json:"configVersion"`
	RulesVersion      int64                   `json:"rulesVersion"`
	EventCursor       int64                   `json:"eventCursor"`
	Config            Config                  `json:"config"`
	Rules             []Rule                  `json:"rules"`
	Groups            []RuleGroup             `json:"groups"`
	Hosts             HostsStatus             `json:"hosts"`
	Proxy             ProxyStatus             `json:"proxy"`
	DNSServer         DNSServerStatus         `json:"dnsServer"`
	Alerts            AlertsStatus            `json:"alerts"`
	CA                CAStatus                `json:"ca"`
	Redirect          RedirectStatus          `json:"redirect"`
	Scheduler         SchedulerStatus         `json:"scheduler"`
	IPAutoUpdate      IPAutoUpdateStatus      `json:"ipAutoUpdate"`
	SpeedTestSchedule SpeedTestScheduleStatus `json:"speedTestSchedule"`
	Subscriptions     []Subscription          `json:"subscriptions,omitempty"`
	Cloudflare        CloudflarePoolStatus    `json:"cloudflare"`
	Logging           LoggingStatus           `json:"logging"`
	ActiveJob         *JobSnapshot            `json:"activeJob,omitempty"`
	LastJob           *JobSnapshot            `json:"lastJob,omitempty"`
	LastResults       []RuleProbeResult       `json:"lastResults,omitempty"`
	LastAppliedAt     time.Time               `json:"lastAppliedAt,omitzero"`
}

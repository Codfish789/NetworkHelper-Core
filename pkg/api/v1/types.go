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
	Listen        string `yaml:"listen" json:"listen"`
	IPCPath       string `yaml:"ipcPath,omitempty" json:"ipcPath,omitempty"`
	Secret        string `yaml:"secret,omitempty" json:"secret,omitempty"`
	AllowExternal bool   `yaml:"allowExternal,omitempty" json:"allowExternal,omitempty"`
}

// ProbeConfig tunes multi-round DNS and endpoint probing.
type ProbeConfig struct {
	TimeoutMs            int      `yaml:"timeoutMs" json:"timeoutMs"`
	Concurrency          int      `yaml:"concurrency" json:"concurrency"`
	Samples              int      `yaml:"samples" json:"samples"`
	Rounds               int      `yaml:"rounds" json:"rounds"`
	ResolveConcurrency   int      `yaml:"resolveConcurrency" json:"resolveConcurrency"`
	ResolveTimeoutMs     int      `yaml:"resolveTimeoutMs" json:"resolveTimeoutMs"`
	ResolveEarlyExitMs   int      `yaml:"resolveEarlyExitMs" json:"resolveEarlyExitMs"`
	ICMP                 bool     `yaml:"icmp" json:"icmp"`
	ICMPTimeoutMs        int      `yaml:"icmpTimeoutMs" json:"icmpTimeoutMs"`
	TLSCheck             bool     `yaml:"tlsCheck" json:"tlsCheck"`
	MaxCandidatesPerRule int      `yaml:"maxCandidatesPerRule" json:"maxCandidatesPerRule"`
	MaxTLSProbes         int      `yaml:"maxTlsProbes" json:"maxTlsProbes"`
	SNIRescue            bool     `yaml:"sniRescue" json:"sniRescue"`
	MaxRescueTLSProbes   int      `yaml:"maxRescueTlsProbes" json:"maxRescueTlsProbes"`
	PreferFamily         string   `yaml:"preferFamily" json:"preferFamily"` // dual | ipv4 | ipv6
	ReuseWithinMinutes   int      `yaml:"reuseWithinMinutes" json:"reuseWithinMinutes"`
	CloudflareOptimize   bool     `yaml:"cloudflareOptimize" json:"cloudflareOptimize"`
	CloudflareSource     string   `yaml:"cloudflareSource" json:"cloudflareSource"`
	CloudflareCustomIPs  []string `yaml:"cloudflareCustomIPs,omitempty" json:"cloudflareCustomIPs,omitempty"`
	CloudflareCacheDays  int      `yaml:"cloudflareCacheDays" json:"cloudflareCacheDays"`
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
	Mode         string `yaml:"mode" json:"mode"` // ip | loopback
	LoopbackIP   string `yaml:"loopbackIP" json:"loopbackIP"`
	Tag          string `yaml:"tag" json:"tag"`
	FlushDNS     bool   `yaml:"flushDns" json:"flushDns"`
	FlushTimes   int    `yaml:"flushTimes" json:"flushTimes"`
	FlushCommand string `yaml:"flushCommand,omitempty" json:"flushCommand,omitempty"`
	Backup       bool   `yaml:"backup" json:"backup"`
}

// ProxyConfig configures the optional local MITM reverse proxy.
type ProxyConfig struct {
	Enabled          bool     `yaml:"enabled" json:"enabled"`
	Listen           string   `yaml:"listen" json:"listen"`
	HTTPListen       string   `yaml:"httpListen" json:"httpListen"`
	CADir            string   `yaml:"caDir,omitempty" json:"caDir,omitempty"`
	NSSUser          string   `yaml:"nssUser,omitempty" json:"nssUser,omitempty"`
	NSSDataHome      string   `yaml:"nssDataHome,omitempty" json:"nssDataHome,omitempty"`
	InsecureUpstream bool     `yaml:"insecureUpstream" json:"insecureUpstream"`
	SNIMode          string   `yaml:"sniMode" json:"sniMode"` // auto | real | random | empty
	AllowedDomains   []string `yaml:"allowedDomains,omitempty" json:"allowedDomains,omitempty"`
	AllowAll         bool     `yaml:"allowAll" json:"allowAll"`
	IdleTimeoutSec   int      `yaml:"idleTimeoutSec" json:"idleTimeoutSec"`
	MaxConnections   int      `yaml:"maxConnections" json:"maxConnections"`
}

// SchedulerConfig configures background refresh and health checking.
type SchedulerConfig struct {
	RefreshIntervalSec int  `yaml:"refreshIntervalSec" json:"refreshIntervalSec"`
	HealthCheckSec     int  `yaml:"healthCheckSec" json:"healthCheckSec"`
	RefreshOnStartup   bool `yaml:"refreshOnStartup" json:"refreshOnStartup"`
	AutoStart          bool `yaml:"autoStart" json:"autoStart"`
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

// Config is the complete top-level NetworkHelper-Core configuration.
type Config struct {
	Language         string           `yaml:"language" json:"language"`
	Modes            ModeConfig       `yaml:"modes" json:"modes"`
	Control          ControlConfig    `yaml:"control" json:"control"`
	Probe            ProbeConfig      `yaml:"probe" json:"probe"`
	Speed            SpeedConfig      `yaml:"speed" json:"speed"`
	Score            ScoreConfig      `yaml:"score" json:"score"`
	Hosts            HostsConfig      `yaml:"hosts" json:"hosts"`
	Proxy            ProxyConfig      `yaml:"proxy" json:"proxy"`
	Scheduler        SchedulerConfig  `yaml:"scheduler" json:"scheduler"`
	Resolvers        []ResolverConfig `yaml:"resolvers" json:"resolvers"`
	FallbackToSystem bool             `yaml:"fallbackToSystem" json:"fallbackToSystem"`
}

// ConfigResponse wraps Config with its optimistic concurrency version.
type ConfigResponse struct {
	Version int64  `json:"version"`
	Config  Config `json:"config"`
}

// ConfigPatchRequest applies partial or full updates to Core's configuration.
type ConfigPatchRequest struct {
	ExpectedVersion *int64    `json:"expectedVersion,omitempty"`
	Config          *Config   `json:"config,omitempty"`
	Language        *string   `json:"language,omitempty"`
	HostsOptimize   *bool     `json:"hostsOptimize,omitempty"`
	SNIGuard        *bool     `json:"sniGuard,omitempty"`
	HostsMode       *string   `json:"hostsMode,omitempty"`
	LoopbackIP      *string   `json:"loopbackIP,omitempty"`
	RefreshSec      *int      `json:"refreshIntervalSec,omitempty"`
	HealthSec       *int      `json:"healthCheckSec,omitempty"`
	RefreshStartup  *bool     `json:"refreshOnStartup,omitempty"`
	AutoStart       *bool     `json:"autoStart,omitempty"`
	ProxyEnabled    *bool     `json:"proxyEnabled,omitempty"`
	ProxyListen     *string   `json:"proxyListen,omitempty"`
	ProxyHTTPListen *string   `json:"proxyHttpListen,omitempty"`
	ProxySNIMode    *string   `json:"proxySniMode,omitempty"`
	ProxyAllowAll   *bool     `json:"proxyAllowAll,omitempty"`
	ProxyAllowed    *[]string `json:"proxyAllowedDomains,omitempty"`
	CFOptimize      *bool     `json:"cloudflareOptimize,omitempty"`
	CFCustomIPs     *[]string `json:"cloudflareCustomIPs,omitempty"`
	SpeedEnabled    *bool     `json:"speedEnabled,omitempty"`
	PreferFamily    *string   `json:"preferFamily,omitempty"`
}

// Rule defines an acceleration rule targeting one or more exact domains.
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
	Note            string   `yaml:"note,omitempty" json:"note,omitempty"`
	Builtin         bool     `yaml:"-" json:"builtin,omitempty"`
}

// RulePatch allows explicit partial updates including clearing optional fields.
type RulePatch struct {
	Name            *string   `json:"name,omitempty"`
	Group           *string   `json:"group,omitempty"`
	Enabled         *bool     `json:"enabled,omitempty"`
	Domains         *[]string `json:"domains,omitempty"`
	ResolveDomains  *[]string `json:"resolveDomains,omitempty"`
	StaticIPs       *[]string `json:"staticIPs,omitempty"`
	Port            *int      `json:"port,omitempty"`
	ProbeURL        *string   `json:"probeUrl,omitempty"`
	ForceCloudflare *bool     `json:"forceCloudflare,omitempty"`
	Note            *string   `json:"note,omitempty"`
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
	Content string `json:"content,omitempty"`
	URL     string `json:"url,omitempty"`
}

// RuleImportResponse summarizes imported rules.
type RuleImportResponse struct {
	Version  int64 `json:"version"`
	Imported int   `json:"imported"`
	Total    int   `json:"total"`
}

// HostsEntry represents one domain -> IP mapping managed by NetworkHelper.
type HostsEntry struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
	RuleID string `json:"ruleId,omitempty"`
}

// HostsStatus summarizes current managed hosts state.
type HostsStatus struct {
	Path       string       `json:"path"`
	Tag        string       `json:"tag"`
	Mode       string       `json:"mode"`
	LoopbackIP string       `json:"loopbackIP"`
	Writable   bool         `json:"writable"`
	WriteError string       `json:"writeError,omitempty"`
	HasBackup  bool         `json:"hasBackup"`
	Digest     string       `json:"digest"`
	EntryCount int          `json:"entryCount"`
	Entries    []HostsEntry `json:"entries"`
	LockHolder string       `json:"lockHolder,omitempty"`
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
	IP             string          `json:"ip"`
	Family         string          `json:"family"` // ipv4 | ipv6
	Source         string          `json:"source"` // dns | static | cloudflare
	TCPReachable   bool            `json:"tcpReachable"`
	TCPLatencyMs   float64         `json:"tcpLatencyMs"`
	JitterMs       float64         `json:"jitterMs"`
	ICMPLatencyMs  float64         `json:"icmpLatencyMs,omitempty"`
	TLSChecked     bool            `json:"tlsChecked"`
	TLSValid       bool            `json:"tlsValid"`
	TLSErrorKind   string          `json:"tlsErrorKind,omitempty"` // reset | timeout | cert | refused | other
	TLSError       string          `json:"tlsError,omitempty"`
	DomainTLSValid map[string]bool `json:"domainTlsValid,omitempty"`
	SpeedBytesSec  float64         `json:"speedBytesSec,omitempty"`
	Score          float64         `json:"score"`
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
	PlanID        string            `json:"planId"`
	CreatedAt     time.Time         `json:"createdAt"`
	ExpiresAt     time.Time         `json:"expiresAt"`
	Mode          string            `json:"mode"`
	Modes         ModeStatus        `json:"modes"`
	ConfigVersion int64             `json:"configVersion"`
	RulesVersion  int64             `json:"rulesVersion"`
	HostsDigest   string            `json:"hostsDigest"`
	Consumed      bool              `json:"consumed"`
	Entries       []HostsEntry      `json:"entries"`
	Changes       []HostsDiffEntry  `json:"changes"`
	Results       []RuleProbeResult `json:"results"`
	Summary       PlanSummary       `json:"summary"`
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
	Action         string            `json:"action"` // apply | restore
	Success        bool              `json:"success"`
	PartialSuccess bool              `json:"partialSuccess"`
	HostsCommitted bool              `json:"hostsCommitted"`
	EntryCount     int               `json:"entryCount"`
	Flush          FlushResult       `json:"flush"`
	StateUpdated   bool              `json:"stateUpdated"`
	StateError     string            `json:"stateError,omitempty"`
	PlanID         string            `json:"planId,omitempty"`
	Results        []RuleProbeResult `json:"results,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
	AppliedAt      time.Time         `json:"appliedAt"`
}

// HealthCheckItem reports per-(domain, ip, port) reachability & TLS status.
type HealthCheckItem struct {
	Domain       string  `json:"domain"`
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
	Running         bool      `json:"running"`
	Listen          string    `json:"listen"`
	HTTPListen      string    `json:"httpListen"`
	SNIMode         string    `json:"sniMode"`
	AllowAll        bool      `json:"allowAll"`
	AllowedCount    int       `json:"allowedCount"`
	RestartRequired bool      `json:"restartRequired"`
	StartedAt       time.Time `json:"startedAt,omitempty"`
	ActiveConns     int64     `json:"activeConns"`
	HTTPSRequests   int64     `json:"httpsRequests"`
	HTTPRequests    int64     `json:"httpRequests"`
	TunneledConns   int64     `json:"tunneledConns"`
	CertCacheSize   int       `json:"certCacheSize"`
	LastUpstreamIP  string    `json:"lastUpstreamIp,omitempty"`
	LastError       string    `json:"lastError,omitempty"`
}

// CAStatus is a strictly read-only inspection snapshot of local root CA & trust.
type CAStatus struct {
	CADir             string    `json:"caDir"`
	CertPath          string    `json:"certPath"`
	KeyPath           string    `json:"keyPath"`
	Exists            bool      `json:"exists"`
	Valid             bool      `json:"valid"`
	PermissionsSafe   bool      `json:"permissionsSafe"`
	FingerprintSHA256 string    `json:"fingerprintSha256,omitempty"`
	Subject           string    `json:"subject,omitempty"`
	NotBefore         time.Time `json:"notBefore,omitempty"`
	NotAfter          time.Time `json:"notAfter,omitempty"`
	SystemTrusted     bool      `json:"systemTrusted"`
	SystemUntrusted   bool      `json:"systemUntrusted,omitempty"`
	SystemTrustDetail string    `json:"systemTrustDetail,omitempty"`
	NSSTrusted        bool      `json:"nssTrusted"`
	NSSDetail         string    `json:"nssDetail,omitempty"`
	Error             string    `json:"error,omitempty"`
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
	LastRefreshAt      time.Time        `json:"lastRefreshAt,omitempty"`
	NextRefreshAt      time.Time        `json:"nextRefreshAt,omitempty"`
	LastHealthAt       time.Time        `json:"lastHealthAt,omitempty"`
	LastError          string           `json:"lastError,omitempty"`
	RecentEvents       []SchedulerEvent `json:"recentEvents,omitempty"`
}

// CloudflarePoolStatus describes the active Cloudflare anycast edge pool.
type CloudflarePoolStatus struct {
	Enabled   bool      `json:"enabled"`
	Source    string    `json:"source"`
	Origin    string    `json:"origin"` // remote | cache | builtin | custom-only
	PoolSize  int       `json:"poolSize"`
	CustomIPs []string  `json:"customIps,omitempty"`
	SampleIPs []string  `json:"sampleIps,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
	LastError string    `json:"lastError,omitempty"`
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
	CompletedAt time.Time `json:"completedAt,omitempty"`
	Error       *APIError `json:"error,omitempty"`
	Report      any       `json:"report,omitempty"`
}

// ProbeJobRequest starts an async probe or preview job.
type ProbeJobRequest struct {
	RequestID string   `json:"requestId,omitempty"`
	RuleIDs   []string `json:"ruleIds,omitempty"`
	Fresh     bool     `json:"fresh,omitempty"`
	WithSpeed bool     `json:"withSpeed,omitempty"`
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
	FromBackup bool `json:"fromBackup,omitempty"`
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

// Snapshot is the atomic full-state projection returned by GET /api/v1/snapshot.
type Snapshot struct {
	Info          CoreInfo             `json:"info"`
	Modes         ModeStatus           `json:"modes"`
	ConfigVersion int64                `json:"configVersion"`
	RulesVersion  int64                `json:"rulesVersion"`
	EventCursor   int64                `json:"eventCursor"`
	Config        Config               `json:"config"`
	Rules         []Rule               `json:"rules"`
	Groups        []RuleGroup          `json:"groups"`
	Hosts         HostsStatus          `json:"hosts"`
	Proxy         ProxyStatus          `json:"proxy"`
	CA            CAStatus             `json:"ca"`
	Redirect      RedirectStatus       `json:"redirect"`
	Scheduler     SchedulerStatus      `json:"scheduler"`
	Cloudflare    CloudflarePoolStatus `json:"cloudflare"`
	ActiveJob     *JobSnapshot         `json:"activeJob,omitempty"`
	LastJob       *JobSnapshot         `json:"lastJob,omitempty"`
	LastResults   []RuleProbeResult    `json:"lastResults,omitempty"`
	LastAppliedAt time.Time            `json:"lastAppliedAt,omitempty"`
}

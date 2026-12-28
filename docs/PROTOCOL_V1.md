# NetworkHelper Control API v1 Specification

**English** | [简体中文](i18n/zh-CN/PROTOCOL_V1.md) | [繁體中文](i18n/zh-TW/PROTOCOL_V1.md) | [日本語](i18n/ja-JP/PROTOCOL_V1.md)

Protocol Version: `1.0`  
Content-Type: `application/json; charset=utf-8` (Events: `text/event-stream`)  
Machine-readable schema: [api/openapi-v1.yaml](../api/openapi-v1.yaml)

## 1. Transports & Security

`NetworkHelper-Core` exposes the exact same HTTP/1.1 REST + SSE protocol over one or more local transports:

1. **Loopback HTTP** (`--control-listen 127.0.0.1:35566`)
   - Refuses non-loopback bind addresses (`0.0.0.0`, LAN IPs) by default.
   - Enforces loopback `Host` header (DNS-rebinding mitigation).
   - Enforces `Authorization: Bearer <secret>` (constant-time compare) on all routes except `/api/v1/healthz` (plus single-use 30s `?ticket=` on `/api/v1/events` and `/api/v1/logs/stream`).
   - Enforces `Sec-Fetch-Site` cross-site rejection, strict `Origin` matching (explicit `control.allowedOrigins` required when `control.allowExternal=true`), and `X-NH-Control: 1` on mutating browser requests.
2. **Unix Domain Socket** (`--control-ipc /run/networkhelper/core.sock` on Linux/macOS)
   - Socket directory created `0700`, socket `0600`.
   - Server and SDK clients (`pkg/api/v1`) both verify peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`) matching allowed UIDs (owner or root).
3. **Windows Named Pipe** (`--control-ipc \\.\pipe\networkhelper-core`)
   - Created with explicit SDDL DACL allowing only `SYSTEM`, `BUILTIN\Administrators`, and `OWNER RIGHTS (OW)`.
   - Created with `PIPE_REJECT_REMOTE_CLIENTS` to block SMB/network clients.
   - SDK clients (`pkg/api/v1`) verify pipe server Owner SID (`SY`, `BA`, or current user) immediately after `CreateFile` to mitigate local pipe squatting.

## 2. Error Envelope

All `4xx` / `5xx` responses return:

```json
{
  "error": {
    "code": "VERSION_CONFLICT",
    "message": "Config version mismatch: expected 4, actual 5",
    "details": { "expected": 4, "actual": 5 },
    "retryable": true
  }
}
```

### Standard Error Codes
- `UNAUTHORIZED` (401)
- `FORBIDDEN` (403)
- `NOT_FOUND` (404)
- `VALIDATION_FAILED` (400)
- `VERSION_CONFLICT` (409)
- `JOB_BUSY` (409)
- `PLAN_EXPIRED` (410)
- `PLAN_CONFLICT` (409)
- `PROXY_NOT_READY` (409)
- `PROXY_RESTART_REQUIRED` (409)
- `HOSTS_PERMISSION_DENIED` (403)
- `RATE_LIMITED` (429)
- `UNSUPPORTED_PLATFORM` (501)
- `INTERNAL_ERROR` (500)

## 3. Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/healthz` | Minimal liveness check (`{"status":"ok"}`) |
| `GET` | `/api/v1/info` | Core version, build metadata, protocol version, instance ID, capabilities, resolved paths |
| `GET` | `/api/v1/snapshot` | Full atomic operational snapshot (active operating modes `hostsOptimize`/`sniGuard`/`effectiveMode`, versions, config, rules, groups, subscriptions, hosts, proxy, dnsServer, CA, redirect, scheduler, ipAutoUpdate, speedTestSchedule, alerts, cloudflare, logging, active job, last results, event cursor) |
| `POST` | `/api/v1/events/ticket` | Issue a single-use 30-second SSE authentication ticket (`ticket`, `expiresAt`) |
| `GET` | `/api/v1/events` | SSE event stream (`?cursor=N` or `Last-Event-ID`, optional `?includeLogs=false` to omit `log.entry` events, Bearer header or single-use `?ticket=`). Emits `resync_required` if cursor fell behind ring buffer |
| `GET` | `/api/v1/logs/stream` | Dedicated log-only SSE stream (`?cursor=N` or `Last-Event-ID`, Bearer header or single-use `?ticket=`) isolated from the main control-plane `EventBus` |
| `GET` | `/api/v1/jobs` | List recent async jobs |
| `GET` | `/api/v1/jobs/{id}` | Get specific job snapshot and terminal report |
| `POST` | `/api/v1/jobs/probe` | Start probe job (`requestId`, `ruleIds`, `fresh`, `withSpeed`) |
| `POST` | `/api/v1/jobs/health` | Start health-check job (`requestId`) |
| `POST` | `/api/v1/jobs/resolvers` | Benchmark DNS resolvers (`requestId`, `domain`) |
| `POST` | `/api/v1/jobs/{id}/cancel` | Gracefully cancel a running job |
| `POST` | `/api/v1/apply/previews` | Start async preview job; terminal report includes single-use `planId` (5 min TTL) and exact hosts diff |
| `GET` | `/api/v1/apply/previews/{planId}` | Inspect stored preview plan |
| `POST` | `/api/v1/apply/previews/{planId}/commit` | Atomically commit preview plan inside OS hosts lock; verifies versions & hosts digest |
| `POST` | `/api/v1/hosts/apply` | Direct probe + apply job (CLI/automation/scheduler; pass `force=true` to bypass drastic-drop protection on large shrinkage) |
| `GET` | `/api/v1/hosts/raw` | Read raw system hosts file content, writability, size, and SHA-256 digest for manual editing |
| `PUT` | `/api/v1/hosts/raw` | Validate syntax and managed block markers, require `expectedDigest` for existing hosts files (`400 VALIDATION_FAILED` if missing/malformed, `409 VERSION_CONFLICT` on drift), optionally back up and flush DNS, and atomically write raw hosts (`action="manual"`) |
| `GET` | `/api/v1/hosts/backups` | List retained timestamped hosts backups plus immutable `hosts.initial.bak` baseline for point-in-time rollback |
| `GET` | `/api/v1/hosts/backups/{backupId}` | Read raw content and metadata of a specific retained hosts backup snapshot (`HostsBackupDocument`) |
| `POST` | `/api/v1/hosts/flush` | Immediately flush the OS DNS resolver cache (`FlushResult`) |
| `POST` | `/api/v1/hosts/restore` | Restore hosts (`fromBackup`, or `restoreInitial=true` for immutable `hosts.initial.bak`), flush DNS, update state |
| `POST` | `/api/v1/hosts/restore/{backupId}` | Restore a specific retained timestamped hosts backup by ID |
| `GET` | `/api/v1/rules` | List merged effective rules & groups |
| `POST` | `/api/v1/rules` | Upsert full custom/override rule |
| `PATCH` | `/api/v1/rules/{id}` | Pass `expectedVersion` to reject stale edits. Omitting `tlsCheck` keeps its current value. Send `tlsCheck: null` or `clearTlsCheck: true` to inherit. |
| `DELETE` | `/api/v1/rules/{id}` | Remove custom rule or tombstone built-in rule |
| `POST` | `/api/v1/rules/{id}/reset` | Remove sparse overlay/tombstone for a single built-in rule and restore its default definition |
| `POST` | `/api/v1/rules/reset-builtins` | Remove all built-in rule overlays and tombstones (preserving user-created and subscription rules) |
| `POST` | `/api/v1/rules/group-toggle` | Batch enable/disable all rules in a group (pass `group="*"` to toggle all rules atomically; writes sparse `{id, enabled}` overlays for unmodified built-ins and short-circuits on zero changes) |
| `POST` | `/api/v1/rules/selection` | Save the nonempty `enabledRuleIds` selection in one transaction with `expectedVersion`. Unknown IDs are rejected. Group names are case sensitive. |
| `POST` | `/api/v1/rules/restore` | Restore local custom `rules` in one transaction with `expectedVersion`. Protected IDs, duplicate IDs and empty batches are rejected. A stale version returns `409 VERSION_CONFLICT`. One write per batch, up to 5 MiB per request, 512 KiB per rule and 16,384 rules in the overlay. |
| `POST` | `/api/v1/rules/import` | Auto-detect and import CloudPack YAML/JSON, Clash/Mihomo (`payload:`, `DOMAIN,`, `DOMAIN-SUFFIX,`, `+.domain`), Hosts files, Geosite lists (`domain:`, `full:`), or plain domain lists (raw payload or URL; strict node & 8 MiB expanded-scalar DoS budgets, optional `expectedSha256`/`ed25519PublicKey`/`signature`, merges optional `cloudflareCustomIPs`/`cdnCustomIPs`/`ipFeeds`, strips forged `subscriptionId`, protects built-ins unless `allowOverwrite=true`) |
| `GET` | `/api/v1/rules/export` | Export active effective rules as YAML |
| `GET` | `/api/v1/config` | Get effective config and current `configVersion` |
| `PATCH` | `/api/v1/config` | Transactional config update with optimistic `expectedVersion`, including `hostsOptimize`/`sniGuard` mode toggles, `outboundInterface` (physical NIC binding), `resolvers`/`fallbackToSystem`, `probe`/`speed`/`score`/`hosts` (including `dualStackLoopback`) patches, `preferFamily` (`dual`/`ipv4`/`ipv6`/`ipv4_only`/`ipv6_only`), `proxySniMode` (`auto`/`ech`/`real`/`random`/`empty`/`fragment`/`passthrough`), `proxyForwardListen` (loopback-only HTTP CONNECT + SOCKS5), `proxyExtraPorts` (up to 8 extra loopback HTTPS ports), `proxyBlockQuic`, `proxyIdleTimeoutSec`/`proxyMaxConnections`/`proxyResponseHeaderTimeoutSec`, `dnsServer` (including `autoConfigureSystemDns`, `allowPrivateForward`, `privateDomains`), `cdnCustomIPs`/`cloudflareCustomIPs` (8 built-in + custom provider slugs), `cdnSources`, `speedTestSchedule`, `alerts` (`webhook`/`telegram`/`gotify`/`bark`), `logging`, and live `control.allowedOrigins` enforcement |
| `GET` | `/api/v1/proxy/status` | Proxy runtime status, forward proxy & QUIC-drop counters, aggregate `bytesIn`/`bytesOut`, `httpListenError`, `forwardListenError`, and `restartRequired` flag |
| `GET` | `/api/v1/proxy/stats` | Query bounded per-domain live proxy traffic telemetry (`?limit=`, requests, errors, `caTrustErrors`, bytes, avg latency, SNI hits, last seen) plus proxy totals |
| `DELETE` | `/api/v1/proxy/stats` | Reset in-memory per-domain proxy traffic stats (`{"cleared": true}`, audited) |
| `GET` | `/api/v1/proxy/upstreams` | Inspect active `domain -> upstream IP[]` routing map used by the local reverse & forward proxy |
| `GET` | `/api/v1/proxy/sni-cache` | Inspect non-expired cached upstream SNI strategy decisions and expiry timestamps |
| `POST` | `/api/v1/proxy/start` | Start local MITM reverse proxy |
| `POST` | `/api/v1/proxy/stop` | Stop proxy and restore loopback hosts mappings if active (returns `400 VALIDATION_FAILED` while `modes.sniGuard` is enabled) |
| `POST` | `/api/v1/proxy/restart` | Stop and restart proxy applying staged config |
| `GET` | `/api/v1/ca/status` | Read-only CA certificate & trust store inspection (short TTL cached, never creates files) |
| `GET` | `/api/v1/ca/cert` | Download the local Root CA public certificate in PEM format (`application/x-pem-file`) |
| `GET` | `/api/v1/ca/bundle` | Download the combined public OS root + local Root CA bundle PEM (`application/x-pem-file`) |
| `GET` | `/api/v1/ca/firefox-policy` | Return a ready-to-use Firefox Enterprise `policies.json` snippet (`ImportEnterpriseRoots: true` + local CA certificate path) and OS installation path |
| `POST` | `/api/v1/ca/firefox-policy/apply` | Atomically merge and install the local Root CA into Firefox Enterprise `policies.json` (preserving unrelated policies, rejecting symlinks, emitting `ca.updated`) |
| `POST` | `/api/v1/ca/firefox-policy/remove` | Safely remove NetworkHelper's entry from Firefox Enterprise `policies.json` (preserving unrelated policies, emitting `ca.updated`) |
| `POST` | `/api/v1/ca/init` | Explicitly generate local root CA keypair if absent |
| `POST` | `/api/v1/ca/install` | Initialize (if absent) and install CA into OS + Chromium NSS trust stores |
| `POST` | `/api/v1/ca/remove` | Remove CA from OS + Chromium NSS trust stores |
| `POST` | `/api/v1/ca/rotate` | Generate a fresh Root CA keypair, hot-reload into the running proxy (or set `restartRequired` on fallback), and optionally reinstall OS + NSS trust (`{"reinstallTrust": true}`) |
| `GET` | `/api/v1/dns/resolve` | Resolve a single domain through Core's DNS cascade (`?domain=<host>&fresh=true`) |
| `POST` | `/api/v1/dns/cache/clear` | Purge cached positive and negative DNS entries |
| `POST` | `/api/v1/dns/system/apply` | Apply OS system DNS to the loopback local DNS forwarder (requires `localdns` on loopback port `53`; saves atomic `sysdns_backup.json` first and emits `dns.updated`) |
| `POST` | `/api/v1/dns/system/restore` | Restore original OS system DNS from `sysdns_backup.json` (emitting `dns.updated`) |
| `GET` | `/api/v1/redirect/status` | Inspect loopback 443 redirection state |
| `POST` | `/api/v1/redirect/install` | Install idempotent loopback redirection (Linux `iptables` / `ip6tables` / `nftables`) and emit `redirect.updated` SSE event |
| `POST` | `/api/v1/redirect/remove` | Remove loopback redirection (`iptables` / `ip6tables` / `nftables`) and emit `redirect.updated` SSE event |
| `GET` | `/api/v1/scheduler/status` | Inspect dual-cycle scheduler status and recent events |
| `POST` | `/api/v1/scheduler/start` | Start scheduler (optional runtime overrides) |
| `POST` | `/api/v1/scheduler/stop` | Stop scheduler |
| `GET` | `/api/v1/cloudflare/status` | Inspect multi-provider CDN (`providers`: 8 built-ins `cloudflare`, `fastly`, `cloudfront`, `akamai`, `gcore`, `bunny`, `google-gfe`, `azure-frontdoor` plus configured custom provider slugs) and Cloudflare edge IP pool metadata & sample IPs |
| `POST` | `/api/v1/cloudflare/refresh` | Force-refresh all public CDN edge IP pools (or a specific built-in/configured `?provider=<id>`) and emit `cloudflare.updated` SSE event |
| `GET` | `/api/v1/subscriptions` | List configured remote cloud subscription sources |
| `POST` | `/api/v1/subscriptions` | Create or update a cloud subscription acceleration source |
| `PATCH` | `/api/v1/subscriptions/{id}` | Partially update a subscription (URL, interval, autoApply, groupPrefix, enabled) |
| `DELETE` | `/api/v1/subscriptions/{id}` | Delete a subscription (`?removeRules=false` to keep its imported rules) |
| `POST` | `/api/v1/subscriptions/{id}/preview` | Dry-run fetch and SHA-256/Ed25519 verification of a cloud subscription |
| `POST` | `/api/v1/subscriptions/{id}/sync` | Pull cloud configuration from a subscription URL (HTTPS-only, ETag + SHA-256 + optional Ed25519) and optionally apply locally (pass `?async=true` to return `202 JobSnapshot`) |
| `POST` | `/api/v1/subscriptions/sync-all` | Pull all enabled subscriptions sequentially, coalescing auto-apply into at most one trailing apply (pass `?async=true` to return `202 JobSnapshot`) |
| `GET` | `/api/v1/ip-update/status` | Inspect scheduled IP-list auto-update status, interval, attempts per interval, spacing, and recent events |
| `POST` | `/api/v1/ip-update/start` | Start scheduled IP-list auto-update background loop |
| `POST` | `/api/v1/ip-update/stop` | Stop scheduled IP-list auto-update background loop |
| `POST` | `/api/v1/ip-update/run` | Execute an immediate IP-list refresh and configured probe/apply attempt (pass `?async=true` to return `202 JobSnapshot`) |
| `GET` | `/api/v1/speed-test/status` | Inspect scheduled speed test status, interval, `applyOnSuccess`, `lastAvgKBps`/`lastMaxKBps`, and recent events |
| `POST` | `/api/v1/speed-test/start` | Start periodic scheduled speed test background loop |
| `POST` | `/api/v1/speed-test/stop` | Stop periodic scheduled speed test background loop |
| `POST` | `/api/v1/speed-test/run` | Start a speed test (`202`). Optional `ruleIds` restrict the scope of `applyOnSuccess`. Retrying a remembered `requestId` with the same parameters returns the original job. Changes yield `409 PLAN_CONFLICT`. A busy worker can return `409 JOB_BUSY`. |
| `GET` | `/api/v1/locales` | Return configured/active BCP-47 locale and supported locales (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`) |
| `GET` | `/api/v1/network/interfaces` | Enumerate non-loopback host network interfaces (`name`, `index`, `ipv4`, `ipv6`, `up`, `virtual`) and active `outboundInterface` binding |
| `GET` | `/api/v1/doctor` | Execute read-only system diagnostics including VPN/TUN/Clash conflict detection (`vpn-conflict`; honors `?lang=` and `Accept-Language`) |
| `POST` | `/api/v1/diagnostics/domain` | Run end-to-end single-domain diagnostics (5s DNS cascade with cached-upstream fallback, DNS `HTTPS`(65) ECH inspection `echSupported`, TCP check, and 6-strategy SNI probe including native TLS 1.3 `ech`) |
| `GET` | `/api/v1/diagnostics/history` | Query persisted 200-point probe/apply/speedtest/health history ring (`?limit=`) |
| `POST` | `/api/v1/alerts/test` | Send a live SSRF-guarded test notification to the configured headless alert provider (`webhook`, `telegram`, `gotify`, `bark`) |
| `GET` | `/api/v1/logs` | Query structured log ring buffer (`?level=&minLevel=&component=&q=&limit=&sinceSeq=`, limit up to 2000) |
| `DELETE` | `/api/v1/logs` | Clear the in-memory structured log ring buffer (`{"cleared": true}`, audited) |
| `GET` | `/api/v1/logs/download` | Download the active or rotated daemon log file (`?file=core.log` or `core.log.1..20`, `text/plain`, bounded to 16 MiB) |
| `POST` | `/api/v1/state/reset` | Back up and reset persisted `state.json` and clear in-memory cached probe/upstream state |
| `GET` | `/api/v1/audit` | Query structured privileged operational audit log (`?limit=`) |
| `GET` | `/api/v1/support-bundle` | Export secret-redacted, URL-scrubbed diagnostic support bundle |
| `GET` | `/api/v1/metrics` | Export Prometheus / OpenMetrics text exposition telemetry |
| `POST` | `/api/v1/shutdown` | Initiate graceful daemon shutdown |

## 4. SSE Event Envelope

`rules.updated` events always emit the normalized `RulesResponse` payload (`{version, rules, groups}`) across rule upserts, patches, deletes, resets, effective group toggles, and pack imports. `rule.probed` emits an individual `RuleProbeResult` as each rule completes probing. `config.updated` emits `ConfigResponse`. `ca.updated` emits `CAStatus`. `subscription.synced` emits `SubscriptionSyncResult`. `ip_update.started`, `ip_update.stopped`, and `ip_update.event` emit `IPAutoUpdateStatus`. `cloudflare.updated` emits `CloudflarePoolStatus` on explicit refreshes and scheduled pool/feed updates. `speedtest.event` emits `SpeedTestScheduleStatus` when scheduled speed testing starts, stops, completes, or errors. `hosts.applied` emits `ApplyOutcome` for managed applies and manual raw hosts writes (`action="manual"`). `proxy.started` and `proxy.stopped` emit `ProxyStatus` (including when a running proxy stops during a failed restart). `redirect.updated` emits `RedirectStatus` when OS loopback redirection is installed or removed. `log.entry` emits `LogEntry` (omitted when `?includeLogs=false` on `/api/v1/events`, or delivered over `/api/v1/logs/stream`; `debug` entries shed first above 75% subscriber queue depth). `logs.cleared` emits `{"cleared": true}`. `job.started`, `job.progress`, `job.canceling`, `job.completed`, `job.failed`, and `job.canceled` events emit the full `JobSnapshot` object as `payload`. Optional `time.Time` fields use `omitzero` so unset timestamps are omitted rather than serialized as year `0001`.

```json
{
  "instanceId": "nhc-9f2a1b4c",
  "generation": 1,
  "seq": 42,
  "type": "job.progress",
  "jobId": "job-0007",
  "timestamp": "2026-11-24T04:40:00Z",
  "payload": {
    "jobId": "job-0007",
    "kind": "probe",
    "source": "api",
    "status": "running",
    "seq": 13,
    "phase": "probe",
    "done": 12,
    "total": 42,
    "message": "Steam Store (ok)",
    "startedAt": "2026-11-24T04:39:55Z",
    "updatedAt": "2026-11-24T04:40:00Z"
  }
}
```

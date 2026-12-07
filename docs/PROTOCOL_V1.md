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
   - Enforces `Authorization: Bearer <secret>` (constant-time compare) on all routes except `/api/v1/healthz` (plus single-use 30s `?ticket=` on `/api/v1/events`).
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
| `GET` | `/api/v1/snapshot` | Full atomic operational snapshot (active operating modes `hostsOptimize`/`sniGuard`/`effectiveMode`, versions, config, rules, groups, subscriptions, hosts, proxy, CA, redirect, scheduler, ipAutoUpdate, speedTestSchedule, cloudflare, logging, active job, last results, event cursor) |
| `POST` | `/api/v1/events/ticket` | Issue a single-use 30-second SSE authentication ticket (`ticket`, `expiresAt`) |
| `GET` | `/api/v1/events` | SSE event stream (`?cursor=N` or `Last-Event-ID`, Bearer header or single-use `?ticket=`). Emits `resync_required` if cursor fell behind ring buffer |
| `GET` | `/api/v1/jobs` | List recent async jobs |
| `GET` | `/api/v1/jobs/{id}` | Get specific job snapshot and terminal report |
| `POST` | `/api/v1/jobs/probe` | Start probe job (`requestId`, `ruleIds`, `fresh`, `withSpeed`) |
| `POST` | `/api/v1/jobs/health` | Start health-check job (`requestId`) |
| `POST` | `/api/v1/jobs/resolvers` | Benchmark DNS resolvers (`requestId`, `domain`) |
| `POST` | `/api/v1/jobs/{id}/cancel` | Gracefully cancel a running job |
| `POST` | `/api/v1/apply/previews` | Start async preview job; terminal report includes single-use `planId` (5 min TTL) and exact hosts diff |
| `GET` | `/api/v1/apply/previews/{planId}` | Inspect stored preview plan |
| `POST` | `/api/v1/apply/previews/{planId}/commit` | Atomically commit preview plan inside OS hosts lock; verifies versions & hosts digest |
| `POST` | `/api/v1/hosts/apply` | Direct probe + apply job (CLI/automation/scheduler) |
| `GET` | `/api/v1/hosts/raw` | Read raw system hosts file content, writability, size, and SHA-256 digest for manual editing |
| `PUT` | `/api/v1/hosts/raw` | Validate syntax and managed block markers, require `expectedDigest` for existing hosts files (`400 VALIDATION_FAILED` if missing/malformed, `409 VERSION_CONFLICT` on drift), optionally back up and flush DNS, and atomically write raw hosts (`action="manual"`) |
| `GET` | `/api/v1/hosts/backups` | List retained timestamped hosts backups plus immutable `hosts.initial.bak` baseline for point-in-time rollback |
| `POST` | `/api/v1/hosts/restore` | Restore hosts (`fromBackup`), flush DNS, update state |
| `POST` | `/api/v1/hosts/restore/{backupId}` | Restore a specific retained timestamped hosts backup by ID |
| `GET` | `/api/v1/rules` | List merged effective rules & groups |
| `POST` | `/api/v1/rules` | Upsert full custom/override rule |
| `PATCH` | `/api/v1/rules/{id}` | Partially patch a rule (explicit nulls/empties supported) |
| `DELETE` | `/api/v1/rules/{id}` | Remove custom rule or tombstone built-in rule |
| `POST` | `/api/v1/rules/group-toggle` | Batch enable/disable all rules in a group (pass `group="*"` to toggle all rules atomically; writes sparse `{id, enabled}` overlays for unmodified built-ins and short-circuits on zero changes) |
| `POST` | `/api/v1/rules/import` | Import YAML/JSON rule pack (raw payload or URL; strict node & 8 MiB expanded-scalar DoS budgets, optional `expectedSha256`/`ed25519PublicKey`/`signature`, strips forged `subscriptionId`, protects built-ins unless `allowOverwrite=true`) |
| `GET` | `/api/v1/rules/export` | Export active effective rules as YAML |
| `GET` | `/api/v1/config` | Get effective config and current `configVersion` |
| `PATCH` | `/api/v1/config` | Transactional config update with optimistic `expectedVersion`, including `hostsOptimize`/`sniGuard` mode toggles, `cdnCustomIPs`/`cloudflareCustomIPs` IP validation, `cdnSources` SSRF-validated provider feed overrides, `speedTestSchedule` partial updates, live `logging` (`logLevel`/`logFileEnabled`/`logMaxFileMB`/`logMaxBackups`) reconfiguration, and live `control.allowedOrigins` enforcement |
| `GET` | `/api/v1/proxy/status` | Proxy runtime status, stats, and `restartRequired` flag |
| `POST` | `/api/v1/proxy/start` | Start local MITM reverse proxy |
| `POST` | `/api/v1/proxy/stop` | Stop proxy and restore loopback hosts mappings if active (returns `400 VALIDATION_FAILED` while `modes.sniGuard` is enabled) |
| `POST` | `/api/v1/proxy/restart` | Stop and restart proxy applying staged config |
| `GET` | `/api/v1/ca/status` | Read-only CA certificate & trust store inspection (never creates files) |
| `POST` | `/api/v1/ca/init` | Explicitly generate local root CA keypair if absent |
| `POST` | `/api/v1/ca/install` | Initialize (if absent) and install CA into OS + Chromium NSS trust stores |
| `POST` | `/api/v1/ca/remove` | Remove CA from OS + Chromium NSS trust stores |
| `POST` | `/api/v1/ca/rotate` | Generate a fresh Root CA keypair and optionally reinstall OS + NSS trust (`{"reinstallTrust": true}`) |
| `GET` | `/api/v1/redirect/status` | Inspect loopback 443 redirection state |
| `POST` | `/api/v1/redirect/install` | Install idempotent loopback redirection (Linux `iptables` / `ip6tables` / `nftables`) and emit `redirect.updated` SSE event |
| `POST` | `/api/v1/redirect/remove` | Remove loopback redirection (`iptables` / `ip6tables` / `nftables`) and emit `redirect.updated` SSE event |
| `GET` | `/api/v1/scheduler/status` | Inspect dual-cycle scheduler status and recent events |
| `POST` | `/api/v1/scheduler/start` | Start scheduler (optional runtime overrides) |
| `POST` | `/api/v1/scheduler/stop` | Stop scheduler |
| `GET` | `/api/v1/cloudflare/status` | Inspect multi-provider CDN (`providers`: `cloudflare`, `fastly`, `cloudfront`, `akamai`, `gcore`, `bunny`, with per-provider `source`, `origin`, `updatedAt`, `lastError`) and Cloudflare edge IP pool metadata & sample IPs |
| `POST` | `/api/v1/cloudflare/refresh` | Force-refresh all public CDN edge IP pools (or a specific `?provider=<id>`) and emit `cloudflare.updated` SSE event |
| `GET` | `/api/v1/subscriptions` | List configured remote cloud subscription sources |
| `POST` | `/api/v1/subscriptions` | Create or update a cloud subscription acceleration source |
| `PATCH` | `/api/v1/subscriptions/{id}` | Partially update a subscription (URL, interval, autoApply, groupPrefix, enabled) |
| `DELETE` | `/api/v1/subscriptions/{id}` | Delete a subscription (`?removeRules=false` to keep its imported rules) |
| `POST` | `/api/v1/subscriptions/{id}/preview` | Dry-run fetch and SHA-256/Ed25519 verification of a cloud subscription |
| `POST` | `/api/v1/subscriptions/{id}/sync` | Pull cloud configuration from a subscription URL (HTTPS-only, ETag + SHA-256 + optional Ed25519) and optionally apply locally |
| `POST` | `/api/v1/subscriptions/sync-all` | Pull all enabled subscriptions |
| `GET` | `/api/v1/ip-update/status` | Inspect scheduled IP-list auto-update status, interval, attempts per interval, spacing, and recent events |
| `POST` | `/api/v1/ip-update/start` | Start scheduled IP-list auto-update background loop |
| `POST` | `/api/v1/ip-update/stop` | Stop scheduled IP-list auto-update background loop |
| `POST` | `/api/v1/ip-update/run` | Execute an immediate IP-list refresh and configured probe/apply attempt |
| `GET` | `/api/v1/speed-test/status` | Inspect scheduled speed test status, interval, `applyOnSuccess`, `lastAvgKBps`/`lastMaxKBps`, and recent events |
| `POST` | `/api/v1/speed-test/start` | Start periodic scheduled speed test background loop |
| `POST` | `/api/v1/speed-test/stop` | Stop periodic scheduled speed test background loop |
| `POST` | `/api/v1/speed-test/run` | Start an immediate async speed-test job (`202 JobSnapshot`, `409 JOB_BUSY` if another job is active) |
| `GET` | `/api/v1/locales` | Return configured/active BCP-47 locale and supported locales (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`) |
| `GET` | `/api/v1/doctor` | Execute read-only system diagnostics (honors `?lang=` and `Accept-Language`) |
| `GET` | `/api/v1/logs` | Query structured log ring buffer (`?level=&minLevel=&component=&q=&limit=&sinceSeq=`, limit up to 2000) |
| `DELETE` | `/api/v1/logs` | Clear the in-memory structured log ring buffer (`{"cleared": true}`, audited) |
| `GET` | `/api/v1/audit` | Query structured privileged operational audit log (`?limit=`) |
| `GET` | `/api/v1/support-bundle` | Export secret-redacted, URL-scrubbed diagnostic support bundle |
| `GET` | `/api/v1/metrics` | Export Prometheus / OpenMetrics text exposition telemetry |
| `POST` | `/api/v1/shutdown` | Initiate graceful daemon shutdown |

## 4. SSE Event Envelope

`rules.updated` events always emit the normalized `RulesResponse` payload (`{version, rules, groups}`) across rule upserts, patches, deletes, effective group toggles, and pack imports. `cloudflare.updated` emits `CloudflarePoolStatus` on explicit refreshes and scheduled pool updates. `speedtest.event` emits `SpeedTestScheduleStatus` when scheduled speed testing starts, stops, completes, or errors. `hosts.applied` emits `ApplyOutcome` for managed applies and manual raw hosts writes (`action="manual"`). `proxy.started` and `proxy.stopped` emit `ProxyStatus` (including when a running proxy stops during a failed restart). `redirect.updated` emits `RedirectStatus` when OS loopback redirection is installed or removed. `job.started`, `job.progress`, `job.canceling`, `job.completed`, `job.failed`, and `job.canceled` events emit the full `JobSnapshot` object as `payload`. Optional `time.Time` fields use `omitzero` so unset timestamps are omitted rather than serialized as year `0001`.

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

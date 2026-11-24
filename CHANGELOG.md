# Changelog

All notable changes to `NetworkHelper-Core` follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [1.2.0] - 2026-11-25

### Security
- Hardened local reverse proxy against HTTP request smuggling (`proxyUpgrade` now validates upstream HTTP responses and bridges only on `101 Switching Protocols` with `Upgrade: websocket` + `Connection: upgrade`; leading CRLF and HTTP/2 `PRI` prefaces rejected on HTTPS connections; multi-token `Connection: close` parsing; `idleConn` preserves shorter explicit deadlines + 15s header read budget).
- Hardened SNI/allowlist/leaf-certificate generation with strict RFC 1035 concrete hostname validation (`netguard.IsValidDNSName`), rejecting wildcards, single-label names, and malformed hostnames even when `allowAll=true`.
- Enforced HTTPS-only transport on remote subscriptions, rule-pack URLs, Cloudflare IP pool feeds, custom IP feeds, and `speed.probeUrl`, and unconditionally blocked `https:// -> http://` redirect downgrades in `netguard`.
- Hardened RFC 1035 DNS wire parser (255-octet decoded name cap, 128-label cap, `maxQDCount=16`, backward-only pointers) and response question verification (`QDCOUNT==1`, matching QNAME/QTYPE/ClassIN).
- Hardened Control Plane security: added `Sec-Fetch-Site: cross-site` enforcement, disabled `Host`-reflected CORS auto-allow when `allowExternal=true`, added configurable `control.allowedOrigins`, enforced 15s JSON body read deadlines, strictly validated integer query parameters (`limit`, `sinceSeq`, `cursor`), scrubbed URL userinfo/query tokens from `support-bundle`, and audited all proxy/scheduler/IP-update/Cloudflare/CA/shutdown mutations.
- Hardened platform IPC and trust stores: Windows Named Pipe overlapped I/O now preserves completed byte counts on cancel/timeout, pre-creates replacement instances before closing transient accept errors, and guards pre-epoch deadlines; Unix IPC verifies `0700` directory mode and live sockets before unlinking; Windows/Linux/macOS CA trust checks verify real system/NSS trust and propagate store errors cleanly; `hosts` backups and `CanWrite` reject symlinks and bound backup reads; `RunHealthCheck` rejects non-public IPs.

### Added
- Added `POST /api/v1/ca/rotate` endpoint, OpenAPI contract definition, and Go SDK `CARotate`, `DoctorWithLang`, and `LocalesWithLang` methods.
- Added full 4-locale i18n coverage (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`) for all `doctor` checks including `proxy-tls`, `control-bind`, `ca-expiry`, passive proxy status, and `audit-log` write-error diagnostics.
- Added `networkhelper_proxy_http_requests_total` and `networkhelper_audit_write_errors_total` OpenMetrics counters and `control.secretConfigured` runtime status reporting.

### Fixed
- Encapsulated reverse-proxy per-run state in `proxyGeneration` and serialized daemon proxy lifecycle operations to eliminate `WaitGroup` reuse panics and semaphore leaks across rapid restarts.
- Fixed subset `ruleIds` preview/apply to preserve active hosts entries and `optimizedUpstreams` for unselected rules; cleared `optimizedUpstreams` on hosts restore; ensured `StopProxy`/`Close` restore active loopback hosts entries even after a mode change.
- Fixed concurrent `SubscriptionManager.Delete` vs `SyncOne` races, `IPUpdater` attempt overlap, `config.Hosts.Mode` `"ip"`/`"direct"` patch parity, and `atomic_windows.go` read-only attribute restoration on failed rename.

## [1.1.0] - 2026-11-24

### Security
- Fixed Windows Named Pipe overlapped I/O stack use-after-free on cancellation/deadline and enforced anonymous SQOS impersonation flags plus listener first-instance ownership.
- Hardened `netguard` SSRF defenses across IPv6 (`2000::/3` allowlist blocking NAT64, Teredo, 6to4, SIIT, and scoped zones), IPv4 reserved/CGNAT blocks, DoH/DoT/UDP resolver URLs, and outbound HTTP transports (`Proxy: nil`).
- Replaced Windows PowerShell/`certutil` CA trust operations with native Win32 CryptoAPI (`crypt32.dll`), hardened Linux NSS fingerprint verification and macOS CA deletion, and enforced OS system directory resolution via `GetSystemDirectory`.
- Hardened atomic private file persistence (Windows protected DACL verification, Unix owner UID & bind-mount handling, lock file reparse-point checks) and prevented cloud subscriptions from hijacking built-in or foreign rule IDs.
- Hardened reverse proxy against CONNECT tunneling, SNI/Host mismatch, IP-literal MITM, response hop-by-hop smuggling, and upstream dial cancellation deadlocks; hardened Control API headers, Host validation, SSE subscriber limits, and external-bind secret fail-closed enforcement.
- Converted CLI `doctor` to a strictly passive, read-only diagnostic command that never mutates files, directories, hosts, or listeners.

### Changed
- Completed Control API v1 Go SDK (`pkg/api/v1`) and OpenAPI 3.1 contract parity (`api/openapi-v1.yaml`), including hot-reloaded proxy allowlists, canonical job fingerprints, panic-safe job execution, IPv6 CIDR sampling, IPv6 ICMP ping, atomic Linux `nft -f -` redirect install, and race-free scheduler/updater lifecycles.

## [1.0.0-alpha.1] - 2026-11-24

### Added
- Headless cross-platform Go daemon for Linux, Windows, and macOS (`CGO_ENABLED=0`).
- Composable operating modes: **Hosts Optimize** (fastest-IP hosts optimization), **SNI Guard** (anti-SNI blocking only via local loopback TLS proxy), and **Combined** (fastest-IP upstream optimization with anti-SNI blocking).
- Versioned Control API v1 (`pkg/api/v1`) over Loopback HTTP+SSE, Unix Domain Socket, and Windows Named Pipe with peer authentication.
- Pure-Go RFC 1035 DNS wire codec and tiered DoH/DoT/UDP/System resolver with singleflight coalescing, TTL caching, and early-exit quorum.
- Multi-round concurrent TCP/ICMP/TLS/HTTP throughput prober with SNI-blocking classifier, SNI-evasion verification, rescue expansion, Cloudflare edge optimizer, and weighted dual-stack scorer.
- Transactional hosts file manager with OS file locking, atomic replacement, backup/restore, and multi-OS DNS cache flushing.
- Fail-closed local TLS reverse proxy with adaptive SNI evasion (`auto`/`real`/`random`/`empty`), LRU leaf cert cache, HTTP/2 upstream pooling, strict header budgets, and cross-platform CA/OS/NSS trust management.
- Preview-then-Commit single-use apply plan engine, idempotent async job orchestrator, dual-cycle scheduler, ring-buffered event bus, and read-only diagnostics (`doctor`).
- Subscription-based cloud acceleration sources (`subscriptions.yaml` + `/api/v1/subscriptions*`) with periodic HTTP(S) pulling, ETag/SHA-256 deduplication, atomic per-subscription rule reconciliation, and automatic local apply.
- Configurable scheduled IP-list auto-update engine (`ipAutoUpdate` + `/api/v1/ip-update*`) distributing `attemptsPerInterval` refresh/probe attempts across `intervalSec` with custom IP/CIDR feed URLs and retry backoff.
- Multi-locale internationalization (`internal/i18n` with embedded `en-US`, `zh-CN`, `zh-TW`, `ja-JP` catalogs), `/api/v1/locales`, `Accept-Language` / `?lang=` localized `doctor` reports, and validated BCP-47 `config.language`.

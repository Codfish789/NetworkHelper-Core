# Changelog

All notable changes to `NetworkHelper-Core` follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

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

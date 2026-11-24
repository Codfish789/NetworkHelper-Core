# Changelog

All notable changes to `NetworkHelper-Core` follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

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

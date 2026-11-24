# NetworkHelper-Core

> Cross-platform headless network optimization and anti-SNI daemon written in Go.

`NetworkHelper-Core` is a standalone, headless Go daemon implementing multi-source DNS resolution, multi-round concurrent network probing, SNI-blocking diagnosis & rescue, Cloudflare edge optimization, transactional hosts management, fail-closed local TLS reverse proxying, dual-cycle scheduling, and read-only system diagnostics.

It exposes a versioned **Control API v1** over Loopback HTTP+SSE, Unix Domain Sockets (Linux/macOS), and Windows Named Pipes for independent frontends (`NetworkHelper-Desktop`, `NetworkHelper-TUI`, and automation tooling).

## Operating Modes

Two composable modes can be enabled individually or together via `modes.hostsOptimize` and `modes.sniGuard`:

| Hosts Optimize | SNI Guard | Effective Mode | Behavior |
|---|---|---|---|
| **ON** | **OFF** | `hosts_optimize` | Benchmarks candidates and writes the fastest verified IP directly into the managed hosts block. No local proxy or Root CA required. |
| **OFF** | **ON** | `sni_guard` | Performs anti-SNI blocking only through the local loopback TLS reverse proxy (decoy/empty upstream SNI with real-hostname certificate verification). Skips latency probing and IP acceleration. |
| **ON** | **ON** | `combined` | Performs both fastest-IP optimization and anti-SNI blocking: probes and ranks fastest upstream edge IPs using SNI-evasion TLS verification, then routes local proxy upstreams through those optimized IPs with anti-SNI protection. |

## Highlights

- **Zero-CGO Cross-Platform (`CGO_ENABLED=0`)**: Single static binary across Linux, Windows, and macOS (`amd64` & `arm64`).
- **Multi-Transport Control Plane (`v1`)**: Identical JSON + SSE API over Loopback HTTP (Bearer auth + Host/Origin guards), Unix Domain Socket (`0600` + peer UID verification), and Windows Named Pipe (SDDL DACL + remote client rejection).
- **Tiered DNS Cascade**: RFC 8484 DoH + RFC 7858 DoT (encrypted tier with early-exit quorum) -> Public UDP -> System fallback, powered by a pure-Go RFC 1035 wire codec with singleflight deduplication and TTL caching.
- **Transactional Hosts & Safe Rollback**: OS-locked (`flock`/`LockFileEx`), atomic file replacement preserving platform metadata, marker-block scoping (`#networkhelper-start` / `#networkhelper-end`), Preview-then-Commit single-use plans (5m TTL), backups, and multi-OS DNS cache flushing.
- **Fail-Closed Local TLS Proxy**: Loopback-only HTTPS/HTTP reverse proxy with default domain allowlist (raw TCP tunnel passthrough for non-matching SNI), adaptive SNI evasion (`auto`/`real`/`random`/`empty`) with real-domain certificate validation, upstream HTTP/2 connection pooling, HTTP 431 header budgets, LRU leaf cert cache, and OS/NSS root CA trust management.
- **Cloud Subscription Sources**: Periodically pull remote YAML/JSON acceleration rule packs and edge IP pools over HTTP(S) with ETag + SHA-256 change detection, atomic per-subscription rule reconciliation, and optional automatic local apply.
- **Scheduled IP-List Auto-Update**: Configurable time window (`intervalSec`) and number of scheduled refresh/probe attempts within each interval (`attemptsPerInterval`), custom IP/CIDR feed URLs, retry backoff, and optional automatic local apply.
- **Internationalization (i18n)**: Built-in BCP-47 localization (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`, plus `auto`) for CLI output, `/api/v1/locales`, and `Accept-Language` / `?lang=` localized diagnostics.

## Quick Start

```bash
go build -o bin/networkhelper-core ./cmd/networkhelper-core
./bin/networkhelper-core serve --data-dir ./data --control-listen 127.0.0.1:35566
./bin/networkhelper-core doctor --data-dir ./data
./bin/networkhelper-core config-check --data-dir ./data
```

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Control API v1 Specification](docs/PROTOCOL_V1.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

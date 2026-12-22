# NetworkHelper-Core

**English** | [简体中文](docs/i18n/zh-CN/README.md) | [繁體中文](docs/i18n/zh-TW/README.md) | [日本語](docs/i18n/ja-JP/README.md)

Cross-platform headless network optimization and anti-SNI daemon written in pure Go.

## Overview

`NetworkHelper-Core` is a standalone, headless Go daemon (`CGO_ENABLED=0`) that performs multi-source DNS resolution, multi-round concurrent network probing, multi-provider CDN edge IP optimization, transactional hosts management, fail-closed local TLS reverse proxying, scheduled automation, and read-only system diagnostics.

It exposes a versioned **Control API v1** over Loopback HTTP+SSE, Unix Domain Sockets (Linux/macOS), and Windows Named Pipes for independent frontends and automation tooling.

## Working Principles

### Operating Modes

Two composable modes can be enabled individually or together via `modes.hostsOptimize` and `modes.sniGuard`:

| Hosts Optimize | SNI Guard | Effective Mode | Behavior |
|---|---|---|---|
| **ON** | **OFF** | `hosts_optimize` | Resolves and benchmarks candidate IPs, writing the fastest verified IP directly into the managed hosts block. No local proxy or Root CA required. |
| **OFF** | **ON** | `sni_guard` | Performs anti-SNI blocking only through the local loopback TLS reverse proxy (decoy/empty upstream SNI with real-hostname certificate verification). Skips latency probing and IP acceleration. |
| **ON** | **ON** | `combined` | Probes and ranks fastest upstream edge IPs using SNI-evasion TLS verification, then routes local proxy upstreams through those optimized IPs with anti-SNI protection. |

### Resolution & Probing Pipeline

1. **Tiered Encrypted DNS Cascade**: Resolves candidate A/AAAA records using a pure-Go RFC 1035 wire codec across an encrypted primary tier (RFC 8484 DoH and RFC 7858 DoT with early-exit quorum), falling back to public UDP and optionally the system resolver, with singleflight deduplication and TTL caching.
2. **Multi-Provider CDN Edge IP Pools**: Detects and expands edge IP candidates across 6 CDN providers (`Cloudflare`, `Fastly`, `AWS CloudFront`, `Akamai`, `Gcore`, `Bunny CDN`) using built-in ranges, HTTPS live public feed ingestion with disk caching, and user-supplied custom IP overrides.
3. **Multi-Round Concurrent Probing**: Evaluates candidates concurrently using TCP connect, optional ICMP, TLS-SNI certificate/handshake verification, and optional HTTPS download throughput benchmarks. Detects synthetic local TUN TCP handshakes (where a local TUN interface terminates TCP before reaching the remote edge) and ranks candidates by real remote TLS handshake RTT instead of synthetic local TCP latency.

### Transactional Hosts & Local Anti-SNI Proxy

- **Transactional Hosts Management**: Serializes updates with OS file locks (`flock` / `LockFileEx`) and atomic file replacement, scoped strictly between `#networkhelper-start` and `#networkhelper-end` markers. Interactive applies follow a Preview-then-Commit workflow with single-use plans bound to config version, rules version, and hosts digest, alongside an immutable baseline backup, timestamped point-in-time backups, and multi-OS DNS cache flushing.
- **Fail-Closed Loopback TLS Reverse Proxy**: Binds loopback interfaces only and routes allowlisted domains through upstream SNI evasion (`auto` / `real` / `random` / `empty` / `fragment`) while strictly validating upstream TLS certificates against the real target hostname. Non-matching SNI connections pass through as raw TCP tunnels without TLS termination. Supports on-demand Root CA generation, rotation, and OS / Chromium NSS trust store installation.

### Control Plane & Automation

- **Multi-Transport Control API v1**: Serves the same HTTP/1.1 JSON + SSE protocol over:
  - **Loopback HTTP+SSE**: Constant-time Bearer token authentication, single-use 30-second SSE tickets, loopback `Host` enforcement, and `Origin` / `Sec-Fetch-Site` checks.
  - **Unix Domain Sockets (Linux/macOS)**: `0700` parent directory, `0600` socket permissions, and `SO_PEERCRED` / `LOCAL_PEERCRED` peer UID verification.
  - **Windows Named Pipes**: Explicit SDDL DACL (`SYSTEM`, `BUILTIN\Administrators`, `OWNER RIGHTS (OW)`), remote client rejection, and server Owner SID verification by clients.
- **Subscriptions, Scheduling & Observability**: Supports HTTPS-only cloud rule/IP subscriptions with ETag, SHA-256, and optional Ed25519 signature verification; scheduled IP-list auto-updates and periodic throughput speed tests; and structured secret-scrubbed logging (ring buffer, rotated private log file, audit log, redacted support bundle, and Prometheus metrics).

## Usage

### CLI Commands

```bash
# Run the Control API daemon (default subcommand if omitted)
networkhelper-core serve --data-dir ./data --mode user --control-listen 127.0.0.1:35566

# Run with an IPC socket or Windows Named Pipe
networkhelper-core serve --data-dir ./data --control-ipc /run/networkhelper/core.sock
networkhelper-core serve --data-dir ./data --control-ipc '\\.\pipe\networkhelper-core'

# Run read-only system diagnostics (plain text or JSON)
networkhelper-core doctor --data-dir ./data --lang en-US
networkhelper-core doctor --data-dir ./data --json

# Validate config.yaml without starting the daemon
networkhelper-core config-check --data-dir ./data --lang en-US

# Print version and build metadata
networkhelper-core version
```

Key flags:

- `--data-dir`: Runtime data directory (defaults to `NETWORKHELPER_DATA_DIR` or the OS user config directory).
- `--mode`: Runtime mode for `serve`: `user` (default) or `service`.
- `--control-listen`: Control HTTP bind address (for example `127.0.0.1:35566`, or `off` when using IPC only).
- `--control-ipc`: Unix Domain Socket path (Linux/macOS) or Named Pipe path (Windows).
- `--lang`: Output language for `doctor` and `config-check` (`auto`, `en-US`, `zh-CN`, `zh-TW`, `ja-JP`).

### Privileges & Runtime Data Files

- **Privileges**: `doctor` and `config-check` are strictly read-only and never require elevated privileges. Modifying the system hosts file, installing/removing OS Root CA trust, binding privileged port `443`, or managing Linux loopback redirection requires administrator, root, or system service privileges.
- **Runtime Data Files** (stored under `--data-dir` with private permissions/ACLs):
  - `config.yaml`: Persistent daemon configuration.
  - `rules.yaml`: Custom rules and sparse built-in rule overrides.
  - `state.json`: Persisted runtime state and last probe/apply metadata.
  - `core-endpoint.json`: Ephemeral connection discovery descriptor written while `serve` is running and removed on graceful exit.
  - `logs/core.log`: Size-rotated structured daemon log file.

## Building from Source

### Prerequisites

- **Go 1.27+** (pure Go, `CGO_ENABLED=0`, no C toolchain required).

### Linux / macOS

```bash
make build   # Build static binary to bin/networkhelper-core
make check   # Run go vet and full test suite
make dist    # Cross-compile linux/windows/darwin (amd64 & arm64) into dist/
```

### Windows (PowerShell)

```powershell
.\build.ps1 -Target build   # Build static binary to bin/networkhelper-core.exe
.\build.ps1 -Target check   # Run go vet and full test suite
.\build.ps1 -Target dist    # Cross-compile linux/windows/darwin (amd64 & arm64) into dist/
```

## Documentation & License

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Control API v1 Specification](docs/PROTOCOL_V1.md)
- [OpenAPI v1 Schema](api/openapi-v1.yaml)
- [Security Policy](SECURITY.md)
- Licensed under the **MIT + NO CLAUDE License** (`MITNC-1.0` / `LicenseRef-MITNC-1.0`). See [LICENSE](LICENSE).

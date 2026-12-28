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

1. **Tiered Encrypted DNS Cascade**: Resolves candidate A/AAAA records using a pure-Go RFC 1035 wire codec across an encrypted primary tier (RFC 8484 DoH and RFC 7858 DoT with early-exit quorum), falling back to public UDP and optionally the system resolver, with singleflight deduplication, TTL caching, ECH (`HTTPS` Type 65 SvcParam key 5) caching, and cache hit/miss telemetry. An opt-in loopback DNS forwarder (`dnsServer.listen`) supports RFC 7766 TCP connection reuse, resolves exact and `*.example.com` wildcard rules, suppresses `HTTPS`/`SVCB` QUIC upgrade advertisements for accelerated domains, forwards private/LAN domains (`privateDomains` / `allowPrivateForward`) loop-free without weakening public SSRF guards, and optionally auto-configures OS system DNS (`autoConfigureSystemDns` on loopback port `53`) with crash-safe rollback via `sysdns_backup.json`.
2. **Multi-Provider & Custom CDN Edge IP Pools**: Detects and expands edge IP candidates across 8 built-in CDN providers (`cloudflare`, `fastly`, `cloudfront`, `akamai`, `gcore`, `bunny`, `google-gfe`, `azure-frontdoor`) plus user-defined custom CDN provider IDs (`^[a-z0-9][a-z0-9-]{1,31}$`) configured in `probe.cdnCustomIPs` (public IPs/CIDRs) and `probe.cdnSources` (HTTPS feeds).
3. **Multi-Round Concurrent Probing, Outbound NIC Binding & Flexible Rules**: Evaluates candidates concurrently using TCP connect, optional ICMP, TLS-SNI certificate/handshake verification, and optional HTTPS download throughput benchmarks (with multi-domain fallback across up to 3 domains per rule). Optional `outboundInterface` binding (`GET /api/v1/network/interfaces`, using `SO_BINDTODEVICE` on Linux, `IP_BOUND_IF` on macOS, and `IP_UNICAST_IF` on Windows) pins Core's outbound DNS/probing/proxy traffic to a physical adapter to coexist cleanly with VPN/TUN tools. Rules support fine-grained per-rule overrides (`mode`, `sniMode`, `customSni`, `preferFamily`, `tlsCheck`, `cdnProvider`, `excludeDomains`) and flexible matching across exact domains, `*.example.com` prefix wildcards, mid-label globs (`cdn-*.example.com`), and linear-time RE2 regexes (`re:...`). Detects synthetic local TUN TCP handshakes and ranks candidates by real remote TLS handshake RTT instead of synthetic local TCP latency.

### Transactional Hosts & Local Anti-SNI Proxy (Strictly Loopback-Only)

- **Transactional Hosts Management**: Serializes updates with OS file locks (`flock` / `LockFileEx`) and atomic file replacement, scoped strictly between `#networkhelper-start` and `#networkhelper-end` markers. Supports optional dual-stack loopback emission (`hosts.dualStackLoopback: true` emits both `loopbackIP` and `::1` alongside best-effort `[::1]` proxy listeners). Interactive applies follow a Preview-then-Commit workflow with single-use plans bound to config version, rules version, and hosts digest, alongside an immutable baseline backup, timestamped point-in-time backups, and multi-OS DNS cache flushing.
- **Fail-Closed Loopback TLS Reverse Proxy & Forward Proxy**:
  - **Reverse Proxy (`proxy.listen`, `proxy.httpListen`, `proxy.extraPorts`)**: Binds loopback interfaces only (up to 8 additional loopback HTTPS ports via `extraPorts`) and routes allowlisted domains through upstream SNI evasion (`auto` / `ech` / `real` / `random` / `empty` / `fragment` / `passthrough`) while strictly validating upstream TLS certificates against the real target hostname. `ech` performs native TLS 1.3 Encrypted Client Hello (RFC 9460) using DNS `HTTPS`(65) ECHConfigLists with automatic `RetryConfigList` retry and clean `auto` fallback; `fragment` splits TLS ClientHello records across the SNI hostname; and `passthrough` provides zero-MITM ClientHello SNI fragmentation without requiring a local Root CA. Full HTTP/2 response trailer forwarding preserves gRPC `grpc-status` / `grpc-message` trailers.
  - **Local QUIC Blocking (`proxy.blockQuic`)**: Optionally binds a loopback UDP socket on the HTTPS port to drop local QUIC packets so browsers fall back promptly to TCP/443.
  - **Loopback Forward Proxy (`proxy.forwardListen`)**: Opt-in dual-protocol loopback listener automatically handling both HTTP `CONNECT` / absolute-URI requests and SOCKS5 (`CONNECT` IPv4/Domain/IPv6) with strict allowlist + SSRF checks, Core's optimized upstream IP table, and zero-MITM ClientHello SNI fragmentation on HTTPS ports.
  - **CA Trust Management**: Supports on-demand Root CA generation, rotation, OS / Chromium NSS trust store installation (with automatic Windows `CurrentUser\Root` fallback when non-elevated), combined public OS+local CA bundle export (`GET /api/v1/ca/bundle`, `<data-dir>/ca/ca-bundle.pem`), and Firefox Enterprise policy generation plus one-click symlink-safe apply/remove (`GET /api/v1/ca/firefox-policy`, `POST /api/v1/ca/firefox-policy/apply`, `POST /api/v1/ca/firefox-policy/remove`).

### Control Plane, Diagnostics, Telemetry & Automation

- **Multi-Transport Control API v1**: Serves the same HTTP/1.1 JSON + SSE protocol over:
  - **Loopback HTTP+SSE**: Constant-time Bearer token authentication, single-use 30-second SSE tickets, loopback `Host` enforcement, and `Origin` / `Sec-Fetch-Site` checks.
  - **Unix Domain Sockets (Linux/macOS)**: `0700` parent directory, `0600` socket permissions, and `SO_PEERCRED` / `LOCAL_PEERCRED` peer UID verification.
  - **Windows Named Pipes**: Explicit SDDL DACL (`SYSTEM`, `BUILTIN\Administrators`, `OWNER RIGHTS (OW)`), remote client rejection, and server Owner SID verification by clients.
- **Diagnostics, Live Telemetry & History**:
  - **Single-Domain Diagnostics (`POST /api/v1/diagnostics/domain`)**: End-to-end DNS (5s timeout with cached-upstream fallback), DNS `HTTPS`(65) ECH inspection (`echSupported`), TCP reachability, and concurrent 5-strategy SNI probing (`real`, `random`, `empty`, `fragment`, `passthrough`).
  - **Live Proxy Traffic Stats (`GET` / `DELETE /api/v1/proxy/stats`)**: Bounded per-domain request/error/CA-trust-error/byte/latency/SNI counters plus proxy-wide totals.
  - **Persisted Probe History (`GET /api/v1/diagnostics/history`)**: Bounded 200-point ring of probe, apply, speedtest, and health summaries persisted in `state.json`.
  - **Doctor & Prometheus Metrics**: Read-only `doctor` includes VPN/TUN/Clash/proxy-env conflict detection (`vpn-conflict`), and `GET /api/v1/metrics` exports full OpenMetrics counters for proxy bytes, forward connections, QUIC drops, SNI strategy hits, DNS cache hits/misses, and local DNS suppression.
- **Multi-Format Imports, Subscriptions, Headless Alerts & Schema Migration**:
  - **Rule Imports (`POST /api/v1/rules/import`)**: Auto-detects YAML/JSON CloudPacks, Clash/Mihomo (`payload:`, `DOMAIN,`, `DOMAIN-SUFFIX,`, `+.domain`), Hosts files, Geosite lists (`domain:`, `full:`), and plain domain lists.
  - **Headless Webhook / Push Alerts (`alerts`, `POST /api/v1/alerts/test`)**: Cooldown-debounced, SSRF-guarded async alerts (`webhook`, `telegram`, `gotify`, `bark`) for `health_fail`, `ip_update_fail`, `subscription_fail`, and `ca_expiring` (<30 days).
  - **Subscriptions, Scheduling & Config Migration**: HTTPS-only cloud subscriptions with ETag, SHA-256, and optional Ed25519 signature verification; scheduled IP-list auto-updates and periodic throughput speed tests; automatic `config.yaml` schema migration (`schemaVersion: 2`); and structured secret-scrubbed logging.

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

### Rules, routing, and retries

- Read `rulesVersion` from `GET /api/v1/snapshot`. Include it as `expectedVersion` when patching a rule. Omitted fields stay unchanged. Use `clearTlsCheck: true` or `tlsCheck: null` to inherit the global TLS setting. A stale version returns HTTP 409.
- Apply a preset with `POST /api/v1/rules/selection`. Send `expectedVersion` and a nonempty `enabledRuleIds` array. The entire selection is validated before one atomic save. Group names are case-sensitive. The `*` selector is reserved for an explicit all-groups action.
- Restore custom rules with `POST /api/v1/rules/restore`. Send `expectedVersion` and a nonempty `rules` array. The batch consumes one write and either succeeds in full or leaves the rules unchanged. Protected rules cannot be overwritten.
- `hosts.entryCount` counts static hosts entries. `hosts.dynamicEntryCount` counts active dynamic patterns. Restoring mappings clears both and leaves listeners and schedules running. For a speed-test retry, keep the same `requestId` and parameters. An explicit subset limits write-back to those rules.
- `outboundInterface` accepts up to 64 UTF-8 bytes. Bound probes skip ICMP scoring. The system resolver and private DNS forwarding keep their platform routes. RE2 expressions accept up to 128 UTF-8 bytes after `re:`. Put each expression on its own line in text imports.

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

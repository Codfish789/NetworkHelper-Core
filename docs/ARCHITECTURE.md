# NetworkHelper-Core Architecture

**English** | [简体中文](i18n/zh-CN/ARCHITECTURE.md) | [繁體中文](i18n/zh-TW/ARCHITECTURE.md) | [日本語](i18n/ja-JP/ARCHITECTURE.md)

`NetworkHelper-Core` is the headless core daemon of NetworkHelper. It owns all networking, probing, DNS resolution, hosts transaction management, local TLS reverse proxying, CA/trust management, scheduling, and state persistence, while exposing a strict versioned Control Plane API (`v1`) to decoupled clients (`NetworkHelper-Desktop`, `NetworkHelper-TUI`, and automation scripts).

## Operating Modes

- **Hosts Optimize (`hosts_optimize`)**: Probes candidates and writes the fastest verified IP directly into the managed hosts block.
- **SNI Guard (`sni_guard`)**: Performs anti-SNI blocking only via the local loopback TLS proxy without latency probing or upstream IP optimization.
- **Combined (`combined`)**: Runs latency optimization with SNI-evasion TLS verification to populate ranked upstream edge IPs, then serves traffic through the local anti-SNI proxy over those fastest IPs.

## Layered Dependency Graph (Strictly Acyclic)

```
cmd/networkhelper-core        Composition root & headless daemon flags
        │
        ▼
internal/control              HTTP/1.1 + SSE Control API v1 over Loopback/UDS/NamedPipe
        │
        ▼
internal/runtime              Daemon facade, Job orchestrator, Preview planner,
        │                     Pipeline, Scheduler, EventBus, LogRing, Doctor
        ├──► internal/dns/{wire,resolver,localdns,sysdns} RFC 1035/HTTPS(65) ECH codec + DoH/DoT/UDP cascade + loopback DNS (TCP reuse, private passthrough) + OS system DNS auto-switch/rollback
        ├──► internal/netprobe              TCP/ICMP/TLS/SNI/Throughput/Scorer/8+ Multi-CDN pools
        ├──► internal/hosts                 Managed marker blocks (dual-stack loopback), backups, multi-OS DNS flush
        ├──► internal/proxy                 Loopback MITM/passthrough/HTTP CONNECT+SOCKS5 proxy, extraPorts, QUIC drop, traffic stats, CA rotation, OS/NSS/Firefox trust
        ├──► internal/redirect              Linux loopback port redirection (nftables/iptables)
        ├──► internal/catalog               Embedded declarative builtin.yaml + patch/multi-format import/subscription store
        ├──► internal/audit                 Private JSONL privileged operational audit logger
        ├──► internal/redact                Recursive secret & credential scrubber for logs/audit/bundles
        ├──► internal/i18n                  Embedded BCP-47 localization catalogs
        ├──► internal/netguard              Outbound HTTPS-only SSRF guard, OS physical NIC binding (SO_BINDTODEVICE/IP_BOUND_IF/IP_UNICAST_IF) & RFC 1035/glob/RE2 domain matcher
        └──► internal/config                YAML config, schema v2 migration, validation, hot-reload snapshots
                │
                ▼
        internal/storage/{lock,atomic,state}  OS file locks, atomic writes, versioned state
        internal/platform                     Cross-platform IPC, subprocess hiding, instance lock
        pkg/api/v1                            Shared versioned API DTOs, errors, Go Client SDK
```

## Key Design Invariants

1. **Zero UI Dependencies**: No GUI, tray, TUI, browser launcher, or web frontend assets exist anywhere in this repository.
2. **Safety Gates Before Side Effects**:
   - Loopback hosts mode requires an active, up-to-date proxy listener.
   - SNI-blocked rules never pollute the hosts file with broken IPs.
   - Preview plans bind `configVersion`, `rulesVersion`, and `hostsDigest` and are validated inside the OS hosts file lock before writing.
3. **Pure-Go Cross-Platform Compilation**: `CGO_ENABLED=0` builds cleanly across `linux`, `windows`, and `darwin` (`amd64` / `arm64`).
4. **Concurrency & Resource Budgets**:
   - Global semaphore bounds probe concurrency.
   - Singleflight deduplicates concurrent DNS lookups.
   - Proxy enforces `maxConnections`, idle timeouts, strict HTTP/1.x header budgets, HTTP/2 trailer forwarding, bounded 512-entry LRU leaf cert cache, and bounded 512-domain traffic stats ring.
   - Ring-buffered event bus, 200-point persisted diagnostic history ring, async cooldown-debounced headless alerts, and logs never block workers on slow consumers.

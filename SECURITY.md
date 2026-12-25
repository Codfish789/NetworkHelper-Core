# Security Policy

**English** | [简体中文](docs/i18n/zh-CN/SECURITY.md) | [繁體中文](docs/i18n/zh-TW/SECURITY.md) | [日本語](docs/i18n/ja-JP/SECURITY.md)

## Architectural Security Boundaries

`NetworkHelper-Core` operates with strict defense-in-depth invariants:

1. **Loopback-Only Data & Control Plane**:
   - The Control HTTP/SSE listener binds loopback interfaces (`127.0.0.1`, `::1`, `localhost`) by default, enforces loopback `Host` headers, validates `Origin` and `Sec-Fetch-Site` Fetch Metadata, requires constant-time Bearer token authentication (or single-use 30s SSE tickets), and refuses unauthenticated external bindings. When `control.allowExternal=true` is explicitly enabled, CORS requires explicit `control.allowedOrigins`.
   - Unix Domain Sockets enforce private directory permissions (`0700`), `0600` socket permissions, live-socket checks prior to unlink, and `SO_PEERCRED` / `LOCAL_PEERCRED` peer UID verification.
   - Windows Named Pipes enforce explicit SDDL DACLs (`SYSTEM`, `Administrators`, and `OWNER RIGHTS (OW)`), `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and anonymous client SQOS flags.
2. **Fail-Closed Loopback Reverse/Forward Proxy & Outbound SSRF Defenses**:
   - The optional local reverse proxy (`proxy.listen`, `proxy.httpListen`, `proxy.extraPorts`), local QUIC blocker (`proxy.blockQuic`), dual-protocol HTTP `CONNECT`/SOCKS5 forward proxy (`proxy.forwardListen`), and loopback DNS forwarder (`dnsServer.listen`) strictly bind loopback addresses, validate concrete RFC 1035 SNI hostnames (rejecting IP literals and wildcards even under `allowAll=true`), enforce strict HTTP/1.x header/read budgets, preserve HTTP/2 trailers, validate upstream `101 Switching Protocols` on WebSocket upgrades, and support zero-MITM `passthrough` ClientHello SNI fragmentation as well as raw pass-through tunneling for non-allowlisted traffic.
   - All remote fetches (cloud subscriptions, rule-pack imports, CDN edge IP feeds, custom IP feeds, headless webhook/push alerts, and speed probes) enforce HTTPS-only URLs, block `https:// -> http://` redirect downgrades, redact secret tokens from API snapshots and logs, and validate every resolved dial IP against `netguard.IsRoutablePublicIP`.
3. **Private Key & Filesystem Integrity**:
   - Root CA private keys are never generated on read-only status calls and can be rotated via `POST /api/v1/ca/rotate`.
   - Transactional file writes (`config.yaml`, `rules.yaml`, `subscriptions.yaml`, `state.json`, `audit.jsonl`, `control.secret`) reject symlinks/reparse points, serialize cross-process access via OS locks (`flock` / `LockFileEx`), and enforce private file ACLs/modes.
4. **No Untrusted Deserialization / DoS**:
   - Rule packs enforce strict payload size (4 MiB), rule count (4096), YAML nesting depth (32), and node expansion (100,000) caps.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on this repository. Include reproduction steps, OS/architecture, and affected version. Do not disclose vulnerabilities publicly prior to remediation.

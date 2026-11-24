# Security Policy

## Architectural Security Boundaries

`NetworkHelper-Core` operates with strict defense-in-depth invariants:

1. **Loopback-Only Data & Control Plane**:
   - The Control HTTP/SSE listener only binds loopback interfaces (`127.0.0.1`, `::1`, `localhost`) and validates `Host`, `Origin`, and `Referer` headers alongside constant-time Bearer token authentication.
   - Unix Domain Sockets use private directory permissions (`0700`), `0600` socket permissions, and `SO_PEERCRED` / `LOCAL_PEERCRED` peer UID verification.
   - Windows Named Pipes enforce explicit SDDL DACLs (`SYSTEM`, `Administrators`, and owning user SID) and `PIPE_REJECT_REMOTE_CLIENTS`.
2. **Fail-Closed MITM Reverse Proxy**:
   - The optional local reverse proxy strictly binds loopback addresses, refuses non-loopback configs, and enforces a fail-closed SNI domain allowlist (defaulting to enabled rule domains; non-matching traffic is tunneled raw without TLS termination or leaf cert issuance).
   - Strict HTTP/1.x request header budgets prevent memory exhaustion (8 KiB request line, 64 KiB single header line, 1 MiB header block, 256 header lines -> HTTP 431).
   - Bounded LRU leaf certificate cache (512 entries) and active connection limits (`maxConnections`).
3. **Private Key & Filesystem Integrity**:
   - Root CA private keys are never generated on read-only status calls.
   - Transactional file writes reject symlinks/reparse points, serialize cross-process access via OS locks (`flock` / `LockFileEx`), and preserve platform file permissions and ACLs.
4. **No Untrusted Deserialization / DoS**:
   - Rule packs enforce strict payload size (4 MiB), rule count (4096), YAML nesting depth (32), and node expansion (100,000) caps.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on this repository. Include reproduction steps, OS/architecture, and affected version. Do not disclose vulnerabilities publicly prior to remediation.

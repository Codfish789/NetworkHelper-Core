# Contributing to NetworkHelper-Core

## Engineering Standards

- **Zero UI Coupling**: `NetworkHelper-Core` is a strictly headless daemon. Never import GUI, TUI, tray, browser-launcher, or HTML template packages into this repository.
- **Strict Layering**: Maintain an acyclic package dependency graph (`cmd` -> `internal/control` -> `internal/runtime` -> domain packages -> `internal/storage` & `internal/platform`).
- **Contract-First API**: Any change to Control API v1 must update `pkg/api/v1`, `docs/PROTOCOL_V1.md`, and maintain backward compatibility within major version `1.x`.
- **Cross-Platform Purity**: Keep `CGO_ENABLED=0` compatibility across `linux`, `windows`, and `darwin` (`amd64` and `arm64`). Isolate OS-specific APIs in build-tagged files (`_windows.go`, `_linux.go`, `_darwin.go`, `_unix.go`).
- **Conventional Commits**: Format commit messages as `feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `ci:`, or `chore:`.

## Local Verification

```bash
go fmt ./...
go vet ./...
go test -race -count=1 ./...
```

package buildinfo

const (
	// ProtocolVersion is the Control Plane API version served by NetworkHelper-Core.
	ProtocolVersion = "1.0"
	// MinCompatibleClientVersion is the oldest API minor version supported.
	MinCompatibleClientVersion = "1.0"
)

var (
	// Version is injected at build time via -ldflags.
	Version = "1.0.0-alpha.1"
	// Commit is the short Git commit SHA injected at build time.
	Commit = "dev"
	// BuildDate is the UTC ISO-8601 build timestamp injected at build time.
	BuildDate = "unknown"
)

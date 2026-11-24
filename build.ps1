param(
    [ValidateSet("build", "test", "race", "vet", "fmt", "check", "dist", "clean")]
    [string]$Target = "build",
    [string]$Version = "1.2.0"
)

$ErrorActionPreference = "Stop"
$Commit = (git rev-parse --short HEAD 2>$null)
if (-not $Commit) { $Commit = "dev" }
$Date = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$LdFlags = "-s -w -X github.com/Codfish789/NetworkHelper-Core/internal/buildinfo.Version=$Version -X github.com/Codfish789/NetworkHelper-Core/internal/buildinfo.Commit=$Commit -X github.com/Codfish789/NetworkHelper-Core/internal/buildinfo.BuildDate=$Date"

switch ($Target) {
    "build" {
        New-Item -ItemType Directory -Force -Path "bin" | Out-Null
        $env:CGO_ENABLED = "0"
        go build -trimpath -ldflags $LdFlags -o "bin/networkhelper-core.exe" ./cmd/networkhelper-core
    }
    "fmt" {
        gofmt -s -w .
    }
    "vet" {
        go vet ./...
    }
    "test" {
        go test -count=1 ./...
    }
    "race" {
        go test -race -count=1 ./...
    }
    "check" {
        go vet ./...
        go test -count=1 ./...
    }
    "dist" {
        if (Test-Path "dist") { Remove-Item -Recurse -Force "dist" }
        New-Item -ItemType Directory -Force -Path "dist" | Out-Null
        $matrix = @(
            @{ OS = "linux";   ARCH = "amd64"; EXT = "" },
            @{ OS = "linux";   ARCH = "arm64"; EXT = "" },
            @{ OS = "windows"; ARCH = "amd64"; EXT = ".exe" },
            @{ OS = "windows"; ARCH = "arm64"; EXT = ".exe" },
            @{ OS = "darwin";  ARCH = "amd64"; EXT = "" },
            @{ OS = "darwin";  ARCH = "arm64"; EXT = "" }
        )
        $origCGO = $env:CGO_ENABLED
        $origOS = $env:GOOS
        $origArch = $env:GOARCH
        try {
            foreach ($m in $matrix) {
                $env:CGO_ENABLED = "0"
                $env:GOOS = $m.OS
                $env:GOARCH = $m.ARCH
                $out = "dist/networkhelper-core-$($m.OS)-$($m.ARCH)$($m.EXT)"
                Write-Host "Building $out..."
                go build -trimpath -ldflags $LdFlags -o $out ./cmd/networkhelper-core
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            }
        } finally {
            if ($null -eq $origCGO) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $origCGO }
            if ($null -eq $origOS) { Remove-Item Env:GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $origOS }
            if ($null -eq $origArch) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $origArch }
        }
    }
    "clean" {
        Remove-Item -Force -ErrorAction SilentlyContinue "bin/networkhelper-core.exe", "bin/networkhelper-core"
        if (Test-Path "dist") { Remove-Item -Recurse -Force "dist" }
    }
}

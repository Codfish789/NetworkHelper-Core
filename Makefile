VERSION ?= 1.4.3
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS  = -s -w -X github.com/Codfish789/NetworkHelper-Core/internal/buildinfo.Version=$(VERSION) -X github.com/Codfish789/NetworkHelper-Core/internal/buildinfo.Commit=$(COMMIT) -X github.com/Codfish789/NetworkHelper-Core/internal/buildinfo.BuildDate=$(DATE)

.PHONY: build test race vet fmt check dist clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/networkhelper-core ./cmd/networkhelper-core

fmt:
	gofmt -s -w .

vet:
	go vet ./...

test:
	go test -count=1 ./...

race:
	go test -race -count=1 ./...

check: vet test

dist:
	@rm -rf dist && mkdir -p dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/networkhelper-core-linux-amd64 ./cmd/networkhelper-core
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/networkhelper-core-linux-arm64 ./cmd/networkhelper-core
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/networkhelper-core-windows-amd64.exe ./cmd/networkhelper-core
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/networkhelper-core-windows-arm64.exe ./cmd/networkhelper-core
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/networkhelper-core-darwin-amd64 ./cmd/networkhelper-core
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/networkhelper-core-darwin-arm64 ./cmd/networkhelper-core

clean:
	rm -rf bin/networkhelper-core bin/networkhelper-core.exe dist/

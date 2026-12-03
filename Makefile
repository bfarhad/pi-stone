GO      ?= go
VERSION := $(shell cat VERSION)
COMMIT  ?= $(shell git describe --always --dirty 2>/dev/null || echo unknown)
BIN     ?= bin
LDFLAGS := -s -w -X main.commit=$(COMMIT)
BUILD   := CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)"

.PHONY: build test vet fmt cross docker e2e clean

build:
	mkdir -p $(BIN)
	$(BUILD) -o $(BIN)/ ./cmd/pi-stone ./cmd/pi-stone-agent ./cmd/pi-stonectl

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal

# Release artifacts carry the version in the file name: pi-stone-agent-0.3.0-linux-amd64. The server dist dir
# (installer) uses unversioned names, see deploy/Dockerfile.
cross:
	mkdir -p $(BIN)
	GOOS=windows GOARCH=amd64 $(BUILD) -o $(BIN)/pi-stone-agent-$(VERSION)-windows-amd64.exe ./cmd/pi-stone-agent
	GOOS=linux   GOARCH=amd64 $(BUILD) -o $(BIN)/pi-stone-agent-$(VERSION)-linux-amd64 ./cmd/pi-stone-agent
	GOOS=linux   GOARCH=arm64 $(BUILD) -o $(BIN)/pi-stone-agent-$(VERSION)-linux-arm64 ./cmd/pi-stone-agent
	GOOS=freebsd GOARCH=amd64 $(BUILD) -o $(BIN)/pi-stone-agent-$(VERSION)-freebsd-amd64 ./cmd/pi-stone-agent
	GOOS=darwin  GOARCH=arm64 $(BUILD) -o $(BIN)/pi-stone-agent-$(VERSION)-darwin-arm64 ./cmd/pi-stone-agent
	GOOS=darwin  GOARCH=amd64 $(BUILD) -o $(BIN)/pi-stone-agent-$(VERSION)-darwin-amd64 ./cmd/pi-stone-agent
	GOOS=darwin  GOARCH=arm64 $(BUILD) -o $(BIN)/pi-stonectl-$(VERSION)-darwin-arm64 ./cmd/pi-stonectl
	GOOS=darwin  GOARCH=amd64 $(BUILD) -o $(BIN)/pi-stonectl-$(VERSION)-darwin-amd64 ./cmd/pi-stonectl
	GOOS=linux   GOARCH=amd64 $(BUILD) -o $(BIN)/pi-stonectl-$(VERSION)-linux-amd64 ./cmd/pi-stonectl
	GOOS=linux   GOARCH=arm64 $(BUILD) -o $(BIN)/pi-stonectl-$(VERSION)-linux-arm64 ./cmd/pi-stonectl
	GOOS=windows GOARCH=amd64 $(BUILD) -o $(BIN)/pi-stonectl-$(VERSION)-windows-amd64.exe ./cmd/pi-stonectl
	cd $(BIN) && { sha256sum pi-stone-agent-$(VERSION)-* pi-stonectl-$(VERSION)-* || shasum -a 256 pi-stone-agent-$(VERSION)-* pi-stonectl-$(VERSION)-*; } > SHA256SUMS-$(VERSION)

docker:
	docker build -f deploy/Dockerfile --target pi-stone  --build-arg COMMIT=$(COMMIT) -t pi-stone/pi-stone:$(VERSION) .
	docker build -f deploy/Dockerfile --target pi-stone-agent --build-arg COMMIT=$(COMMIT) -t pi-stone/pi-stone-agent-test:$(VERSION) .

e2e: export PISTONE_VERSION=$(VERSION)
e2e:
	bash scripts/e2e.sh

clean:
	rm -rf $(BIN)

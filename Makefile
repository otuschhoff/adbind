GO := env -u GOROOT GOTOOLCHAIN=go1.26.8 go
PACKAGES := ./pkg/... ./cmd/... ./internal/...
TOOLS_DIR ?= $(shell $(GO) env GOPATH)/bin
BENCH_OUTPUT ?= bench.txt

.PHONY: check resources build test vet race shuffle tools security bench release release-windows

check: resources build test vet race shuffle

resources:
	$(GO) run ./cmd/eventlog-resource -check

build:
	$(GO) build ./cmd/...

test:
	$(GO) test -short -count=1 -timeout=120s $(PACKAGES)

vet:
	$(GO) vet $(PACKAGES)

race:
	$(GO) test -race -short -shuffle=1789043125467111301 -count=2 -timeout=120s $(PACKAGES)
	$(GO) test -race -short -shuffle=1789043125432650147 -count=2 -timeout=120s $(PACKAGES)

shuffle:
	$(GO) test -race -short -shuffle=on -count=3 -timeout=120s $(PACKAGES)

tools:
	GOBIN="$(TOOLS_DIR)" $(GO) install golang.org/x/vuln/cmd/govulncheck@v1.1.4
	GOBIN="$(TOOLS_DIR)" $(GO) install golang.org/x/perf/cmd/benchstat@v0.0.0-20260929162123-406019bb8b68
	GOBIN="$(TOOLS_DIR)" $(GO) install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.9.0

security:
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/govulncheck" $(PACKAGES)

bench:
	$(GO) test ./pkg/persist ./pkg/stats ./pkg/protocol -run '^$$' -bench 'Benchmark(Store.*|DCChurn|LargeGroupSerialization)$$' -benchmem -benchtime=100ms -count=8 -cpu=4 > "$(BENCH_OUTPUT)"
	"$(TOOLS_DIR)/benchstat" "$(BENCH_OUTPUT)"

release: SHELL := /bin/bash
release:
	mkdir -p dist
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -validate-version -version "$$version" && $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/adbind ./cmd/adbind && $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/adctl ./cmd/adctl
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" mod -json -output dist/sbom.cdx.json
	$(MAKE) release-windows
	version="$${RELEASE_VERSION:-dev}" && cd dist && sha256sum adbind adctl sbom.cdx.json "adbind-$$version-windows-amd64.zip" > SHA256SUMS

release-windows: SHELL := /bin/bash
release-windows: resources
	mkdir -p dist/windows-amd64
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -validate-version -version "$$version" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/windows-amd64/adbind.exe ./cmd/adbind && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/windows-amd64/adctl.exe ./cmd/adctl
	version="$${RELEASE_VERSION:-dev}" && GOOS=windows GOARCH=amd64 env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" bin -json -noserial -version "$$version" -output dist/windows-amd64/sbom.adbind.cdx.json dist/windows-amd64/adbind.exe && GOOS=windows GOARCH=amd64 env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" bin -json -noserial -version "$$version" -output dist/windows-amd64/sbom.adctl.cdx.json dist/windows-amd64/adctl.exe
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -version "$$version"
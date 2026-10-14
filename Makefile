GO := env -u GOROOT GOTOOLCHAIN=go1.26.9 go
PACKAGES := ./pkg/... ./cmd/... ./internal/...
TOOLS_DIR ?= $(shell $(GO) env GOPATH)/bin
BENCH_OUTPUT ?= bench.txt
STATICCHECK := $(TOOLS_DIR)/staticcheck
STATICCHECK_VERSION := staticcheck 2026.2.2 (0.8.2)

.PHONY: check quality format tidy lint lint-tools resources build test vet race shuffle tools security bench release release-windows release-linux

check: quality resources build test vet race shuffle

quality: format tidy lint

format:
	@files="$$(find pkg cmd internal -type f -name '*.go' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted maintained Go files:\n%s\n' "$$files"; exit 1; fi

tidy:
	GOPROXY=off $(GO) mod tidy -diff

lint:
	@test -x "$(STATICCHECK)" || { echo "Missing pinned Staticcheck; run make lint-tools (network installation)."; exit 1; }
	@version="$$("$(STATICCHECK)" -version)" && test "$$version" = "$(STATICCHECK_VERSION)" || { echo "Wrong Staticcheck version or failed version check; run make lint-tools."; exit 1; }
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' $(PACKAGES)

lint-tools:
	GOBIN="$(TOOLS_DIR)" $(GO) install honnef.co/go/tools/cmd/staticcheck@v0.8.2

resources:
	$(GO) run ./cmd/eventlog-resource -check

build:
	$(GO) build ./cmd/...

test:
	$(GO) test -short -count=1 -timeout=120s $(PACKAGES)

vet:
	$(GO) vet $(PACKAGES)

# Keep the full fault/boundary matrix repeated; only automount needs 5m.
define race_pass
	packages="$$( $(GO) list -f '{{if ne .ImportPath "github.com/otuschhoff/adbind/pkg/automount"}}{{.ImportPath}}{{end}}' $(PACKAGES))" && $(GO) test -race -short -shuffle=$(1) -count=$(2) -timeout=120s $$packages
	$(GO) test -race -short -shuffle=$(1) -count=$(2) -timeout=300s ./pkg/automount
endef

race:
	$(call race_pass,1789043125467111301,2)
	$(call race_pass,1789043125432650147,2)

shuffle:
	$(call race_pass,on,3)

tools: lint-tools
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
	$(MAKE) release-linux
	version="$${RELEASE_VERSION:-dev}" && cd dist && sha256sum adbind adctl sbom.cdx.json "adbind-$$version-windows-amd64.zip" "adbind-$$version-linux-amd64.zip" "adbind-$$version-linux-arm64.zip" > SHA256SUMS

release-linux: SHELL := /bin/bash
release-linux:
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -validate-version -version "$$version"
	for arch in amd64 arm64; do \
		mkdir -p "dist/linux-$$arch" && \
		version="$${RELEASE_VERSION:-dev}" && \
		GOOS=linux GOARCH="$$arch" CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o "dist/linux-$$arch/adbind" ./cmd/adbind && \
		GOOS=linux GOARCH="$$arch" CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o "dist/linux-$$arch/adctl" ./cmd/adctl && \
		GOOS=linux GOARCH="$$arch" env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" bin -json -noserial -version "$$version" -output "dist/linux-$$arch/sbom.adbind.cdx.json" "dist/linux-$$arch/adbind" && \
		GOOS=linux GOARCH="$$arch" env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" bin -json -noserial -version "$$version" -output "dist/linux-$$arch/sbom.adctl.cdx.json" "dist/linux-$$arch/adctl" && \
		$(GO) run ./cmd/release-package -target "linux-$$arch" -version "$$version" || exit $$?; \
	done

release-windows: SHELL := /bin/bash
release-windows: resources
	mkdir -p dist/windows-amd64
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -validate-version -version "$$version" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/windows-amd64/adbind.exe ./cmd/adbind && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/windows-amd64/adctl.exe ./cmd/adctl
	version="$${RELEASE_VERSION:-dev}" && GOOS=windows GOARCH=amd64 env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" bin -json -noserial -version "$$version" -output dist/windows-amd64/sbom.adbind.cdx.json dist/windows-amd64/adbind.exe && GOOS=windows GOARCH=amd64 env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" bin -json -noserial -version "$$version" -output dist/windows-amd64/sbom.adctl.cdx.json dist/windows-amd64/adctl.exe
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -version "$$version"
GO := env -u GOROOT GOTOOLCHAIN=go1.26.12 go
PACKAGES := ./pkg/... ./cmd/... ./internal/...
SDK_GO := env GOWORK=off $(GO) -C ad
PKI_GO := env GOWORK=off $(GO) -C pki
DNS_CONSUMER_GO := env GOWORK=off $(GO) -C integration/library-consumers/ad-dns
TOOLS_DIR ?= $(shell $(GO) env GOPATH)/bin
BENCH_OUTPUT ?= bench.txt
QUERY_BENCH_OUTPUT ?= query-bench.txt
QUERY_DEPLOYMENT_OUTPUT ?= query-deployment.json
IDENTITY_AVAILABILITY_OUTPUT ?= identity-availability.json
STATICCHECK := $(TOOLS_DIR)/staticcheck
STATICCHECK_VERSION := staticcheck 2026.2.2 (0.8.2)
GOLANGCI_LINT := $(TOOLS_DIR)/golangci-lint
GOLANGCI_LINT_VERSION := 2.15.0
GOLANGCI_REPORT := $(TOOLS_DIR)/golangci-lint-report
GOLANGCI_REPORT_VERSION := v2.15.0-custom-gcl-7vhtuVVIxvxUNrZA1Pg5wgaJ2bZLaolk3TiBJoWQ
LINT_REPORT_DIR ?= lint-reports
LINT_REPORT_GOOS ?= $(shell $(GO) env GOOS)

.PHONY: check quality format tidy lint golangci lint-tools resources query-support build test vet race shuffle tools security bench query-bench query-deployment identity-availability release release-windows release-linux sdk-check sdk-quality sdk-format sdk-tidy sdk-lint sdk-golangci sdk-build sdk-test sdk-vet sdk-race sdk-shuffle
.PHONY: pki-check-core pki-quality pki-format pki-tidy pki-lint pki-golangci pki-build pki-test pki-vet pki-race pki-shuffle
.PHONY: sdk-archive-prerequisites sdk-archive-check sdk-dns-consumer-check sdk-combined-consumer-check
.PHONY: lint-report lint-plugin-tool-check lint-report-tool-check root-lint-report sdk-lint-report lint-report-tools
.PHONY: check-core sdk-check-core

check: check-core lint-report

check-core: quality resources query-support build test vet race shuffle sdk-check-core sdk-dns-consumer-check sdk-combined-consumer-check pki-check-core

quality: format tidy lint golangci sdk-quality pki-quality

format: sdk-format pki-format
	@files="$$(find pkg cmd internal -type f -name '*.go' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted maintained Go files:\n%s\n' "$$files"; exit 1; fi

tidy:
	GOPROXY=off $(GO) mod tidy -diff

lint:
	@test -x "$(STATICCHECK)" || { echo "Missing pinned Staticcheck; run make lint-tools (network installation)."; exit 1; }
	@version="$$("$(STATICCHECK)" -version)" && test "$$version" = "$(STATICCHECK_VERSION)" || { echo "Wrong Staticcheck version or failed version check; run make lint-tools."; exit 1; }
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' $(PACKAGES)

golangci: lint-plugin-tool-check
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(GOLANGCI_REPORT)" run --config=.golangci.yml $(PACKAGES)

lint-tools:
	GOBIN="$(TOOLS_DIR)" $(GO) install honnef.co/go/tools/cmd/staticcheck@v0.8.2
	GOBIN="$(TOOLS_DIR)" $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$(GOLANGCI_LINT_VERSION)
	$(MAKE) lint-report-tools

lint-report-tools:
	@test -x "$(GOLANGCI_LINT)" || { echo "Missing pinned golangci-lint builder; run make lint-tools (network installation)."; exit 1; }
	@version="$$("$(GOLANGCI_LINT)" version --short)" && test "$$version" = "$(GOLANGCI_LINT_VERSION)" || { echo "Wrong golangci-lint builder version or failed version check; run make lint-tools."; exit 1; }
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(GOLANGCI_LINT)" custom --destination "$(abspath $(TOOLS_DIR))"

lint-plugin-tool-check:
	@test -x "$(GOLANGCI_REPORT)" || { echo "Missing pinned golangci-lint report binary; run make lint-report-tools (network installation)."; exit 1; }
	@version="$$("$(GOLANGCI_REPORT)" version --short)" && test "$$version" = "$(GOLANGCI_REPORT_VERSION)" || { echo "Wrong golangci-lint report/plugin version or failed version check; run make lint-report-tools."; exit 1; }

lint-report-tool-check: lint-plugin-tool-check
	"$(GOLANGCI_REPORT)" config verify --config=.golangci-report.yml
	@mkdir -p "$(LINT_REPORT_DIR)"
	"$(GOLANGCI_REPORT)" linters --config=.golangci-report.yml --json > "$(LINT_REPORT_DIR)/enabled.json"

lint-report: root-lint-report sdk-lint-report

root-lint-report: lint-report-tool-check
	@echo "Full root analyzer report ($(LINT_REPORT_GOOS)); findings are non-blocking, tool failures are fatal."
	rm -f -- "$(abspath $(LINT_REPORT_DIR))/root-$(LINT_REPORT_GOOS).json" "$(abspath $(LINT_REPORT_DIR))/root-$(LINT_REPORT_GOOS).txt"
	env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off GOOS="$(LINT_REPORT_GOOS)" GOARCH=amd64 CGO_ENABLED=0 "$(GOLANGCI_REPORT)" run --config=.golangci-report.yml --issues-exit-code=0 --output.json.path="$(abspath $(LINT_REPORT_DIR))/root-$(LINT_REPORT_GOOS).json" --output.text.path="$(abspath $(LINT_REPORT_DIR))/root-$(LINT_REPORT_GOOS).txt" $(PACKAGES)
	GOWORK=off GOPROXY=off $(GO) run ./cmd/lint-report -config .golangci-report.yml -report "$(abspath $(LINT_REPORT_DIR))/root-$(LINT_REPORT_GOOS).json"

sdk-lint-report: lint-report-tool-check
	@echo "Full SDK analyzer report ($(LINT_REPORT_GOOS)); findings are non-blocking, tool failures are fatal."
	rm -f -- "$(abspath $(LINT_REPORT_DIR))/sdk-$(LINT_REPORT_GOOS).json" "$(abspath $(LINT_REPORT_DIR))/sdk-$(LINT_REPORT_GOOS).txt"
	cd ad && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off GOOS="$(LINT_REPORT_GOOS)" GOARCH=amd64 CGO_ENABLED=0 "$(GOLANGCI_REPORT)" run --config=../.golangci-report.yml --issues-exit-code=0 --output.json.path="$(abspath $(LINT_REPORT_DIR))/sdk-$(LINT_REPORT_GOOS).json" --output.text.path="$(abspath $(LINT_REPORT_DIR))/sdk-$(LINT_REPORT_GOOS).txt" ./...
	GOWORK=off GOPROXY=off $(GO) run ./cmd/lint-report -config .golangci-report.yml -report "$(abspath $(LINT_REPORT_DIR))/sdk-$(LINT_REPORT_GOOS).json"

resources:
	$(GO) run ./cmd/eventlog-resource -check

query-support:
	$(GO) run ./cmd/release-package -verify-query-support

build:
	$(GO) build ./cmd/...

test:
	umask 0022 && $(GO) test -short -count=1 -timeout=120s $(PACKAGES)

vet:
	$(GO) vet $(PACKAGES)

# Keep the full fault/boundary matrix repeated; only automount needs 5m.
define race_pass
	umask 0022 && packages="$$( $(GO) list -f '{{if ne .ImportPath "github.com/otuschhoff/adbind/pkg/automount"}}{{.ImportPath}}{{end}}' $(PACKAGES))" && $(GO) test -race -short -shuffle=$(1) -count=$(2) -timeout=120s $$packages
	umask 0022 && $(GO) test -race -short -shuffle=$(1) -count=$(2) -timeout=300s ./pkg/automount
endef

race:
	$(call race_pass,1789043125467111301,2)
	$(call race_pass,1789043125432650147,2)

shuffle:
	$(call race_pass,on,3)

sdk-check: sdk-check-core sdk-lint-report

sdk-check-core: sdk-quality sdk-build sdk-test sdk-vet sdk-race sdk-shuffle

sdk-quality: sdk-format sdk-tidy sdk-lint sdk-golangci

sdk-format:
	@files="$$(find ad -type f -name '*.go' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted SDK Go files:\n%s\n' "$$files"; exit 1; fi

sdk-tidy:
	GOPROXY=off $(SDK_GO) mod tidy -diff

sdk-lint:
	@test -x "$(STATICCHECK)" || { echo "Missing pinned Staticcheck; run make lint-tools (network installation)."; exit 1; }
	@version="$$("$(STATICCHECK)" -version)" && test "$$version" = "$(STATICCHECK_VERSION)" || { echo "Wrong Staticcheck version or failed version check; run make lint-tools."; exit 1; }
	cd ad && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' ./...

sdk-golangci: lint-plugin-tool-check
	cd ad && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(GOLANGCI_REPORT)" run --config=../.golangci.yml ./...

sdk-build:
	$(SDK_GO) build ./...

sdk-test:
	umask 0022 && $(SDK_GO) test -short -count=1 -timeout=120s ./...

sdk-vet:
	$(SDK_GO) vet ./...

sdk-race:
	umask 0022 && $(SDK_GO) test -race -short -shuffle=1789043125467111301 -count=2 -timeout=120s ./...
	umask 0022 && $(SDK_GO) test -race -short -shuffle=1789043125432650147 -count=2 -timeout=120s ./...

sdk-shuffle:
	umask 0022 && $(SDK_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...
pki-check-core: pki-quality pki-build pki-test pki-vet pki-race pki-shuffle

pki-quality: pki-format pki-tidy pki-lint pki-golangci

pki-format:
	@if [ ! -d pki ]; then exit 0; fi; \
	files="$$(find pki -maxdepth 1 -type f -name '*.go' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted PKI Go files:\n%s\n' "$$files"; exit 1; fi

pki-tidy:
	@if [ ! -d pki ]; then exit 0; fi; \
	GOPROXY=off $(PKI_GO) mod tidy -diff

pki-lint:
	@if [ ! -d pki ]; then exit 0; fi; \
	test -x "$(STATICCHECK)" || { echo "Missing pinned Staticcheck; run make lint-tools (network installation)."; exit 1; }; \
	version="$$("$(STATICCHECK)" -version)" && test "$$version" = "$(STATICCHECK_VERSION)" || { echo "Wrong Staticcheck version or failed version check; run make lint-tools."; exit 1; }; \
	cd pki && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' .

pki-golangci: lint-plugin-tool-check
	@if [ ! -d pki ]; then exit 0; fi; \
	cd pki && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(GOLANGCI_REPORT)" run --config=../.golangci.yml .

pki-build:
	@if [ ! -d pki ]; then exit 0; fi; \
	$(PKI_GO) build ./...

pki-test:
	@if [ ! -d pki ]; then exit 0; fi; \
	$(PKI_GO) test -short -count=1 -timeout=120s ./...

pki-vet:
	@if [ ! -d pki ]; then exit 0; fi; \
	$(PKI_GO) vet ./...

pki-race:
	@if [ ! -d pki ]; then exit 0; fi; \
	$(PKI_GO) test -race -short -shuffle=1789043125467111301 -count=2 -timeout=120s ./...

pki-shuffle:
	@if [ ! -d pki ]; then exit 0; fi; \
	$(PKI_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...


sdk-archive-prerequisites:
	ADBIND_LIBRARY_ARCHIVE_PREPARE=1 $(GO) test ./internal/librarycontract -run '^TestSDKArchivePrerequisites$$' -count=1 -timeout=300s

sdk-archive-check:
	GOWORK=off GOPROXY=off $(GO) test ./internal/librarycontract -run '^TestDNSQualification(ReceiptRejectionControls|OutputGuard)$$' -count=1 -timeout=120s
	ADBIND_LIBRARY_ARCHIVES=1 GOWORK=off GOPROXY=off $(GO) test ./internal/librarycontract -run '^TestSDK(ReplacementFreeCandidateArchives|RootDSEArchiveConsumer|MachineAccountArchiveConsumer)$$' -count=1 -timeout=300s -v

sdk-dns-consumer-check: sdk-quality
	@files="$$(find integration/library-consumers/ad-dns -type f -name '*.go' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted DNS consumer Go files:\n%s\n' "$$files"; exit 1; fi
	GOPROXY=off $(DNS_CONSUMER_GO) mod tidy -diff
	$(DNS_CONSUMER_GO) vet ./...
	cd integration/library-consumers/ad-dns && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' ./...
	cd integration/library-consumers/ad-dns && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(GOLANGCI_REPORT)" run --config=../../../.golangci.yml ./...
	$(DNS_CONSUMER_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...

sdk-combined-consumer-check: sdk-quality
	@files="$$(find integration/library-consumers/combined -type f -name '*.go' -exec "$$($(GO) env GOROOT)/bin/gofmt" -l {} +)" || exit $$?; \
	if [ -n "$$files" ]; then printf 'Unformatted combined consumer Go files:\n%s\n' "$$files"; exit 1; fi
	GOWORK=off GOPROXY=off $(GO) -C integration/library-consumers/combined mod tidy -diff
	GOWORK=off $(GO) -C integration/library-consumers/combined vet ./...
	cd integration/library-consumers/combined && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(STATICCHECK)" -checks='SA*' ./...
	cd integration/library-consumers/combined && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local GOPROXY=off "$(GOLANGCI_REPORT)" run --config=../../../.golangci.yml ./...
	GOWORK=off $(GO) -C integration/library-consumers/combined test -race -short -shuffle=on -count=3 -timeout=120s ./...

tools: lint-tools
	GOBIN="$(TOOLS_DIR)" $(GO) install golang.org/x/vuln/cmd/govulncheck@v1.1.4
	GOBIN="$(TOOLS_DIR)" $(GO) install golang.org/x/perf/cmd/benchstat@v0.0.0-20260929162123-406019bb8b68
	GOBIN="$(TOOLS_DIR)" $(GO) install github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.9.0

security:
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/govulncheck" $(PACKAGES)
	cd ad && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/govulncheck" ./...
	@if [ -d pki ]; then cd pki && env -u GOROOT GOWORK=off PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/govulncheck" ./...; fi

bench:
	$(GO) test ./pkg/persist ./pkg/stats ./pkg/protocol -run '^$$' -bench 'Benchmark(Store.*|DCChurn|LargeGroupSerialization)$$' -benchmem -benchtime=100ms -count=8 -cpu=4 > "$(BENCH_OUTPUT)"
	"$(TOOLS_DIR)/benchstat" "$(BENCH_OUTPUT)"

query-bench:
	@test "$$($(GO) env GOOS)" = linux || { echo "query-bench requires Linux"; exit 1; }
	@{ set -e; \
		echo 'LQ08.1 offline synthetic capacity; race=off; cpu=4; packages=serial; count=3; benchtime=100ms'; \
		echo 'core=real Unix transports; mixed=4 clients; extensions=components; cache=shipped daemon'; \
		git rev-parse HEAD; \
		state="$$(git status --porcelain)"; \
		if [ -n "$$state" ]; then echo 'worktree=dirty'; else echo 'worktree=clean'; fi; \
		$(GO) version; $(GO) env GOOS GOARCH GOAMD64 CGO_ENABLED; uname -r; \
		env -u TMPDIR GOMAXPROCS=4 $(GO) test -p=1 ./cmd/adbind ./pkg/sssdautofs ./pkg/sssdssh ./pkg/sssdsudo ./pkg/sssdifp ./pkg/winbindquery \
			-run '^$$' -bench '^Benchmark(QueryCapacity(Parallel)?|ProtectedCacheCapacity)$$' \
			-race=false -benchmem -benchtime=100ms -count=3 -cpu=4 -timeout=120s; \
	} > "$(QUERY_BENCH_OUTPUT)"

identity-availability:
	@set -e; \
		source="$$(git rev-parse HEAD)"; state="$$(git status --porcelain)"; \
		if [ -n "$$state" ]; then dirty=true; else dirty=false; fi; \
		env -u TMPDIR GOMAXPROCS=4 ADBIND_IDENTITY_AVAILABILITY=1 \
			ADBIND_IDENTITY_AVAILABILITY_SOURCE="$$source" ADBIND_IDENTITY_AVAILABILITY_DIRTY="$$dirty" \
			ADBIND_IDENTITY_AVAILABILITY_OUTPUT="$(abspath $(IDENTITY_AVAILABILITY_OUTPUT))" \
			$(GO) test -p=1 ./pkg/domain -run '^TestIdentityAvailabilityEnvelope$$' -race=false -v -count=1 -timeout=20m

query-deployment:
	@test "$$($(GO) env GOOS)" = linux || { echo "query-deployment requires Linux"; exit 1; }
	@test -n "$$ADBIND_NSLCD_CLIENT_INVENTORY" -a -n "$$ADBIND_USERDB_CLIENT_INVENTORY" || { echo "Restore both frozen original-client inventories; see DEPLOYMENT_GUIDE.md."; exit 1; }
	env -u TMPDIR ADBIND_QUERY_REHEARSAL=1 ADBIND_QUERY_REHEARSAL_OUTPUT="$(abspath $(QUERY_DEPLOYMENT_OUTPUT))" \
		$(GO) test ./cmd/adbind -run '^TestLinuxQueryDeployment(Contract|Matrix)$$' -v -count=1 -timeout=20m

release: SHELL := /bin/bash
release:
	mkdir -p dist
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -validate-version -version "$$version" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/adbind ./cmd/adbind && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=true -ldflags "-X main.version=$$version" -o dist/adctl ./cmd/adctl
	env -u GOROOT PATH="$$($(GO) env GOROOT)/bin:$$PATH" GOTOOLCHAIN=local "$(TOOLS_DIR)/cyclonedx-gomod" mod -json -output dist/sbom.cdx.json
	$(MAKE) release-windows
	$(MAKE) release-linux
	version="$${RELEASE_VERSION:-dev}" && $(GO) run ./cmd/release-package -finalize-delivery -version "$$version"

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
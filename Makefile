GO := env -u GOROOT GOTOOLCHAIN=go1.26.3 go
PACKAGES := ./pkg/... ./cmd/...

.PHONY: check build test vet race shuffle

check: build test vet race shuffle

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
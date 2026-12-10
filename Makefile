.PHONY: all build check fmt fmt-check test race vet image

VERSION := $(shell cat VERSION)
LDFLAGS := -s -w -X main.version=$(VERSION)

all: check build

fmt:
	gofmt -w $$(find . -name '*.go' -type f)

fmt-check:
	test -z "$$(gofmt -l $$(find . -name '*.go' -type f))"

vet:
	go vet ./...

test:
	go test -p 2 ./...

race:
	go test -race -p 2 ./...

check: fmt-check vet test race

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/ilekun ./cmd/ilekun

# Local image for validation only; CI builds and publishes the real one.
image:
	docker build -t ilekun:local .

# Full-stack end-to-end run: real ilekun and nebartva binaries plus fixture
# MCP servers. See e2e/README.md.
.PHONY: e2e
e2e:
	nice -n 19 ionice -c 3 go test -p 2 -tags e2e -count=1 -v ./e2e/...

# Playwright tests of the operator UI. See e2e/browser/README.md.
.PHONY: e2e-browser
e2e-browser:
	e2e/browser/run.sh

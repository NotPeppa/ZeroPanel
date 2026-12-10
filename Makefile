VERSION ?= 0.1.10
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILT   ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w \
	-X github.com/NotPeppa/ZeroPanel/internal/version.Version=$(VERSION) \
	-X github.com/NotPeppa/ZeroPanel/internal/version.Commit=$(COMMIT) \
	-X github.com/NotPeppa/ZeroPanel/internal/version.BuildTime=$(BUILT)

MAX_BIN_BYTES := 31457280

.PHONY: all web build build-linux check-size test clean

all: web build

web:
	pnpm --dir web build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/zp ./cmd/zp

build-linux: web
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/zp-linux-amd64 ./cmd/zp
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/zp-linux-arm64 ./cmd/zp
	@$(MAKE) check-size

check-size:
	@for f in dist/zp-linux-amd64 dist/zp-linux-arm64; do \
		sz=$$(wc -c < "$$f" | tr -d ' '); \
		echo "$$f: $$sz bytes"; \
		if [ "$$sz" -gt "$(MAX_BIN_BYTES)" ]; then \
			echo "ERROR: $$f exceeds 30MB hard limit ($(MAX_BIN_BYTES) bytes)"; \
			exit 1; \
		fi; \
	done

test:
	go vet ./...
	go test -race ./...

clean:
	rm -rf bin dist

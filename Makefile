VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X main.version=$(VERSION) -s -w
GO ?= go

.PHONY: build test vet lint fmt tidy vendor vuln clean setup setup-hooks setup-tools

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ./geheim ./cmd/geheim

test:
	$(GO) test ./... -race -count=1

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

tidy:
	$(GO) mod tidy

vendor:
	$(GO) mod vendor

# Requires `go install golang.org/x/vuln/cmd/govulncheck@latest`.
vuln:
	govulncheck ./...

clean:
	rm -f ./geheim
	rm -rf ./dist

# One-shot developer setup: enable the pre-push hook and ensure
# gitleaks + govulncheck are available locally. Re-runnable; each
# step is idempotent.
setup: setup-hooks setup-tools
	@echo "geheim: setup complete"

setup-hooks:
	@git config core.hooksPath .githooks
	@echo "geheim: pre-push hook enabled (.githooks/pre-push)"

# Install developer tools that are not strictly required to build but
# are needed for the pre-push hook (gitleaks) and CI parity
# (govulncheck). On macOS we use Homebrew; elsewhere we fall back to
# go install where possible. Skips anything already installed.
setup-tools:
	@if command -v gitleaks >/dev/null 2>&1; then \
		echo "geheim: gitleaks present ($$(gitleaks version 2>&1 | head -1))"; \
	elif command -v brew >/dev/null 2>&1; then \
		echo "geheim: installing gitleaks via brew ..."; \
		brew install gitleaks; \
	else \
		echo "geheim: install gitleaks manually -> https://github.com/gitleaks/gitleaks"; \
	fi
	@if command -v govulncheck >/dev/null 2>&1; then \
		echo "geheim: govulncheck present"; \
	else \
		echo "geheim: installing govulncheck ..."; \
		$(GO) install golang.org/x/vuln/cmd/govulncheck@latest; \
		gobin="$$($(GO) env GOBIN)"; \
		[ -z "$$gobin" ] && gobin="$$($(GO) env GOPATH)/bin"; \
		case ":$$PATH:" in \
			*":$$gobin:"*) ;; \
			*) echo "geheim: $$gobin not on PATH; add: export PATH=\"$$gobin:\$$PATH\"" ;; \
		esac; \
	fi

GO ?= go
MVN ?= mvn
SERVER_DIR := server
E2E_DIR := e2e

.PHONY: all fmt fmt-check build vet test integration-test tidy docker-build run clean \
	packages clean-dist \
	e2e-plugin-lib e2e-up e2e-down e2e-enable e2e-smoke

all: fmt-check build vet test

fmt:
	cd $(SERVER_DIR) && $(GO) fmt ./...

fmt-check:
	@test -z "$$(cd $(SERVER_DIR) && gofmt -l .)" || (echo "gofmt needed:"; cd $(SERVER_DIR) && gofmt -l .; exit 1)

build:
	cd $(SERVER_DIR) && $(GO) build ./...

vet:
	cd $(SERVER_DIR) && $(GO) vet ./...

test:
	cd $(SERVER_DIR) && $(GO) test ./...

integration-test:
	cd $(SERVER_DIR) && $(GO) test -tags=integration ./internal/scan -run TestIntegrationScanWithRealDB -v

tidy:
	cd $(SERVER_DIR) && $(GO) mod tidy

docker-build:
	docker build -t dependency-track-grype-analyzer:local $(SERVER_DIR)

# Version is derived from git tags by the script; pass one explicitly to override.
packages:
	./scripts/build-packages.sh

clean-dist:
	rm -rf dist

run:
	cd $(SERVER_DIR) && $(GO) run ./cmd/grype-server

clean:
	rm -f $(SERVER_DIR)/grype-server $(SERVER_DIR)/grype-healthcheck
	rm -rf dist

e2e-plugin-lib:
	MVN=$(MVN) $(E2E_DIR)/scripts/build-plugin-lib.sh

e2e-up: e2e-plugin-lib
	docker compose -f $(E2E_DIR)/docker-compose.yml up -d --build

e2e-down:
	docker compose -f $(E2E_DIR)/docker-compose.yml down -v

e2e-enable:
	$(E2E_DIR)/scripts/enable-analyzer.sh

e2e-smoke:
	$(E2E_DIR)/scripts/smoke-test.sh

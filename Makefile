GO ?= go
SERVER_DIR := server

.PHONY: all fmt fmt-check build vet test integration-test tidy docker-build run clean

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

run:
	cd $(SERVER_DIR) && $(GO) run ./cmd/grype-server

clean:
	rm -f $(SERVER_DIR)/grype-server $(SERVER_DIR)/grype-healthcheck

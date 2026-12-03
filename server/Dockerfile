FROM golang:1.27-alpine AS builder

# VERSION is stamped into the grype DB client identification; "dev" for
# un-stamped local builds.
ARG VERSION=dev

RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X github.com/dependencytrack/grype-analyzer/server/internal/scan.appVersion=${VERSION}" -o /out/grype-server ./cmd/grype-server \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X github.com/dependencytrack/grype-analyzer/server/internal/scan.appVersion=${VERSION}" -o /out/grype-healthcheck ./cmd/grype-healthcheck \
 && mkdir -p /out/tmp && chmod 1777 /out/tmp

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/grype-server /grype-server
COPY --from=builder /out/grype-healthcheck /grype-healthcheck
COPY --chmod=1777 --from=builder /out/tmp /tmp

ENV GRYPE_DB_DIR=/var/lib/grype-db
VOLUME /var/lib/grype-db
EXPOSE 8080
USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["/grype-healthcheck"]
ENTRYPOINT ["/grype-server"]

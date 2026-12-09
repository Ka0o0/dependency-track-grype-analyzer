# Development

Some dev notes:

```sh
make fmt-check          # gofmt check
make build              # go build ./...
make vet                # go vet ./...
make test               # offline Go unit tests
make integration-test   # opt-in: real Grype DB download
make docker-build       # build the scratch-based server image
make packages           # binaries + rpm/deb into dist/ (version from git tags)

mvn -f plugin/pom.xml verify                 # 32 offline plugin tests
mvn -f plugin/pom.xml test                   # plugin tests only

docker compose -f e2e/docker-compose.yml config   # validate compose file
./e2e/scripts/enable-analyzer.sh                  # configure extension
./e2e/scripts/smoke-test.sh                       # end-to-end finding check
./e2e/scripts/test-compatibility.sh 5.2.2 jar-only  # compatibility matrix run
```

CI (`.github/workflows/ci.yml`) runs the Go checks and the Java 25 plugin build. The plugin job clones Dependency-Track `5.2.x` to install the snapshot API artifacts before `mvn verify`.

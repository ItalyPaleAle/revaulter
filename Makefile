.PHONY: test
test:
	go test -tags unit ./...

.PHONY: test-race
test-race:
	CGO_ENABLED=1 go test -race -tags unit ./...

.PHONY: lint
lint:
	golangci-lint run -c .golangci.yaml

# Scan for known vulnerabilities in code that is reachable from revaulter
.PHONY: vulncheck
vulncheck:
	go tool govulncheck ./...

.PHONY: gen-config
gen-config:
	go run ./tools/gen-config-yaml

# Ensure gen-config ran
.PHONY: check-config-diff
check-config-diff: gen-config
	git diff --exit-code config.sample.yaml

.PHONY: gen-db
gen-db:
	go generate ./internal/db/...

# Ensure gen-db ran
.PHONY: check-db-diff
check-db-diff: gen-db
	git diff --exit-code internal/db/backup/tables_gen.go

.PHONY: client-format
client-format:
	(cd client/web && pnpm run format)

.PHONY: client-lint
client-lint:
	(cd client/web && pnpm run lint)

.PHONY: test-client
test-client:
	(cd client/web && pnpm run test)

# Build Revaulter.xcframework for iOS, iOS Simulator, and macOS
# Requires macOS with Xcode, targets OS 26+
MOBILE_XCFRAMEWORK ?= .bin/Revaulter.xcframework
MOBILE_IOS_VERSION ?= 26.0
MOBILE_MACOS_VERSION ?= 26.0
.PHONY: mobile-xcframework
mobile-xcframework:
# Build the pinned gobind first because gomobile resolves it from PATH
	go build -o .bin/tools/gobind golang.org/x/mobile/cmd/gobind
	PATH="$(CURDIR)/.bin/tools:$$PATH" go tool gomobile bind -target=ios,iossimulator,macos -iosversion=$(MOBILE_IOS_VERSION) -macosversion=$(MOBILE_MACOS_VERSION) -trimpath -o $(MOBILE_XCFRAMEWORK) ./client/lib/mobile

# Verify that gobind does not skip any exported symbol in client/lib/mobile
.PHONY: check-mobile-bindings
check-mobile-bindings:
	./scripts/check-mobile-bindings.sh

# SwiftPM binaryTarget paths must stay inside the package directory
.PHONY: test-mobile-swift
test-mobile-swift:
	rm -rf client/lib/mobile/swift/Revaulter.xcframework
	$(MAKE) mobile-xcframework MOBILE_XCFRAMEWORK=client/lib/mobile/swift/Revaulter.xcframework
	(cd client/lib/mobile/swift && swift test)

# Runs against chromium only
# Set E2E_BROWSERS to "all", or to a comma-separated list of chromium, firefox and webkit, to run against other engines
.PHONY: test-e2e
test-e2e:
	(cd client/web && pnpm run e2e)

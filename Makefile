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

# Build Revaulter.xcframework for iOS, iOS Simulator, and macOS (arm64-only)
# Requires macOS with Xcode, targets OS 26+
# The default path is inside the Apple app's Swift package, which links it
MOBILE_XCFRAMEWORK ?= client/apple/RevaulterKit/Revaulter.xcframework
MOBILE_IOS_VERSION ?= 26.0
MOBILE_MACOS_VERSION ?= 26.0
.PHONY: mobile-xcframework
mobile-xcframework:
	rm -rf $(MOBILE_XCFRAMEWORK)
# Build the pinned gobind first because gomobile resolves it from PATH
	go build -o .bin/tools/gobind golang.org/x/mobile/cmd/gobind
	PATH="$(CURDIR)/.bin/tools:$$PATH" go tool gomobile bind -target=ios,iossimulator,macos/arm64 -iosversion=$(MOBILE_IOS_VERSION) -macosversion=$(MOBILE_MACOS_VERSION) -trimpath -o $(MOBILE_XCFRAMEWORK) ./client/lib/mobile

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

# Build the Apple app for the iOS Simulator and macOS without signing
# Run `make mobile-xcframework` first
APPLE_DERIVED_DATA ?= .bin/apple-derived-data
.PHONY: build-apple
build-apple:
	xcodebuild -project client/apple/Revaulter.xcodeproj -scheme Revaulter -configuration Debug -destination "generic/platform=iOS Simulator" -derivedDataPath $(APPLE_DERIVED_DATA) CODE_SIGNING_ALLOWED=NO build
	xcodebuild -project client/apple/Revaulter.xcodeproj -scheme Revaulter -configuration Debug -destination "generic/platform=macOS" -derivedDataPath $(APPLE_DERIVED_DATA) CODE_SIGNING_ALLOWED=NO build

# Run the Apple app's Swift package tests on macOS
# Run `make mobile-xcframework` first
.PHONY: test-apple
test-apple:
	(cd client/apple/RevaulterKit && swift test)

# Run the Apple app's end-to-end tests against a real server, which tools/e2e-app-harness starts on 127.0.0.1
# Run `make mobile-xcframework` first
.PHONY: test-apple-e2e
test-apple-e2e:
# The server embeds the web client, so its package needs at least a placeholder to build
	test -e client/web/dist || (mkdir -p client/web/dist && touch client/web/dist/index.html)
	go build -tags unit,e2e -o .bin/e2e-app-harness ./tools/e2e-app-harness
	(cd client/apple/RevaulterKit && REVAULTER_E2E_HARNESS="$(CURDIR)/.bin/e2e-app-harness" swift test --filter RevaulterKitE2ETests)

# Runs against chromium only
# Set E2E_BROWSERS to "all", or to a comma-separated list of chromium, firefox and webkit, to run against other engines
.PHONY: test-e2e
test-e2e:
	(cd client/web && pnpm run e2e)

#!/usr/bin/env bash

# Verifies that gobind binds every exported symbol in client/lib/mobile
# gobind silently skips unsupported signatures and emits a "// skipped" comment instead of failing
#
# Usage:
#   scripts/check-mobile-bindings.sh

set -euo pipefail

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

go tool gobind -lang=go,objc -outdir "$out" ./client/lib/mobile

if grep -rnE '^\s*// skipped ' "$out"; then
	echo "Error: gobind skipped exported symbols with unsupported signatures" >&2
	exit 1
fi

echo "All exported symbols in client/lib/mobile bound cleanly"

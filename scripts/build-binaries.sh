#!/usr/bin/env bash

# Builds every Revaulter binary for a single release target, then packages them into an archive.
#
# Usage:
#   BUILD_ID=<id> [BUILD_VERSION=<version>] [BUILD_LDFLAGS=<flags>] [CYCLONEDX_GOMOD=<path>] [WEB_CLIENT_SBOM=<path>] scripts/build-binaries.sh <target>
#
# Targets:
#   linux-amd64  linux-arm64  linux-386  linux-armv7
#   macos-x64    macos-arm64
#   windows-x64  windows-arm64
#   freebsd-amd64  freebsd-arm64
#
# Binaries are staged in .bin/revaulter-<BUILD_ID>-<target>, and the archive is written to .out
# Windows targets produce a .zip, every other target a .tar.gz
# When CYCLONEDX_GOMOD is the path to cyclonedx-gomod, a CycloneDX SBOM for each binary is also written to .out, as revaulter-<BUILD_ID>-<target>-<binary>.cdx.json
# When WEB_CLIENT_SBOM is the path to the CycloneDX SBOM of the web client, it's merged into the SBOM of the revaulter server binary, which embeds the web client

set -euo pipefail

# Resolved before anything changes the working directory
script_path="${BASH_SOURCE[0]}"
web_client_sbom=""
if [[ -n "${WEB_CLIENT_SBOM:-}" ]]; then
  if [[ ! -f "${WEB_CLIENT_SBOM}" ]]; then
    echo "Error: WEB_CLIENT_SBOM is set to '${WEB_CLIENT_SBOM}', which is not a file" >&2
    exit 1
  fi
  web_client_sbom="$(cd "$(dirname "${WEB_CLIENT_SBOM}")" && pwd)/$(basename "${WEB_CLIENT_SBOM}")"
fi

# Release binaries are statically linked
export CGO_ENABLED=0

# Every binary that ships in a release archive, as "<name>:<package>"
BINARIES=(
  "revaulter:./cmd/revaulter"
  "revaulter-cli:./cmd/cli"
  "revaulter-edit:./cmd/edit"
)

usage() {
  sed -n '3,17p' "${script_path}" | sed 's|^# \?||'
}

# Builds of the web client with "--mode e2e" write this marker into dist, as e2e-build.txt (see client/web/vite.config.ts)
E2E_WEB_CLIENT_MARKER="REVAULTER_E2E_WEB_CLIENT_BUILD"

# Fails the build if the binary contains code meant only for the e2e tests
check_no_e2e_code() {
  local bin="$1"
  local buildinfo tags
  local status=0

  # The test routes are compiled in only with the "e2e" build tag, and Go records the build tags in the binary
  if ! buildinfo="$(go version -m "${bin}")"; then
    echo "Error: failed to read the build information of ${bin}" >&2
    exit 1
  fi
  tags="$(awk '$1 == "build" && index($2, "-tags=") == 1 { print substr($2, 7) }' <<< "${buildinfo}")"
  if [[ ",${tags}," == *",e2e,"* ]]; then
    echo "Error: ${bin} was built with the e2e build tag" >&2
    exit 1
  fi

  # grep exits with 1 when the marker isn't found, and with 2 when it can't read the file
  grep -a -q -F -- "${E2E_WEB_CLIENT_MARKER}" "${bin}" || status=$?
  if [[ ${status} -eq 0 ]]; then
    echo "Error: ${bin} embeds a web client built for the e2e tests" >&2
    exit 1
  elif [[ ${status} -ne 1 ]]; then
    echo "Error: failed to read ${bin}" >&2
    exit 1
  fi
}

if [[ $# -ne 1 ]]; then
  echo "Error: expected a single target" >&2
  usage >&2
  exit 1
fi

target="$1"

if [[ -z "${BUILD_ID:-}" ]]; then
  echo "Error: the BUILD_ID environment variable is required" >&2
  usage >&2
  exit 1
fi

# Extension of the executables, and format of the archive: only Windows differs
ext=""
archive="tar.gz"
goarm=""

case "${target}" in
  linux-amd64) goos="linux"; goarch="amd64" ;;
  linux-arm64) goos="linux"; goarch="arm64" ;;
  linux-386) goos="linux"; goarch="386" ;;
  linux-armv7) goos="linux"; goarch="arm"; goarm="7" ;;
  macos-x64) goos="darwin"; goarch="amd64" ;;
  macos-arm64) goos="darwin"; goarch="arm64" ;;
  windows-x64) goos="windows"; goarch="amd64"; ext=".exe"; archive="zip" ;;
  windows-arm64) goos="windows"; goarch="arm64"; ext=".exe"; archive="zip" ;;
  freebsd-amd64) goos="freebsd"; goarch="amd64" ;;
  freebsd-arm64) goos="freebsd"; goarch="arm64" ;;
  *)
    echo "Error: unknown target '${target}'" >&2
    usage >&2
    exit 1
    ;;
esac

# Run from the root of the repository, so the paths below do not depend on where the script was invoked from
cd "$(dirname "${script_path}")/.."

name="revaulter-${BUILD_ID}-${target}"
stage=".bin/${name}"

echo -e "\n###\nBuilding ${goos}/${goarch}${goarm:+v${goarm}} into ${stage}\n"

mkdir -p .out "${stage}"

for entry in "${BINARIES[@]}"; do
  binary="${entry%%:*}"
  pkg="${entry#*:}"

  echo "Building ${binary}${ext} from ${pkg}"
  GOOS="${goos}" GOARCH="${goarch}" GOARM="${goarm}" \
    go build \
      -ldflags "${BUILD_LDFLAGS:-}" \
      -o "${stage}/${binary}${ext}" \
      -trimpath \
      "${pkg}"

  check_no_e2e_code "${stage}/${binary}${ext}"
done

# One SBOM per binary, generated from the module list that Go embeds in it, so it matches exactly what was compiled for this target
# cyclonedx-gomod reads the build settings from the binary, but takes the GOOS and GOARCH in package URLs from `go env`, so they must be set to match the build
if [[ -n "${CYCLONEDX_GOMOD:-}" ]]; then
  if [[ -z "${web_client_sbom}" ]]; then
    echo "Warning: WEB_CLIENT_SBOM is not set, so the SBOM for revaulter${ext} won't list the dependencies of the web client it embeds" >&2
  fi

  for entry in "${BINARIES[@]}"; do
    binary="${entry%%:*}"
    sbom=".out/${name}-${binary}.cdx.json"

    echo "Generating SBOM for ${binary}${ext}"
    GOOS="${goos}" GOARCH="${goarch}" GOARM="${goarm}" \
      "${CYCLONEDX_GOMOD}" bin \
        -json \
        -std \
        -version "${BUILD_VERSION:-${BUILD_ID}}" \
        -output "${sbom}" \
        "${stage}/${binary}${ext}"

    # The server binary embeds the web client, so its SBOM lists the web client's dependencies too
    if [[ "${binary}" == "revaulter" && -n "${web_client_sbom}" ]]; then
      echo "Merging the web client SBOM into the SBOM for ${binary}${ext}"
      jq \
        --slurpfile client "${web_client_sbom}" \
        --arg version "${BUILD_VERSION:-${BUILD_ID}}" \
        -f scripts/merge-web-client-sbom.jq \
        "${sbom}" > "${sbom}.tmp"
      mv "${sbom}.tmp" "${sbom}"
    fi
  done
fi

cp LICENSE.md "${stage}"
cp -r README.md "${stage}"

if [[ "${archive}" == "zip" ]]; then
  (cd "${stage}" && zip -r "../../.out/${name}.zip" .)
else
  (cd .bin && tar -czvf "../.out/${name}.tar.gz" "${name}")
fi

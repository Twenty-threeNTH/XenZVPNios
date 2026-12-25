#!/usr/bin/env bash
set -euo pipefail

SING_BOX_TAG="${SING_BOX_TAG:-v1.14.10}"
GOMOBILE_VERSION="${GOMOBILE_VERSION:-v0.1.13}"
PLATFORM="ios/arm64"
WITH_SIMULATOR=0

for arg in "$@"; do
  case "$arg" in
    --with-simulator)
      WITH_SIMULATOR=1
      PLATFORM="ios,iossimulator"
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 1
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${TMPDIR:-/tmp}/xenzvpn-sing-box-build"
SRC_DIR="${WORK_DIR}/sing-box"
OUT_DIR="${REPO_ROOT}/Frameworks"

echo "==> Building Libbox.xcframework from SagerNet/sing-box ${SING_BOX_TAG} (${PLATFORM})"
go version
rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}" "${OUT_DIR}"

git clone --depth 1 --branch "${SING_BOX_TAG}" https://github.com/SagerNet/sing-box.git "${SRC_DIR}"
cd "${SRC_DIR}"

echo "==> Installing sagernet gomobile/gobind ${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gomobile@${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gobind@${GOMOBILE_VERSION}"
export PATH="$(go env GOPATH)/bin:${PATH}"

if [[ -f .github/patch_go_for_ios.sh ]]; then
  echo "==> Checking/applying sing-box iOS ARM64 crypto patch"
  GOROOT_DIR="$(go env GOROOT)"
  CPU_OTHER="${GOROOT_DIR}/src/internal/cpu/cpu_arm64_other.go"
  if [[ -f "${CPU_OTHER}" ]] && grep -q '&& !windows' "${CPU_OTHER}" && [[ -f .github/go_ios_cpu_features.patch ]] && ! grep -q '&& !windows' .github/go_ios_cpu_features.patch; then
    echo "==> Adapting go_ios_cpu_features.patch for Go 1.27+ cpu_arm64_other.go build tag"
    sed -i.bak 's|&& !openbsd$|& \&\& !windows|g' .github/go_ios_cpu_features.patch
    rm -f .github/go_ios_cpu_features.patch.bak
  fi
  if ! bash .github/patch_go_for_ios.sh; then
    echo "WARNING: patch_go_for_ios.sh did not apply cleanly." >&2
    # Never leave a half-applied cpu_arm64_ios.go alongside an unpatched cpu_arm64_other.go
    # (both would define osInit() on ios/arm64 and fail compilation).
    if [[ -f "${CPU_OTHER}" ]] && grep -q '(!darwin || ios)' "${CPU_OTHER}" && [[ -f "${GOROOT_DIR}/src/internal/cpu/cpu_arm64_ios.go" ]]; then
      echo "WARNING: Cleaning up partial cpu_arm64_ios.go to avoid duplicate osInit() symbol." >&2
      rm -f "${GOROOT_DIR}/src/internal/cpu/cpu_arm64_ios.go"
    fi
  fi
fi

# Verify sing-box's release build_libbox configuration enforces -trimpath and stripped symbols (-s -w)
# when invoked without -debug (build_libbox accepts only -target/-platform/-debug flags).
if ! grep -q '"-trimpath"' cmd/internal/build_libbox/main.go || ! grep -q '"-s", "-w"' cmd/internal/build_shared/flags.go; then
  echo "ERROR: Expected -trimpath and -s -w in sing-box build_libbox release flags." >&2
  exit 1
fi

echo "==> Running build_libbox for target=apple platform=${PLATFORM} (release: -trimpath, -s -w, with_low_memory)"
GOTOOLCHAIN=local go run ./cmd/internal/build_libbox -target apple -platform "${PLATFORM}"

rm -rf "${OUT_DIR}/Libbox.xcframework"
mv "${SRC_DIR}/Libbox.xcframework" "${OUT_DIR}/Libbox.xcframework"

echo "==> Built ${OUT_DIR}/Libbox.xcframework successfully:"
ls -la "${OUT_DIR}/Libbox.xcframework"

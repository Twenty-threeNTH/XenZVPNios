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
  bash .github/patch_go_for_ios.sh || echo "WARNING: patch_go_for_ios.sh did not apply (may already be included in Go toolchain); continuing."
fi

echo "==> Running build_libbox for target=apple platform=${PLATFORM}"
GOTOOLCHAIN=local go run ./cmd/internal/build_libbox -target apple -platform "${PLATFORM}"

rm -rf "${OUT_DIR}/Libbox.xcframework"
mv "${SRC_DIR}/Libbox.xcframework" "${OUT_DIR}/Libbox.xcframework"

echo "==> Built ${OUT_DIR}/Libbox.xcframework successfully:"
ls -la "${OUT_DIR}/Libbox.xcframework"

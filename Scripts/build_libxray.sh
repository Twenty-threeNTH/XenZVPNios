#!/usr/bin/env bash
set -euo pipefail

GOMOBILE_VERSION="${GOMOBILE_VERSION:-v0.1.13}"
IOS_VERSION="${IOS_VERSION:-16.0}"
TARGET="ios/arm64"

for arg in "$@"; do
  case "$arg" in
    --with-simulator)
      TARGET="ios,iossimulator"
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 1
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BRIDGE_DIR="${REPO_ROOT}/GoXrayBridge"
PATCH_FILE="${REPO_ROOT}/Scripts/go_ios_cpu_features.patch"
OUT_DIR="${REPO_ROOT}/Frameworks"
OUT_XCFRAMEWORK="${OUT_DIR}/LibXray.xcframework"

cd "${BRIDGE_DIR}"

echo "==> Building LibXray.xcframework from GoXrayBridge (Xray-core v26.12.22, target=${TARGET}, iosversion=${IOS_VERSION})"
go version
mkdir -p "${OUT_DIR}"

echo "==> Installing sagernet gomobile/gobind ${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gomobile@${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gobind@${GOMOBILE_VERSION}"
export PATH="$(go env GOPATH)/bin:${PATH}"

apply_ios_crypto_patch() {
  local goroot_dir cpu_other cpu_ios patch_tmp
  goroot_dir="$(go env GOROOT)"
  cpu_other="${goroot_dir}/src/internal/cpu/cpu_arm64_other.go"
  cpu_ios="${goroot_dir}/src/internal/cpu/cpu_arm64_ios.go"

  if [[ ! -f "${PATCH_FILE}" ]] || [[ ! -f "${cpu_other}" ]]; then
    echo "WARNING: Skipping iOS ARM64 crypto patch (patch or cpu_arm64_other.go missing)." >&2
    return 0
  fi

  if [[ -f "${cpu_ios}" ]] && ! grep -q '(!darwin || ios)' "${cpu_other}"; then
    echo "==> Go iOS ARM64 hardware crypto patch already applied in ${goroot_dir}"
    return 0
  fi

  # Adapt patch context automatically if GOROOT predates Go 1.27's && !windows build tag.
  patch_tmp="$(mktemp)"
  cp "${PATCH_FILE}" "${patch_tmp}"
  if ! grep -q '&& !windows' "${cpu_other}"; then
    sed -i.bak 's| && !windows||g' "${patch_tmp}"
    rm -f "${patch_tmp}.bak"
  fi

  echo "==> Applying Go iOS ARM64 hardware crypto patch to ${goroot_dir}"
  if ! patch -d "${goroot_dir}" -p1 --forward --batch < "${patch_tmp}"; then
    echo "WARNING: go_ios_cpu_features.patch did not apply cleanly." >&2
    # Rollback guard: never leave cpu_arm64_ios.go alongside an unpatched cpu_arm64_other.go
    # (both would define osInit() on ios/arm64 and fail compilation).
    if grep -q '(!darwin || ios)' "${cpu_other}" && [[ -f "${cpu_ios}" ]]; then
      echo "WARNING: Removing partial ${cpu_ios} to avoid duplicate osInit() symbol." >&2
      rm -f "${cpu_ios}"
    fi
  else
    echo "==> Applied Go iOS ARM64 hardware crypto patch (HasAES/HasPMULL/HasSHA1/HasSHA2 enabled)"
  fi
  rm -f "${patch_tmp}"
}

apply_ios_crypto_patch

rm -rf "${OUT_XCFRAMEWORK}"

echo "==> Running gomobile bind for ${TARGET} (release: -trimpath, -s -w -buildid=)"
GOTOOLCHAIN=local gomobile bind -v \
  -target "${TARGET}" \
  -iosversion "${IOS_VERSION}" \
  -prefix Lib \
  -trimpath \
  -ldflags="-s -w -buildid=" \
  -o "${OUT_XCFRAMEWORK}" \
  .

if [[ ! -d "${OUT_XCFRAMEWORK}" ]]; then
  echo "ERROR: Expected ${OUT_XCFRAMEWORK} was not generated." >&2
  exit 1
fi

echo "==> Built ${OUT_XCFRAMEWORK} successfully:"
ls -la "${OUT_XCFRAMEWORK}"

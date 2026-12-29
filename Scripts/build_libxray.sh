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

verify_ios_crypto_patch() {
  local cpu_other="$1"
  local cpu_ios="$2"
  local cpu_go_files

  if [[ ! -f "${cpu_ios}" ]]; then
    echo "ERROR: ${cpu_ios} does not exist after patching." >&2
    return 1
  fi
  if ! grep -q 'ARM64\.HasAES = true' "${cpu_ios}"; then
    echo "ERROR: ${cpu_ios} does not enable ARM64.HasAES = true." >&2
    return 1
  fi
  if grep -q '(!darwin || ios)' "${cpu_other}"; then
    echo "ERROR: ${cpu_other} still matches ios in its build tag." >&2
    return 1
  fi

  cpu_go_files="$(GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=ios GOARCH=arm64 go list -f '{{.GoFiles}}' internal/cpu)"
  echo "==> Verified internal/cpu GoFiles (ios/arm64): ${cpu_go_files}"
  if [[ "${cpu_go_files}" != *"cpu_arm64_ios.go"* ]]; then
    echo "ERROR: internal/cpu for ios/arm64 does not include cpu_arm64_ios.go (${cpu_go_files})." >&2
    return 1
  fi
  if [[ "${cpu_go_files}" == *"cpu_arm64_other.go"* ]]; then
    echo "ERROR: internal/cpu for ios/arm64 still includes cpu_arm64_other.go (${cpu_go_files})." >&2
    return 1
  fi
  return 0
}

apply_ios_crypto_patch() {
  local goroot_dir cpu_other cpu_ios patch_tmp strict_patch=0
  if [[ "${CI:-false}" == "true" ]] || [[ "${STRICT_CPU_PATCH:-0}" == "1" ]]; then
    strict_patch=1
  fi

  fail_or_warn() {
    local msg="$1"
    if [[ "${strict_patch}" == "1" ]]; then
      echo "ERROR: ${msg} (strict mode: CI=${CI:-false}, STRICT_CPU_PATCH=${STRICT_CPU_PATCH:-0})" >&2
      return 1
    fi
    echo "WARNING: ${msg}" >&2
    return 0
  }

  goroot_dir="$(go env GOROOT)"
  cpu_other="${goroot_dir}/src/internal/cpu/cpu_arm64_other.go"
  cpu_ios="${goroot_dir}/src/internal/cpu/cpu_arm64_ios.go"

  if [[ ! -f "${PATCH_FILE}" ]] || [[ ! -f "${cpu_other}" ]]; then
    fail_or_warn "Skipping iOS ARM64 crypto patch (patch or cpu_arm64_other.go missing)."
    return $?
  fi

  if [[ -f "${cpu_ios}" ]] && ! grep -q '(!darwin || ios)' "${cpu_other}"; then
    echo "==> Go iOS ARM64 hardware crypto patch already applied in ${goroot_dir}"
    if ! verify_ios_crypto_patch "${cpu_other}" "${cpu_ios}"; then
      fail_or_warn "Existing iOS ARM64 crypto patch failed verification."
      return $?
    fi
    return 0
  fi

  # Adapt patch context automatically if GOROOT predates Go 1.27's && !windows build tag.
  patch_tmp="$(mktemp)"
  cp "${PATCH_FILE}" "${patch_tmp}"
  if ! grep -q '&& !windows' "${cpu_other}"; then
    sed -i.bak 's| && !windows||g' "${patch_tmp}"
    rm -f "${patch_tmp}.bak"
  fi

  echo "==> Dry-running Go iOS ARM64 hardware crypto patch against ${goroot_dir}"
  if ! patch --dry-run -d "${goroot_dir}" -p1 --forward --batch < "${patch_tmp}"; then
    rm -f "${patch_tmp}"
    fail_or_warn "go_ios_cpu_features.patch --dry-run failed against ${goroot_dir}."
    return $?
  fi

  echo "==> Applying Go iOS ARM64 hardware crypto patch to ${goroot_dir}"
  if ! patch -d "${goroot_dir}" -p1 --forward --batch < "${patch_tmp}"; then
    rm -f "${patch_tmp}"
    # Rollback guard: never leave cpu_arm64_ios.go alongside an unpatched cpu_arm64_other.go
    # (both would define osInit() on ios/arm64 and fail compilation).
    if grep -q '(!darwin || ios)' "${cpu_other}" && [[ -f "${cpu_ios}" ]]; then
      echo "WARNING: Removing partial ${cpu_ios} to avoid duplicate osInit() symbol." >&2
      rm -f "${cpu_ios}"
    fi
    fail_or_warn "go_ios_cpu_features.patch did not apply cleanly."
    return $?
  fi
  rm -f "${patch_tmp}"

  if ! verify_ios_crypto_patch "${cpu_other}" "${cpu_ios}"; then
    if grep -q '(!darwin || ios)' "${cpu_other}" && [[ -f "${cpu_ios}" ]]; then
      rm -f "${cpu_ios}"
    fi
    fail_or_warn "Go iOS ARM64 hardware crypto patch failed post-apply verification."
    return $?
  fi

  echo "==> Applied and verified Go iOS ARM64 hardware crypto patch (HasAES/HasPMULL/HasSHA1/HasSHA2 enabled)"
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

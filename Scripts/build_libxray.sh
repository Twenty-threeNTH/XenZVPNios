#!/usr/bin/env bash
set -euo pipefail

GOMOBILE_VERSION="${GOMOBILE_VERSION:-v0.1.13}"
IOS_VERSION="${IOS_VERSION:-16.0}"
SINGBOX_VERSION="${SINGBOX_VERSION:-1.14.13}"
GO_BUILD_TAGS="with_gvisor,with_quic,with_utls,with_wireguard"
TARGET="ios/arm64"
WITH_SIMULATOR=0
WITH_MACOS=0
WITH_TVOS=0

for arg in "$@"; do
  case "$arg" in
    --with-simulator)
      WITH_SIMULATOR=1
      ;;
    --with-macos)
      WITH_MACOS=1
      ;;
    --with-tvos)
      WITH_TVOS=1
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 1
      ;;
  esac
done

if [[ "${WITH_SIMULATOR}" == "1" ]]; then
  TARGET="ios,iossimulator"
fi
if [[ "${WITH_MACOS}" == "1" ]]; then
  TARGET="${TARGET},macos/arm64"
fi
if [[ "${WITH_TVOS}" == "1" ]]; then
  TARGET="${TARGET},tvos/arm64"
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BRIDGE_DIR="${REPO_ROOT}/GoXrayBridge"
PATCH_FILE="${REPO_ROOT}/Scripts/go_ios_cpu_features.patch"
OUT_DIR="${REPO_ROOT}/Frameworks"
OUT_XCFRAMEWORK="${OUT_DIR}/LibXray.xcframework"

cd "${BRIDGE_DIR}"

echo "==> Building LibXray.xcframework from GoXrayBridge (Xray-core v26.12.22 + sing-box v${SINGBOX_VERSION}, tags=${GO_BUILD_TAGS}, target=${TARGET}, iosversion=${IOS_VERSION})"
go version
mkdir -p "${OUT_DIR}"

echo "==> Installing sagernet gomobile/gobind ${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gomobile@${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gobind@${GOMOBILE_VERSION}"
export PATH="$(go env GOPATH)/bin:${PATH}"

STAGED_BUILD_ROOT=""
STAGED_GOROOT=""
PATCH_TMP_FILE=""
cleanup_tmp() {
  if [[ -n "${PATCH_TMP_FILE}" && -f "${PATCH_TMP_FILE}" ]]; then
    rm -f "${PATCH_TMP_FILE}"
  fi
  if [[ -n "${STAGED_BUILD_ROOT}" && -d "${STAGED_BUILD_ROOT}" ]]; then
    chmod -R u+w "${STAGED_BUILD_ROOT}" 2>/dev/null || true
    rm -rf "${STAGED_BUILD_ROOT}"
  fi
}
trap cleanup_tmp EXIT

stage_goroot() {
  local source_goroot source_real staged_real active_real
  source_goroot="$(go env GOROOT)"
  if [[ -z "${source_goroot}" || ! -d "${source_goroot}" ]]; then
    echo "ERROR: Could not resolve valid Go GOROOT (got '${source_goroot}')." >&2
    exit 1
  fi

  source_real="$(cd "${source_goroot}" && pwd -P)"
  STAGED_BUILD_ROOT="$(mktemp -d)"
  STAGED_GOROOT="${STAGED_BUILD_ROOT}/goroot"
  echo "==> Cloning Go toolchain from ${source_real} to ${STAGED_GOROOT}"
  cp -RpL "${source_real}" "${STAGED_GOROOT}"
  chmod -R u+w "${STAGED_GOROOT}"

  export GOROOT="${STAGED_GOROOT}"
  export PATH="${STAGED_GOROOT}/bin:${PATH}"
  export GOTOOLCHAIN=local

  staged_real="$(cd "${STAGED_GOROOT}" && pwd -P)"
  active_real="$(cd "$(go env GOROOT)" && pwd -P)"
  if [[ "${active_real}" != "${staged_real}" || "${active_real}" == "${source_real}" ]]; then
    echo "ERROR: Expected active GOROOT to be staged copy (${staged_real}), got ${active_real}." >&2
    exit 1
  fi
  echo "==> Using staged Go toolchain: $(go version) (GOROOT=${active_real})"
}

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
  local goroot_dir cpu_other cpu_ios strict_patch=0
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
  PATCH_TMP_FILE="$(mktemp)"
  cp "${PATCH_FILE}" "${PATCH_TMP_FILE}"
  if ! grep -q '&& !windows' "${cpu_other}"; then
    sed -i.bak 's| && !windows||g' "${PATCH_TMP_FILE}"
    rm -f "${PATCH_TMP_FILE}.bak"
  fi

  echo "==> Dry-running Go iOS ARM64 hardware crypto patch against ${goroot_dir}"
  if ! patch --dry-run -d "${goroot_dir}" -p1 --forward --batch < "${PATCH_TMP_FILE}"; then
    rm -f "${PATCH_TMP_FILE}"
    PATCH_TMP_FILE=""
    fail_or_warn "go_ios_cpu_features.patch --dry-run failed against ${goroot_dir}."
    return $?
  fi

  echo "==> Applying Go iOS ARM64 hardware crypto patch to ${goroot_dir}"
  if ! patch -d "${goroot_dir}" -p1 --forward --batch < "${PATCH_TMP_FILE}"; then
    rm -f "${PATCH_TMP_FILE}"
    PATCH_TMP_FILE=""
    # Rollback guard: never leave cpu_arm64_ios.go alongside an unpatched cpu_arm64_other.go
    # (both would define osInit() on ios/arm64 and fail compilation).
    if grep -q '(!darwin || ios)' "${cpu_other}" && [[ -f "${cpu_ios}" ]]; then
      echo "WARNING: Removing partial ${cpu_ios} to avoid duplicate osInit() symbol." >&2
      rm -f "${cpu_ios}"
    fi
    fail_or_warn "go_ios_cpu_features.patch did not apply cleanly."
    return $?
  fi
  rm -f "${PATCH_TMP_FILE}"
  PATCH_TMP_FILE=""

  if ! verify_ios_crypto_patch "${cpu_other}" "${cpu_ios}"; then
    if grep -q '(!darwin || ios)' "${cpu_other}" && [[ -f "${cpu_ios}" ]]; then
      rm -f "${cpu_ios}"
    fi
    fail_or_warn "Go iOS ARM64 hardware crypto patch failed post-apply verification."
    return $?
  fi

  echo "==> Applied and verified Go iOS ARM64 hardware crypto patch (HasAES/HasPMULL/HasSHA1/HasSHA2 enabled)"
}

apply_ios_http2_memory_patch() {
  local goroot_dir strict_patch=0
  local h2_http2 h2_transport h2_bundle
  if [[ "${CI:-false}" == "true" ]] || [[ "${STRICT_CPU_PATCH:-0}" == "1" ]] || [[ "${STRICT_HTTP2_PATCH:-0}" == "1" ]]; then
    strict_patch=1
  fi

  fail_or_warn() {
    local msg="$1"
    if [[ "${strict_patch}" == "1" ]]; then
      echo "ERROR: ${msg} (strict mode: CI=${CI:-false}, STRICT_CPU_PATCH=${STRICT_CPU_PATCH:-0}, STRICT_HTTP2_PATCH=${STRICT_HTTP2_PATCH:-0})" >&2
      return 1
    fi
    echo "WARNING: ${msg}" >&2
    return 0
  }

  goroot_dir="$(go env GOROOT)"
  h2_http2="${goroot_dir}/src/net/http/internal/http2/http2.go"
  h2_transport="${goroot_dir}/src/net/http/internal/http2/transport.go"
  h2_bundle="${goroot_dir}/src/net/http/h2_bundle.go"

  if [[ -f "${h2_http2}" && -f "${h2_transport}" ]]; then
    echo "==> Clamping Go 1.27+ HTTP/2 memory limits in ${goroot_dir}/src/net/http/internal/http2/"
    if ! python3 - "${h2_http2}" "${h2_transport}" <<'PYEOF'
import pathlib, re, sys

http2_path = pathlib.Path(sys.argv[1])
transport_path = pathlib.Path(sys.argv[2])

h2_text = http2_path.read_text(encoding="utf-8")
tr_text = transport_path.read_text(encoding="utf-8")

def clamp(text, old_pat, new_val, label):
    if re.search(re.escape(new_val), text):
        if re.search(old_pat, text):
            raise RuntimeError(f"{label}: both old and clamped values found")
        return text, False
    new_text, count = re.subn(old_pat, new_val, text, count=2)
    if count != 1:
        raise RuntimeError(f"{label}: expected exactly 1 match, got {count}")
    return new_text, True

h2_new, h2_changed = clamp(
    h2_text,
    r'\bdefaultMaxReadFrameSize\s*=\s*1\s*<<\s*20\b',
    'defaultMaxReadFrameSize = 16 << 10',
    'internal/http2/http2.go defaultMaxReadFrameSize',
)
tr_new, tr_changed = clamp(
    tr_text,
    r'\bconst\s+max\s*=\s*512\s*<<\s*10\b',
    'const max = 64 << 10',
    'internal/http2/transport.go frameScratchBufferLen max',
)

if h2_changed:
    http2_path.write_text(h2_new, encoding="utf-8")
if tr_changed:
    transport_path.write_text(tr_new, encoding="utf-8")

# Post-write verification
h2_final = http2_path.read_text(encoding="utf-8")
tr_final = transport_path.read_text(encoding="utf-8")
assert "defaultMaxReadFrameSize = 16 << 10" in h2_final, "missing clamped defaultMaxReadFrameSize"
assert not re.search(r'\bdefaultMaxReadFrameSize\s*=\s*1\s*<<\s*20\b', h2_final), "unclamped defaultMaxReadFrameSize remains"
assert "const max = 64 << 10" in tr_final, "missing clamped frameScratchBufferLen max"
assert not re.search(r'\bconst\s+max\s*=\s*512\s*<<\s*10\b', tr_final), "unclamped 512 << 10 remains"
state = "applied" if (h2_changed or tr_changed) else "already applied"
print(f"==> Verified GOROOT internal/http2 memory clamp ({state}: 16 KiB frame, 64 KiB upload scratch)")
PYEOF
    then
      fail_or_warn "Failed to apply/verify Go 1.27+ internal/http2 memory clamp in ${goroot_dir}."
      return $?
    fi
    return 0
  fi

  if [[ -f "${h2_bundle}" ]]; then
    echo "==> Clamping legacy Go HTTP/2 memory limits in ${h2_bundle}"
    if ! python3 - "${h2_bundle}" <<'PYEOF'
import pathlib, re, sys

bundle_path = pathlib.Path(sys.argv[1])
text = bundle_path.read_text(encoding="utf-8")

def clamp(src, old_pat, new_val, label):
    if re.search(re.escape(new_val), src):
        if re.search(old_pat, src):
            raise RuntimeError(f"{label}: both old and clamped values found")
        return src, False
    out, count = re.subn(old_pat, new_val, src, count=2)
    if count != 1:
        raise RuntimeError(f"{label}: expected exactly 1 match, got {count}")
    return out, True

text, c1 = clamp(
    text,
    r'\bhttp2defaultMaxReadFrameSize\s*=\s*1\s*<<\s*20\b',
    'http2defaultMaxReadFrameSize = 16 << 10',
    'h2_bundle.go http2defaultMaxReadFrameSize',
)
text, c2 = clamp(
    text,
    r'\bconst\s+max\s*=\s*512\s*<<\s*10\b',
    'const max = 64 << 10',
    'h2_bundle.go frameScratchBufferLen max',
)
if c1 or c2:
    bundle_path.write_text(text, encoding="utf-8")

final = bundle_path.read_text(encoding="utf-8")
assert "http2defaultMaxReadFrameSize = 16 << 10" in final
assert not re.search(r'\bhttp2defaultMaxReadFrameSize\s*=\s*1\s*<<\s*20\b', final)
assert "const max = 64 << 10" in final
assert not re.search(r'\bconst\s+max\s*=\s*512\s*<<\s*10\b', final)
state = "applied" if (c1 or c2) else "already applied"
print(f"==> Verified GOROOT h2_bundle.go memory clamp ({state}: 16 KiB frame, 64 KiB upload scratch)")
PYEOF
    then
      fail_or_warn "Failed to apply/verify legacy h2_bundle.go memory clamp in ${goroot_dir}."
      return $?
    fi
    return 0
  fi

  fail_or_warn "Neither internal/http2 nor h2_bundle.go found in ${goroot_dir}."
  return $?
}

prepare_staged_http2_bridge() {
  local xnet_src xray_src xnet_dst xray_dst bridge_dst
  echo "==> Ensuring Go module cache is populated"
  go mod download

  xnet_src="$(go list -m -f '{{.Dir}}' golang.org/x/net)"
  xray_src="$(go list -m -f '{{.Dir}}' github.com/xtls/xray-core)"
  if [[ -z "${xnet_src}" || ! -d "${xnet_src}" ]]; then
    echo "ERROR: Could not resolve golang.org/x/net directory (got '${xnet_src}')." >&2
    exit 1
  fi
  if [[ -z "${xray_src}" || ! -d "${xray_src}" ]]; then
    echo "ERROR: Could not resolve github.com/xtls/xray-core directory (got '${xray_src}')." >&2
    exit 1
  fi
  if [[ -z "${STAGED_BUILD_ROOT}" || ! -d "${STAGED_BUILD_ROOT}" ]]; then
    STAGED_BUILD_ROOT="$(mktemp -d)"
  fi

  bridge_dst="${STAGED_BUILD_ROOT}/GoXrayBridge"
  xnet_dst="${STAGED_BUILD_ROOT}/xnet"
  xray_dst="${STAGED_BUILD_ROOT}/xray-core"

  cp -R "${BRIDGE_DIR}" "${bridge_dst}"
  cp -R "${xnet_src}" "${xnet_dst}"
  cp -R "${xray_src}" "${xray_dst}"
  chmod -R u+w "${STAGED_BUILD_ROOT}"

  # Clamp golang.org/x/net/http2 (used by masque & nameserver_quic) and
  # github.com/xtls/xray-core/common/http2 (used by splithttp / XHTTP).
  # Note: xray-core/common/http2/transport.go already clamps streaming scratch
  # buffers to minMaxFrameSize - frameHeaderLen (~16 KiB) and known-length to 128 KiB.
  python3 - "${xnet_dst}/http2/http2.go" "${xnet_dst}/http2/transport.go" "${xray_dst}/common/http2/http2.go" "${bridge_dst}/go.mod" "${xnet_dst}" "${xray_dst}" <<'PYEOF'
import json, pathlib, re, sys

xnet_h2 = pathlib.Path(sys.argv[1])
xnet_tr = pathlib.Path(sys.argv[2])
xray_h2 = pathlib.Path(sys.argv[3])
gomod = pathlib.Path(sys.argv[4])
xnet_dst, xray_dst = sys.argv[5], sys.argv[6]

def clamp_exact(path: pathlib.Path, old_pat: str, new_val: str, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    new_text, count = re.subn(old_pat, new_val, text, count=2)
    if count != 1:
        raise RuntimeError(f"{label}: expected 1 match, got {count}")
    path.write_text(new_text, encoding="utf-8")
    final = path.read_text(encoding="utf-8")
    assert new_val in final and not re.search(old_pat, final), f"{label}: post-write check failed"

clamp_exact(xnet_h2, r'\bdefaultMaxReadFrameSize\s*=\s*1\s*<<\s*20\b', 'defaultMaxReadFrameSize = 16 << 10', 'x/net/http2/http2.go')
clamp_exact(xnet_tr, r'\bconst\s+max\s*=\s*512\s*<<\s*10\b', 'const max = 64 << 10', 'x/net/http2/transport.go')
clamp_exact(xray_h2, r'\bdefaultMaxReadFrameSize\s*=\s*1\s*<<\s*20\b', 'defaultMaxReadFrameSize = 16 << 10', 'xray-core/common/http2/http2.go')

gomod_text = gomod.read_text(encoding="utf-8")
gomod_text += (
    f"\nreplace golang.org/x/net => {json.dumps(xnet_dst)}\n"
    f"replace github.com/xtls/xray-core => {json.dumps(xray_dst)}\n"
)
gomod.write_text(gomod_text, encoding="utf-8")
print("==> Clamped staged x/net/http2 (16 KiB frame, 64 KiB scratch) and xray-core/common/http2 (16 KiB frame)")
PYEOF

  STAGED_BRIDGE_DIR="${bridge_dst}"
}

stage_goroot
apply_ios_crypto_patch
apply_ios_http2_memory_patch
prepare_staged_http2_bridge

rm -rf "${OUT_XCFRAMEWORK}"

echo "==> Running gomobile bind for ${TARGET} (tags=${GO_BUILD_TAGS}, release: -trimpath, -s -w -buildid=)"
cd "${STAGED_BRIDGE_DIR}"
GOTOOLCHAIN=local gomobile bind -v \
  -target "${TARGET}" \
  -iosversion "${IOS_VERSION}" \
  -tags "${GO_BUILD_TAGS}" \
  -prefix Lib \
  -trimpath \
  -ldflags="-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=${SINGBOX_VERSION}" \
  -o "${OUT_XCFRAMEWORK}" \
  .

if [[ ! -d "${OUT_XCFRAMEWORK}" ]]; then
  echo "ERROR: Expected ${OUT_XCFRAMEWORK} was not generated." >&2
  exit 1
fi

echo "==> Built ${OUT_XCFRAMEWORK} successfully:"
ls -la "${OUT_XCFRAMEWORK}"

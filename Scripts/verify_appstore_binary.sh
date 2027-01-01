#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ] || [ -z "${1:-}" ]; then
  echo "Usage: $0 <path-to-XenZVPN.app-or-.xcarchive>" >&2
  exit 1
fi

INPUT_PATH="${1%/}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "${INPUT_PATH}" == *.xcarchive ]]; then
  APP_PATH="${INPUT_PATH}/Products/Applications/XenZVPN.app"
elif [ -d "${INPUT_PATH}/Products/Applications/XenZVPN.app" ]; then
  APP_PATH="${INPUT_PATH}/Products/Applications/XenZVPN.app"
else
  APP_PATH="${INPUT_PATH}"
fi

if [ ! -d "${APP_PATH}" ]; then
  echo "ERROR: App bundle not found at ${APP_PATH}" >&2
  exit 1
fi

echo "==> Verifying App Store bundle: ${APP_PATH}"

# 1. Verify PrivacyInfo.xcprivacy exists in all 4 bundles.
PRIVACY_MANIFESTS=(
  "${APP_PATH}/PrivacyInfo.xcprivacy"
  "${APP_PATH}/PlugIns/XenZVPNTunnel.appex/PrivacyInfo.xcprivacy"
  "${APP_PATH}/PlugIns/XenZVPNWidget.appex/PrivacyInfo.xcprivacy"
  "${APP_PATH}/PlugIns/XenZVPNShare.appex/PrivacyInfo.xcprivacy"
)

for manifest in "${PRIVACY_MANIFESTS[@]}"; do
  if [ ! -s "${manifest}" ]; then
    echo "ERROR: Missing or empty PrivacyInfo.xcprivacy: ${manifest}" >&2
    exit 1
  fi
done
echo "[OK] PrivacyInfo.xcprivacy present in all 4 bundles"

# 2. Verify forbidden symbols/strings are absent from XenZVPNTunnel.
TUNNEL_BIN="${APP_PATH}/PlugIns/XenZVPNTunnel.appex/XenZVPNTunnel"
if [ ! -f "${TUNNEL_BIN}" ]; then
  echo "ERROR: Tunnel binary not found at ${TUNNEL_BIN}" >&2
  exit 1
fi

FORBIDDEN_TOKENS=(
  "socket.fileDescriptor"
  "memorystatus_control"
)

TUNNEL_NM="$(nm "${TUNNEL_BIN}")"
TUNNEL_STRINGS="$(strings "${TUNNEL_BIN}")"

for token in "${FORBIDDEN_TOKENS[@]}"; do
  if grep -F -- "${token}" <<< "${TUNNEL_NM}" >/dev/null; then
    echo "ERROR: XenZVPNTunnel binary contains forbidden symbol: ${token}" >&2
    exit 1
  fi
  if grep -F -- "${token}" <<< "${TUNNEL_STRINGS}" >/dev/null; then
    echo "ERROR: XenZVPNTunnel binary contains forbidden string: ${token}" >&2
    exit 1
  fi
done
echo "[OK] Zero forbidden symbols or strings in XenZVPNTunnel"

# 3. Verify captive.apple.com ATS exception and ITSAppUsesNonExemptEncryption in Info.plist.
INFO_PLIST="${APP_PATH}/Info.plist"
if [ ! -f "${INFO_PLIST}" ]; then
  echo "ERROR: Info.plist not found at ${INFO_PLIST}" >&2
  exit 1
fi

python3 - "${INFO_PLIST}" <<'PY'
import plistlib
import sys

plist_path = sys.argv[1]
with open(plist_path, "rb") as f:
    info = plistlib.load(f)

if "ITSAppUsesNonExemptEncryption" not in info or not isinstance(info["ITSAppUsesNonExemptEncryption"], bool):
    sys.exit("ERROR: ITSAppUsesNonExemptEncryption missing or not a boolean in Info.plist")

ats = info.get("NSAppTransportSecurity")
if not isinstance(ats, dict):
    sys.exit("ERROR: NSAppTransportSecurity missing or invalid in Info.plist")

domains = ats.get("NSExceptionDomains")
if not isinstance(domains, dict) or "captive.apple.com" not in domains:
    sys.exit("ERROR: captive.apple.com missing from NSAppTransportSecurity.NSExceptionDomains")

captive = domains["captive.apple.com"]
if not isinstance(captive, dict):
    sys.exit("ERROR: captive.apple.com ATS exception entry is not a dict")

if captive.get("NSExceptionAllowsInsecureHTTPLoads") is not True:
    sys.exit("ERROR: captive.apple.com NSExceptionAllowsInsecureHTTPLoads must be True")

if captive.get("NSIncludesSubdomains") is not False:
    sys.exit("ERROR: captive.apple.com NSIncludesSubdomains must be False")
PY
echo "[OK] Info.plist ATS captive.apple.com exception and ITSAppUsesNonExemptEncryption verified"

# 4. Verify com.apple.developer.ubiquity-kvstore-identifier entitlement.
ENTITLEMENT_KEY="com.apple.developer.ubiquity-kvstore-identifier"
CODESIGN_ENTITLEMENTS=""
if command -v codesign >/dev/null 2>&1; then
  CODESIGN_ENTITLEMENTS="$(codesign -d --entitlements - "${APP_PATH}" 2>/dev/null || true)"
fi

if [ -n "${CODESIGN_ENTITLEMENTS}" ] && grep -q "<dict" <<< "${CODESIGN_ENTITLEMENTS}"; then
  python3 - "${ENTITLEMENT_KEY}" "${CODESIGN_ENTITLEMENTS}" <<'PY'
import plistlib
import sys

key = sys.argv[1]
raw = sys.argv[2]
start = raw.find("<?xml")
if start == -1:
    start = raw.find("<plist")
if start == -1:
    sys.exit("ERROR: Unable to locate XML plist in codesign entitlements output")

data = plistlib.loads(raw[start:].encode("utf-8"))
val = data.get(key)
if not val:
    sys.exit(f"ERROR: Signed app entitlements missing {key}")
PY
  echo "[OK] ${ENTITLEMENT_KEY} present in signed app entitlements"
else
  FALLBACK_ENTITLEMENTS="${REPO_ROOT}/XenZVPN/XenZVPN-AppStore.entitlements"
  if [ ! -f "${FALLBACK_ENTITLEMENTS}" ]; then
    echo "ERROR: Entitlements file not found at ${FALLBACK_ENTITLEMENTS}" >&2
    exit 1
  fi
  python3 - "${FALLBACK_ENTITLEMENTS}" "${ENTITLEMENT_KEY}" <<'PY'
import plistlib
import sys

ent_path, key = sys.argv[1], sys.argv[2]
with open(ent_path, "rb") as f:
    data = plistlib.load(f)
val = data.get(key)
if not val:
    sys.exit(f"ERROR: {ent_path} missing {key}")
PY
  echo "[OK] ${ENTITLEMENT_KEY} present in ${FALLBACK_ENTITLEMENTS} (unsigned build fallback)"
fi

echo "==> App Store binary verification passed"

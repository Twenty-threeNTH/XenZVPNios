#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${REPO_ROOT}"

CONFIGURATION="${CONFIGURATION:-Release}"
BUNDLE_ID="${BUNDLE_ID:-}"
BUILD_DIR="${REPO_ROOT}/build"
DIST_DIR="${REPO_ROOT}/dist"
ARCHIVE_PATH="${BUILD_DIR}/XenZVPN.xcarchive"
PAYLOAD_DIR="${BUILD_DIR}/Payload"
IPA_PATH="${DIST_DIR}/XenZVPN.ipa"

if [[ -n "${BUNDLE_ID}" ]]; then
  if [[ ! "${BUNDLE_ID}" =~ ^[A-Za-z0-9.-]+$ ]]; then
    echo "ERROR: Invalid BUNDLE_ID '${BUNDLE_ID}'. Allowed characters: A-Z, a-z, 0-9, '.', '-'." >&2
    exit 1
  fi
  BASE_XCCONFIG_BACKUP="$(mktemp)"
  cp Config/Base.xcconfig "${BASE_XCCONFIG_BACKUP}"
  restore_base_xcconfig() {
    if [[ -n "${BASE_XCCONFIG_BACKUP:-}" && -f "${BASE_XCCONFIG_BACKUP}" ]]; then
      cp "${BASE_XCCONFIG_BACKUP}" Config/Base.xcconfig
      rm -f "${BASE_XCCONFIG_BACKUP}"
    fi
  }
  trap restore_base_xcconfig EXIT
  echo "==> Overriding BASE_BUNDLE_IDENTIFIER to ${BUNDLE_ID}"
  sed -i '' "s|^BASE_BUNDLE_IDENTIFIER = .*|BASE_BUNDLE_IDENTIFIER = ${BUNDLE_ID}|" Config/Base.xcconfig
fi

RESOLVED_BUNDLE_ID="$(grep '^BASE_BUNDLE_IDENTIFIER' Config/Base.xcconfig | head -n1 | cut -d'=' -f2 | tr -d '[:space:]')"
echo "==> Using BASE_BUNDLE_IDENTIFIER=${RESOLVED_BUNDLE_ID}"

if [[ ! -d "Frameworks/LibXray.xcframework" ]]; then
  echo "ERROR: Frameworks/LibXray.xcframework is missing. Run Scripts/build_libxray.sh first." >&2
  exit 1
fi

echo "==> Generating Xcode project via XcodeGen"
xcodegen generate

rm -rf "${BUILD_DIR}" "${DIST_DIR}"
mkdir -p "${BUILD_DIR}" "${DIST_DIR}" "${PAYLOAD_DIR}"

echo "==> Archiving XenZVPN (${CONFIGURATION}, unsigned generic/platform=iOS)"
xcodebuild archive \
  -project XenZVPN.xcodeproj \
  -scheme XenZVPN \
  -configuration "${CONFIGURATION}" \
  -destination "generic/platform=iOS" \
  -archivePath "${ARCHIVE_PATH}" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGNING_STYLE=Manual

APP_SRC="${ARCHIVE_PATH}/Products/Applications/XenZVPN.app"
APP_DST="${PAYLOAD_DIR}/XenZVPN.app"
if [[ ! -d "${APP_SRC}" ]]; then
  echo "ERROR: Archived app not found at ${APP_SRC}" >&2
  exit 1
fi

cp -R "${APP_SRC}" "${APP_DST}"

EXT_BIN="${APP_DST}/PlugIns/XenZVPNTunnel.appex/XenZVPNTunnel"
WIDGET_BIN="${APP_DST}/PlugIns/XenZVPNWidget.appex/XenZVPNWidget"
SHARE_BIN="${APP_DST}/PlugIns/XenZVPNShare.appex/XenZVPNShare"
APP_BIN="${APP_DST}/XenZVPN"
if [[ ! -f "${EXT_BIN}" ]]; then
  echo "ERROR: Extension binary not found at ${EXT_BIN}" >&2
  exit 1
fi
if [[ ! -f "${WIDGET_BIN}" ]]; then
  echo "ERROR: Widget extension binary not found at ${WIDGET_BIN}" >&2
  exit 1
fi
if [[ ! -f "${SHARE_BIN}" ]]; then
  echo "ERROR: Share extension binary not found at ${SHARE_BIN}" >&2
  exit 1
fi

# Verify Apple Privacy Manifests exist in app and all 3 extensions
for manifest in \
  "${APP_DST}/PrivacyInfo.xcprivacy" \
  "${APP_DST}/PlugIns/XenZVPNTunnel.appex/PrivacyInfo.xcprivacy" \
  "${APP_DST}/PlugIns/XenZVPNWidget.appex/PrivacyInfo.xcprivacy" \
  "${APP_DST}/PlugIns/XenZVPNShare.appex/PrivacyInfo.xcprivacy"; do
  if [[ ! -f "${manifest}" ]]; then
    echo "ERROR: Missing PrivacyInfo.xcprivacy at ${manifest}" >&2
    exit 1
  fi
done
echo "==> Verified PrivacyInfo.xcprivacy in app, tunnel, widget, and share bundles"

# Resolve entitlements templates for ldid (TrollStore / pseudo-signed IPA)
RESOLVED_APP_ENT="${BUILD_DIR}/app.entitlements"
RESOLVED_EXT_ENT="${BUILD_DIR}/tunnel.entitlements"
RESOLVED_WIDGET_ENT="${BUILD_DIR}/widget.entitlements"
RESOLVED_SHARE_ENT="${BUILD_DIR}/share.entitlements"
sed "s|__BASE_BUNDLE_IDENTIFIER__|${RESOLVED_BUNDLE_ID}|g" Scripts/entitlements-trollstore-app.plist > "${RESOLVED_APP_ENT}"
sed "s|__BASE_BUNDLE_IDENTIFIER__|${RESOLVED_BUNDLE_ID}|g" Scripts/entitlements-trollstore-tunnel.plist > "${RESOLVED_EXT_ENT}"
sed "s|__BASE_BUNDLE_IDENTIFIER__|${RESOLVED_BUNDLE_ID}|g" Scripts/entitlements-trollstore-widget.plist > "${RESOLVED_WIDGET_ENT}"
sed "s|__BASE_BUNDLE_IDENTIFIER__|${RESOLVED_BUNDLE_ID}|g" Scripts/entitlements-trollstore-share.plist > "${RESOLVED_SHARE_ENT}"

echo "==> Embedding TrollStore entitlements with ldid"
ldid -S"${RESOLVED_EXT_ENT}" "${EXT_BIN}"
ldid -S"${RESOLVED_WIDGET_ENT}" "${WIDGET_BIN}"
ldid -S"${RESOLVED_SHARE_ENT}" "${SHARE_BIN}"
ldid -S"${RESOLVED_APP_ENT}" "${APP_BIN}"

echo "==> Packaging ${IPA_PATH}"
(
  cd "${BUILD_DIR}"
  zip -qry "${IPA_PATH}" Payload
)

shasum -a 256 "${IPA_PATH}" > "${IPA_PATH}.sha256"

echo "==> Verifying XenZVPN.ipa contents and entitlements"
IPA_LISTING="$(unzip -l "${IPA_PATH}")"
grep -E "XenZVPN\.app/XenZVPN$|XenZVPNTunnel\.appex/XenZVPNTunnel$|XenZVPNWidget\.appex/XenZVPNWidget$|XenZVPNShare\.appex/XenZVPNShare$" <<< "${IPA_LISTING}"
grep -q "Payload/XenZVPN\.app/PrivacyInfo\.xcprivacy$" <<< "${IPA_LISTING}"
grep -q "Payload/XenZVPN\.app/PlugIns/XenZVPNTunnel\.appex/PrivacyInfo\.xcprivacy$" <<< "${IPA_LISTING}"
grep -q "Payload/XenZVPN\.app/PlugIns/XenZVPNWidget\.appex/PrivacyInfo\.xcprivacy$" <<< "${IPA_LISTING}"
grep -q "Payload/XenZVPN\.app/PlugIns/XenZVPNShare\.appex/PrivacyInfo\.xcprivacy$" <<< "${IPA_LISTING}"

APP_ENT_DUMP="$(ldid -e "${APP_BIN}")"
EXT_ENT_DUMP="$(ldid -e "${EXT_BIN}")"
WIDGET_ENT_DUMP="$(ldid -e "${WIDGET_BIN}")"
SHARE_ENT_DUMP="$(ldid -e "${SHARE_BIN}")"
echo "--- App Entitlements ---"
echo "${APP_ENT_DUMP}"
echo "--- Extension Entitlements ---"
echo "${EXT_ENT_DUMP}"
echo "--- Widget Entitlements ---"
echo "${WIDGET_ENT_DUMP}"
echo "--- Share Extension Entitlements ---"
echo "${SHARE_ENT_DUMP}"

echo "${APP_ENT_DUMP}" | grep -q "packet-tunnel-provider"
echo "${APP_ENT_DUMP}" | grep -q "com.apple.developer.networking.wifi-info"
echo "${APP_ENT_DUMP}" | grep -q "group.${RESOLVED_BUNDLE_ID}"
echo "${EXT_ENT_DUMP}" | grep -q "packet-tunnel-provider"
! echo "${EXT_ENT_DUMP}" | grep -q "com.apple.developer.networking.wifi-info"
echo "${EXT_ENT_DUMP}" | grep -q "group.${RESOLVED_BUNDLE_ID}"
echo "${WIDGET_ENT_DUMP}" | grep -q "packet-tunnel-provider"
echo "${WIDGET_ENT_DUMP}" | grep -q "group.${RESOLVED_BUNDLE_ID}"
echo "${SHARE_ENT_DUMP}" | grep -q "group.${RESOLVED_BUNDLE_ID}"
! echo "${SHARE_ENT_DUMP}" | grep -q "packet-tunnel-provider"
! echo "${SHARE_ENT_DUMP}" | grep -q "com.apple.developer.networking.wifi-info"
! echo "${APP_ENT_DUMP}" | grep -q "platform-application"
! echo "${EXT_ENT_DUMP}" | grep -q "platform-application"
! echo "${WIDGET_ENT_DUMP}" | grep -q "platform-application"
! echo "${SHARE_ENT_DUMP}" | grep -q "platform-application"
! echo "${APP_ENT_DUMP}" | grep -q "TEAMID\."
! echo "${EXT_ENT_DUMP}" | grep -q "TEAMID\."
! echo "${WIDGET_ENT_DUMP}" | grep -q "TEAMID\."
! echo "${SHARE_ENT_DUMP}" | grep -q "TEAMID\."
echo "${EXT_ENT_DUMP}" | grep -q "com.apple.private.memorystatus"
! echo "${APP_ENT_DUMP}" | grep -q "com.apple.private\."
! echo "${WIDGET_ENT_DUMP}" | grep -q "com.apple.private\."
! echo "${SHARE_ENT_DUMP}" | grep -q "com.apple.private\."

# Verify standard & App Store source entitlement plists stay clean for App Store Review
for std_ent in \
  "XenZVPN/XenZVPN.entitlements" \
  "XenZVPN/XenZVPN-AppStore.entitlements" \
  "XenZVPNTunnel/XenZVPNTunnel.entitlements" \
  "XenZVPNWidget/XenZVPNWidget.entitlements" \
  "XenZVPNShare/XenZVPNShare.entitlements"; do
  if [[ ! -f "${std_ent}" ]]; then
    echo "ERROR: Missing entitlement plist ${std_ent}" >&2
    exit 1
  fi
  ! grep -q "com.apple.private\." "${std_ent}"
  ! grep -q "platform-application" "${std_ent}"
  ! grep -q "TEAMID\." "${std_ent}"
done

# Positive assertions for App Store main app entitlements
APPSTORE_ENT="XenZVPN/XenZVPN-AppStore.entitlements"
grep -q "com.apple.developer.ubiquity-kvstore-identifier" "${APPSTORE_ENT}"
grep -q "packet-tunnel-provider" "${APPSTORE_ENT}"
grep -q "keychain-access-groups" "${APPSTORE_ENT}"
grep -q "com.apple.security.application-groups" "${APPSTORE_ENT}"

# Negative assertions ensuring unused wifi-info is absent from tunnel entitlements
! grep -q "com.apple.developer.networking.wifi-info" "XenZVPNTunnel/XenZVPNTunnel.entitlements"
! grep -q "com.apple.developer.networking.wifi-info" "Scripts/entitlements-trollstore-tunnel.plist"
echo "==> Verified App Store & standard entitlements (positive keys, zero private/platform/TEAMID keys, no tunnel wifi-info)"

echo "==> SUCCESS: Created ${IPA_PATH}"
cat "${IPA_PATH}.sha256"

#!/usr/bin/env bash
set -euo pipefail

# Build LDProbe.app from source. Signing is optional (SKIP_CODESIGN=1).
#
# Required for a signed development build:
#   BUNDLE_ID             e.g. com.example.ldprobe
#   CODESIGN_IDENTITY     e.g. "Apple Development: Your Name (XXXXXXXXXX)"
#   PROVISIONING_PROFILE  path to a .mobileprovision that permits BUNDLE_ID
#
# Optional:
#   SKIP_CODESIGN=1       build an unsigned .app (compile check only)
#   OUT                   output directory (default: ./build)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${OUT:-$ROOT/build}"
APP="$OUT/LDProbe.app"
BUNDLE_ID="${BUNDLE_ID:-com.example.ldprobe}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

rm -rf "$APP"
mkdir -p "$APP"
SRC="$ROOT/poc/LDProbe"
cp "$SRC/Info.plist" "$APP/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID" "$APP/Info.plist"
/usr/libexec/PlistBuddy -c "Add :UIDeviceFamily array" "$APP/Info.plist"
/usr/libexec/PlistBuddy -c "Add :UIDeviceFamily:0 integer 1" "$APP/Info.plist"
/usr/libexec/PlistBuddy -c "Add :UIDeviceFamily:1 integer 2" "$APP/Info.plist"

if grep -q '\$(' "$APP/Info.plist"; then
  echo "error: unexpanded build setting left in $APP/Info.plist" >&2
  exit 1
fi

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
xcrun --sdk iphoneos swiftc \
  -swift-version 5 \
  -parse-as-library \
  -module-name LDProbe \
  -target arm64-apple-ios17.0 \
  -O \
  -sdk "$SDK" \
  -framework UIKit \
  -framework Foundation \
  "$SRC/ProbeApp.swift" \
  -o "$APP/LDProbe"

if [[ "${SKIP_CODESIGN:-0}" == "1" ]]; then
  echo "Built unsigned app: $APP"
  exit 0
fi

: "${CODESIGN_IDENTITY:?Set CODESIGN_IDENTITY or SKIP_CODESIGN=1}"
: "${PROVISIONING_PROFILE:?Set PROVISIONING_PROFILE or SKIP_CODESIGN=1}"
cp "$PROVISIONING_PROFILE" "$APP/embedded.mobileprovision"

# Decode profile & expand wildcard entitlements inside a temporary directory so
# Team IDs / provisioned UDIDs are never left behind in $OUT.
security cms -D -i "$PROVISIONING_PROFILE" > "$TMP_DIR/profile.plist"
python3 - "$TMP_DIR/profile.plist" "$TMP_DIR/entitlements.plist" "$BUNDLE_ID" <<'PY'
import plistlib
import sys

profile_path, out_path, bundle_id = sys.argv[1], sys.argv[2], sys.argv[3]
with open(profile_path, "rb") as f:
    profile = plistlib.load(f)

entitlements = dict(profile.get("Entitlements", {}))
app_id = entitlements.get("application-identifier")
if isinstance(app_id, str) and app_id.endswith(".*"):
    prefix = app_id[:-2]
    entitlements["application-identifier"] = f"{prefix}.{bundle_id}"

groups = entitlements.get("keychain-access-groups")
if isinstance(groups, list):
    expanded = []
    for group in groups:
        if isinstance(group, str) and group.endswith(".*"):
            expanded.append(f"{group[:-2]}.{bundle_id}")
        else:
            expanded.append(group)
    entitlements["keychain-access-groups"] = expanded

with open(out_path, "wb") as f:
    plistlib.dump(entitlements, f, fmt=plistlib.FMT_XML)
PY

codesign --force --sign "$CODESIGN_IDENTITY" --entitlements "$TMP_DIR/entitlements.plist" --timestamp=none "$APP"
echo "Built and signed app: $APP"

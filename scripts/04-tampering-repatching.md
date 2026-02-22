# 04 — Tampering & Repatching Guide

> Inject Frida Gadget into an iOS IPA and re-sign it for side-loading.
> This proves the app lacks integrity verification (code-signature validation,
> checksum checks, anti-tamper controls).

## Overview

| Step | Action | Tool |
|------|--------|------|
| 1 | Obtain the IPA | iTunes / Apple Configurator / ipatool |
| 2 | Unpack and inspect | `unzip`, `otool` |
| 3 | Inject Frida Gadget | `insert_dylib` or manual `LC_LOAD_DYLIB` |
| 4 | Re-sign | `codesign` / `ldid` |
| 5 | Install | Sideloadly / `ios-deploy` |
| 6 | Verify | Frida attaches to the repackaged app |

---

## Prerequisites

```bash
# Install tools (macOS)
brew install ldid insert_dylib ideviceinstaller

# Download Frida Gadget dylib for your device architecture
# https://github.com/frida/frida/releases
# Example: frida-gadget-<version>-ios-universal.dylib.xz
curl -L -o FridaGadget.dylib.xz \
  "https://github.com/frida/frida/releases/latest/download/frida-gadget-16.7.19-ios-universal.dylib.xz"
xz -d FridaGadget.dylib.xz

# You also need a valid Apple signing identity or a free dev account via Sideloadly
```

---

## Step 1: Obtain the IPA

### Option A — From a jailbroken device

```bash
# SSH into the device
ssh root@<device_ip>

# Find the app container
find /var/containers/Bundle/Application/ -name "*.app" | grep TargetApp

# Copy the .app folder to your Mac
scp -r root@<device_ip>:/var/containers/Bundle/Application/<UUID>/TargetApp.app ./

# Package as IPA
mkdir -p Payload
cp -r TargetApp.app Payload/
zip -r TargetApp.ipa Payload/
```

### Option B — Using ipatool (App Store download)

```bash
ipatool auth login -e your@email.com
ipatool download -b com.example.targetapp -o TargetApp.ipa
```

### Option C — Using Apple Configurator 2

1. Open Apple Configurator 2
2. Connect a device, click **Add** → **Apps** → select the app
3. When it shows "app already exists", the IPA will be cached in:
   `~/Library/Group Containers/K36BKF7T3D.group.com.apple.configurator/Library/Caches/Assets/TemporaryItems/MobileApps/`

---

## Step 2: Unpack and Inspect

```bash
# Unzip the IPA
mkdir workspace && cd workspace
unzip ../TargetApp.ipa

# Identify the main binary
BINARY=$(ls Payload/*.app/ | head -1)
APP_DIR="Payload/$(ls Payload)/"
MAIN_BINARY="${APP_DIR}$(plutil -p "${APP_DIR}Info.plist" | grep CFBundleExecutable | awk -F'"' '{print $4}')"

echo "Main binary: $MAIN_BINARY"

# Check current signing
codesign -dvvv "$APP_DIR"

# Check for anti-tamper indicators
strings "$MAIN_BINARY" | grep -i "integrity\|checksum\|tamper\|signature"
otool -l "$MAIN_BINARY" | grep -A2 LC_CODE_SIGNATURE
```

---

## Step 3: Inject Frida Gadget

### Option A — Using insert_dylib

```bash
# Copy Frida Gadget into the app bundle
cp /path/to/FridaGadget.dylib "${APP_DIR}Frameworks/FridaGadget.dylib"

# Create Frameworks dir if it doesn't exist
mkdir -p "${APP_DIR}Frameworks"

# Inject the load command into the main binary
insert_dylib --strip-codesig --inplace \
  "@rpath/FridaGadget.dylib" "$MAIN_BINARY"

# Verify injection
otool -L "$MAIN_BINARY" | grep Frida
```

### Option B — Manual LC_LOAD_DYLIB with optool

```bash
# Install optool
git clone https://github.com/alexzielenski/optool.git
cd optool && xcodebuild && cd ..

# Inject
./optool/build/Release/optool install -c load -p "@executable_path/Frameworks/FridaGadget.dylib" \
  -t "$MAIN_BINARY"
```

### Gadget Configuration (optional)

Create `FridaGadget.config` alongside the dylib for auto-connect:

```json
{
  "interaction": {
    "type": "listen",
    "address": "0.0.0.0",
    "port": 27042,
    "on_load": "wait"
  }
}
```

Place it at `${APP_DIR}Frameworks/FridaGadget.config`.

---

## Step 4: Re-sign the IPA

### Option A — Using codesign (requires Apple Developer identity)

```bash
# List available signing identities
security find-identity -v -p codesigning

SIGNING_ID="Apple Development: your@email.com (XXXXXXXXXX)"
TEAM_ID="XXXXXXXXXX"

# Generate entitlements from the original binary
codesign -d --entitlements - "$MAIN_BINARY" > entitlements.plist 2>/dev/null

# Sign all frameworks and dylibs first
find "${APP_DIR}Frameworks" -name "*.dylib" -o -name "*.framework" | while read f; do
    codesign --force --sign "$SIGNING_ID" "$f"
done

# Sign the main app
codesign --force --sign "$SIGNING_ID" --entitlements entitlements.plist "$APP_DIR"
```

### Option B — Using ldid (jailbroken device)

```bash
# Sign everything with ldid (no Apple identity needed)
ldid -S "${APP_DIR}Frameworks/FridaGadget.dylib"
ldid -S "$MAIN_BINARY"
```

---

## Step 5: Repackage and Install

### Repackage

```bash
# Create the patched IPA
cd workspace
zip -r ../TargetApp-patched.ipa Payload/
```

### Install with Sideloadly

1. Open **Sideloadly**
2. Drag `TargetApp-patched.ipa` into the window
3. Enter your Apple ID (a free account works for 7-day signing)
4. Click **Start**
5. Trust the developer profile on the device:
   **Settings → General → VPN & Device Management → trust your profile**

### Install via command line

```bash
# Using ios-deploy (USB)
ios-deploy --bundle "${APP_DIR}" --no-wifi

# Using ideviceinstaller
ideviceinstaller -i TargetApp-patched.ipa
```

---

## Step 6: Verify Frida Gadget

```bash
# The app will pause on launch waiting for Frida to connect
# Connect from your Mac:
frida -U Gadget

# Or, if using the "listen" config:
frida -H <device_ip>:27042 Gadget

# Run a quick test
frida -U Gadget -e "console.log('Frida Gadget injection successful!')"
```

---

## Expected Results

| Check | Expected (PASS = vulnerable) |
|-------|------------------------------|
| Gadget loads without crash | App does not verify code signature at runtime |
| Frida connects successfully | No anti-instrumentation checks |
| App functions normally | No integrity/checksum validation |
| Modified binary runs | No binary hash verification |

If the app **detects** the tampering and refuses to run, the RASP control is
effective and the test result is **PASS** (the protection works).

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| App crashes on launch | Check `Console.app` for crash logs; ensure correct arch for Gadget |
| Code signing error | Re-sign with correct entitlements; check provisioning profile |
| Frida can't connect | Verify Gadget config; check firewall/USB connection |
| `insert_dylib` fails | Try `optool` instead; ensure binary isn't encrypted (use `frida-ios-dump` first) |
| App is encrypted | Decrypt first: `frida-ios-dump -u <bundle_id>` on jailbroken device |

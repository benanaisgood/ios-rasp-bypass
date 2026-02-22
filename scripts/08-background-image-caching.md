# 08 — Background Snapshot (Image Caching) Leakage

> Test whether the app leaks sensitive on-screen information via iOS background
> snapshots. When a user presses the Home button, iOS captures a screenshot of
> the current UI state and stores it on disk. If sensitive data is visible, it
> persists as an image file recoverable by anyone with device access.

**OWASP MASTG Reference:** MSTG-STORAGE-9

---

## Background

When an iOS app enters the background, the system takes a **snapshot** of the
current window for the multitasking switcher animation. These snapshots are
saved as PNG files under the app's `Library/SplashBoard/Snapshots/` directory
(iOS 12+) or `Library/Caches/Snapshots/` (older versions).

If the app displays sensitive data (passwords, financial info, personal
documents, health data) at the moment the user leaves, that data is captured
and stored as a plaintext image on the filesystem.

### Why This Matters

- **Physical access:** An attacker with a stolen/seized device can extract
  snapshots via forensic tools (libimobiledevice, idevicebackup2, Cellebrite)
- **iTunes/Finder backups:** Snapshots may be included in unencrypted backups
- **Jailbroken devices:** Direct filesystem access to snapshot files
- **Shared/managed devices:** Other users or MDM administrators may access
  app data

---

## Test Environment

| Requirement | Details |
|-------------|---------|
| Device | Jailbroken iOS device (or Corellium virtual device) |
| Access | SSH / Filza / Terminal on device |
| Tools | Screenshot viewer, `scp`, Frida (optional) |

---

## Step-by-Step Test Procedure

### Step 1: Identify Sensitive Screens

Launch the app and navigate to screens displaying sensitive data:

- Account balance / financial summaries
- Personal details (name, address, SSN, ID numbers)
- Payment card information
- Health / medical records
- Chat messages / private communications
- Authentication tokens or session info
- Any PII (Personally Identifiable Information)

### Step 2: Trigger Background Snapshots

1. Navigate to a screen showing sensitive data
2. **Press the Home button** (or swipe up on Face ID devices) to send the app
   to the background
3. Wait 2–3 seconds for the snapshot to be saved
4. Re-open the app and repeat for each sensitive screen

### Step 3: Locate Snapshot Files on Device

```bash
# SSH into the jailbroken device
ssh root@<device_ip>

# Find the app's data container
APP_ID="com.example.targetapp"
APP_DATA=$(find /var/mobile/Containers/Data/Application/ -name ".com.apple.mobile_container_manager.metadata.plist" \
    -exec grep -l "$APP_ID" {} \; 2>/dev/null | head -1 | xargs dirname)

echo "App data container: $APP_DATA"

# iOS 12+ snapshot location
SNAP_DIR="$APP_DATA/Library/SplashBoard/Snapshots"

# Fallback for older iOS
if [ ! -d "$SNAP_DIR" ]; then
    SNAP_DIR="$APP_DATA/Library/Caches/Snapshots"
fi

# Also check the system-level snapshot store
SYSTEM_SNAP="/var/mobile/Library/SplashBoard/Snapshots/$APP_ID"

echo "App snapshot dir:    $SNAP_DIR"
echo "System snapshot dir: $SYSTEM_SNAP"

# List all snapshot files
echo ""
echo "=== App-level snapshots ==="
find "$SNAP_DIR" -type f \( -name "*.png" -o -name "*.ktx" -o -name "*.jpg" \) -ls 2>/dev/null

echo ""
echo "=== System-level snapshots ==="
find "$SYSTEM_SNAP" -type f \( -name "*.png" -o -name "*.ktx" -o -name "*.jpg" \) -ls 2>/dev/null
```

### Step 4: Extract and Inspect Snapshots

```bash
# Copy snapshots to your Mac for inspection
scp -r root@<device_ip>:"$SNAP_DIR" ./snapshots-app/ 2>/dev/null
scp -r root@<device_ip>:"$SYSTEM_SNAP" ./snapshots-system/ 2>/dev/null

# On macOS, open and visually inspect each image
open ./snapshots-app/*.png 2>/dev/null
open ./snapshots-system/*.png 2>/dev/null

# If the snapshots are in KTX format (compressed texture), convert them:
# Use Xcode's texturetool or a KTX viewer
# Alternatively, check if they render in Preview.app
```

### Step 5: Check for Sensitive Data in Snapshots

For each snapshot image, verify:

| Check | What to Look For |
|-------|-----------------|
| Visible PII | Names, addresses, phone numbers, email addresses |
| Financial data | Account balances, card numbers, transaction details |
| Authentication | Passwords, tokens, OTPs visible on screen |
| Health data | Medical records, test results, prescriptions |
| Conversations | Chat messages, emails with sensitive content |
| Blank/blurred | App properly obscures content (expected behavior) |

### Step 6: Verify Backup Inclusion

```bash
# Create an unencrypted iTunes backup and check if snapshots are included
# On macOS:
idevicebackup2 backup --full ./device_backup/

# Search for snapshot files in the backup
find ./device_backup/ -name "*.png" -path "*/Snapshots/*" -ls
find ./device_backup/ -name "*.ktx" -path "*/Snapshots/*" -ls
```

### Step 7: Frida-Based Verification (Optional)

Check whether the app implements snapshot protection by hooking the
lifecycle methods:

```javascript
// Attach: frida -U -f <bundle_id> -l bg-snapshot-check.js --no-pause

// Hook applicationDidEnterBackground to see if the app overlays a view
var UIApplicationDelegate = ObjC.protocols.UIApplicationDelegate;

var resolver = new ApiResolver("objc");

// Check for applicationDidEnterBackground: implementations
var bgMatches = resolver.enumerateMatches(
    "-[* applicationDidEnterBackground:]"
);
bgMatches.forEach(function (match) {
    Interceptor.attach(match.address, {
        onEnter: function () {
            console.log("[Snapshot] " + match.name + " called");
            console.log("[Snapshot] Check if the app adds a blur/overlay view...");
        },
    });
});

// Check for applicationWillResignActive: implementations
var resignMatches = resolver.enumerateMatches(
    "-[* applicationWillResignActive:]"
);
resignMatches.forEach(function (match) {
    Interceptor.attach(match.address, {
        onEnter: function () {
            console.log("[Snapshot] " + match.name + " called");
        },
    });
});

// Check if the app uses the UIApplication ignoreSnapshotOnNextApplicationLaunch
// or implements viewWillDisappear-based masking
var windowMatches = resolver.enumerateMatches("-[* window]");
console.log("[Snapshot] Monitoring lifecycle methods for snapshot protection...");
console.log("[Snapshot] Press Home to trigger background transition.");
```

---

## Expected Results

| Check | PASS (secure) | FAIL (vulnerable) |
|-------|--------------|-------------------|
| Snapshot content | Blank screen, blur overlay, or splash/logo shown | Sensitive data clearly visible in snapshot image |
| Snapshot on disk | No sensitive data in PNG/KTX files | PII, financial data, or credentials visible |
| Backup inclusion | Snapshots excluded from backup or contain no PII | Sensitive snapshots present in unencrypted backups |
| Multitask switcher | Generic or blurred preview in app switcher | Sensitive data visible when swiping between apps |

---

## Common Protection Mechanisms

Well-secured apps implement one or more of the following:

### 1. Blur overlay on resign active

```swift
// In AppDelegate or SceneDelegate:
func applicationWillResignActive(_ application: UIApplication) {
    let blurEffect = UIBlurEffect(style: .light)
    let blurView = UIVisualEffectView(effect: blurEffect)
    blurView.frame = window?.bounds ?? .zero
    blurView.tag = 999
    window?.addSubview(blurView)
}

func applicationDidBecomeActive(_ application: UIApplication) {
    window?.viewWithTag(999)?.removeFromSuperview()
}
```

### 2. Replace content with splash screen

```swift
func applicationDidEnterBackground(_ application: UIApplication) {
    let splash = UIImageView(image: UIImage(named: "LaunchImage"))
    splash.frame = window?.bounds ?? .zero
    splash.tag = 998
    window?.addSubview(splash)
}
```

### 3. Hide sensitive fields

```swift
func applicationWillResignActive(_ application: UIApplication) {
    sensitiveLabel.isHidden = true
    balanceLabel.text = "****"
}
```

---

## Remediation

For developers — implement background snapshot protection:

1. **Add a blur or overlay view** in `applicationWillResignActive:` or
   `sceneWillResignActive:` and remove it in the corresponding `didBecomeActive`
2. **Hide sensitive UI elements** before the app enters the background
3. **Use `UIApplication.shared.ignoreSnapshotOnNextApplicationLaunch()`** when
   appropriate
4. **Test with the multitasking switcher** to confirm the snapshot shows no PII
5. **Mark sensitive views** with `isHidden = true` in resign-active handlers

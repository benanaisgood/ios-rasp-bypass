# 06 — Keyboard Cache Analysis

> Test whether sensitive input fields (passwords, credit cards, SSNs) disable
> the iOS keyboard cache / autocorrect, preventing predictive text from storing
> sensitive data on disk.

## Background

iOS caches keyboard input in files under:
```
/var/mobile/Library/Keyboard/
```

The predictive text engine (`QuickType`) learns from user input. If a sensitive
field does not set `autocorrectionType = .no` and `secureTextEntry = true`,
typed data (passwords, tokens, card numbers) may persist in the keyboard cache
and be recoverable by an attacker with device access.

**OWASP MASTG Reference:** MSTG-STORAGE-5

---

## Test Environment

| Requirement | Details |
|-------------|---------|
| Device | Jailbroken iOS device (or Corellium) |
| Access | SSH / Filza / Terminal |
| Tools | Frida (optional), file manager |

---

## Step-by-Step Test Procedure

### Step 1: Identify Sensitive Input Fields

1. Launch the target app
2. Navigate to screens with sensitive input:
   - Login (username/password)
   - Registration
   - Payment / credit card entry
   - Personal info (SSN, ID numbers)
   - Search fields that may reveal private queries
3. Note which fields are sensitive

### Step 2: Check Keyboard Behavior (Visual Inspection)

For each sensitive field:

1. Tap the field to open the keyboard
2. **Check for autocorrect suggestions** — if the QuickType bar shows suggestions
   above the keyboard, caching is likely active
3. **Check secure entry** — password fields should show dots (•••) instead of
   plain text; the keyboard should not show QuickType suggestions
4. Type known test strings like `RASP_TEST_KEYWORD_12345`

| Field | QuickType Visible? | Secure Entry? | Result |
|-------|--------------------|---------------|--------|
| Password | No | Yes (dots) | PASS |
| Credit Card | No | No suggestions | PASS |
| Username | Yes (suggestions) | No | FAIL |
| Search | Yes (suggestions) | No | FAIL |

### Step 3: Check Keyboard Cache on Disk

```bash
# SSH into the device
ssh root@<device_ip>

# Navigate to keyboard cache directory
cd /var/mobile/Library/Keyboard/

# List cache files
ls -la

# Key files to inspect:
#   - dynamic-text.dat        — learned words
#   - lexicon.db               — keyboard lexicon database
#   - LocalDictionary          — user-added words

# Search for your test keyword
strings dynamic-text.dat 2>/dev/null | grep -i "RASP_TEST"
strings LocalDictionary 2>/dev/null | grep -i "RASP_TEST"

# Search across all keyboard cache files
find /var/mobile/Library/Keyboard/ -type f -exec strings {} \; | grep -i "RASP_TEST"

# Also check the app's own sandbox for cached text
APP_CONTAINER=$(find /var/mobile/Containers/Data/Application/ -name "*.plist" \
    -exec grep -l "com.example.targetapp" {} \; 2>/dev/null | head -1 | xargs dirname | xargs dirname)
echo "App container: $APP_CONTAINER"
find "$APP_CONTAINER" -name "*.db" -o -name "*.sqlite" | while read db; do
    echo "--- $db ---"
    sqlite3 "$db" ".tables" 2>/dev/null
done
```

### Step 4: Frida-Based Verification (Optional)

Use Frida to check if UITextField properties are configured correctly:

```javascript
// Attach: frida -U -f <bundle_id> -l keyboard-check.js --no-pause

ObjC.choose(ObjC.classes.UITextField, {
    onMatch: function (field) {
        var placeholder = field.placeholder() ? field.placeholder().toString() : "(none)";
        var isSecure = field.isSecureTextEntry();
        var autocorrect = field.autocorrectionType();
        var spellcheck = field.spellCheckingType();
        var smartQuotes = field.smartQuotesType ? field.smartQuotesType() : "N/A";

        // autocorrectionType: 0=Default, 1=No, 2=Yes
        // spellCheckingType:  0=Default, 1=No, 2=Yes
        console.log("─────────────────────────────────────");
        console.log("  Placeholder:     " + placeholder);
        console.log("  SecureTextEntry: " + isSecure);
        console.log("  Autocorrect:     " + autocorrect + (autocorrect === 1 ? " (OFF)" : " (ON)"));
        console.log("  SpellCheck:      " + spellcheck + (spellcheck === 1 ? " (OFF)" : " (ON)"));
    },
    onComplete: function () {
        console.log("─────────────────────────────────────");
        console.log("UITextField scan complete.");
    },
});

// Also check UITextView
ObjC.choose(ObjC.classes.UITextView, {
    onMatch: function (view) {
        var autocorrect = view.autocorrectionType();
        console.log("UITextView autocorrect: " + autocorrect);
    },
    onComplete: function () {},
});
```

### Step 5: Clear and Retest

```bash
# Clear the keyboard cache
rm -f /var/mobile/Library/Keyboard/dynamic-text.dat
rm -f /var/mobile/Library/Keyboard/LocalDictionary

# Restart the app and retype sensitive data
# Then re-check if new cache entries appear
```

---

## Expected Results

| Check | Expected (PASS) | Failure Condition |
|-------|-----------------|-------------------|
| Password fields | `secureTextEntry = true`, no QuickType | Plain text visible, suggestions shown |
| Credit card fields | `autocorrectionType = .no`, no caching | Typed card numbers appear in cache |
| Sensitive search | No keyboard learning | Sensitive queries cached in `dynamic-text.dat` |
| Cache files | No PII found in keyboard cache | Test keywords found in cache files |

---

## Remediation

For developers — ensure all sensitive `UITextField` instances set:

```swift
textField.isSecureTextEntry = true          // For passwords
textField.autocorrectionType = .no          // Disable autocorrect
textField.spellCheckingType = .no           // Disable spell check
textField.autocapitalizationType = .none    // Disable auto-capitalize
textField.smartQuotesType = .no             // Disable smart quotes (iOS 11+)
textField.smartDashesType = .no             // Disable smart dashes (iOS 11+)
textField.textContentType = .oneTimeCode    // Prevents learning (iOS 12+)
```

Or use `secureTextEntry` which disables all keyboard caching automatically.

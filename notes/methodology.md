# iOS RASP Testing Methodology

Step-by-step guide for testing Runtime Application Self-Protection on iOS apps.

---

## Phase 1: Recon

### 1.1 Get the IPA
```bash
# Option A: frida-ios-dump (requires SSH on device)
pip3 install frida-ios-dump
python3 dump.py com.target.app

# Option B: ipainstaller via SSH on device
ssh root@<device-ip>
ipainstaller -b com.target.app -o /tmp/app.ipa

# Option C: Filza on device → navigate to app container → zip IPA
```

### 1.2 Static Analysis
```bash
# Unzip and inspect
unzip app.ipa -d app_extracted/

# Check architectures
file app_extracted/Payload/App.app/App
lipo -info app_extracted/Payload/App.app/App

# Check for PIE, stack canaries, ARC
otool -hv app_extracted/Payload/App.app/App | grep PIE
otool -Iv app_extracted/Payload/App.app/App | grep stack

# List linked libraries
otool -L app_extracted/Payload/App.app/App

# Strings — look for hardcoded keys, URLs, RASP hints
strings app_extracted/Payload/App.app/App | grep -iE "rasp|pin|certif|jailbreak|frida|tamper|integrity"

# Check for known RASP SDKs in Frameworks/
ls app_extracted/Payload/App.app/Frameworks/
```

### 1.3 Identify RASP SDK
| Library/Class Found | SDK |
|---|---|
| `TSKPinningValidator` | TrustKit |
| `AFSecurityPolicy` | AFNetworking |
| `DTAppGuard` | Data Theorem |
| `ApproovService` | Approov |
| `libguardian.dylib` | Guardsquare |
| Custom `checkIntegrity` | Homegrown |

---

## Phase 2: Dynamic Analysis Setup

### 2.1 Device Setup
```bash
# Verify Frida server is running
frida-ls-devices

# List installed apps
frida-ps -Uai

# Find bundle ID
frida-ps -Uai | grep -i target
```

### 2.2 Attach & Explore
```bash
# Basic attach
frida -U com.target.app

# Spawn with no-pause
frida -U -f com.target.app --no-pause

# Load REPL for interactive testing
frida -U com.target.app -e "ObjC.classes.NSBundle.mainBundle().bundleIdentifier()"
```

---

## Phase 3: Bypass Attempts

### 3.1 Jailbreak Detection
1. Run `scripts/jailbreak-bypass.js`
2. Monitor console for `[JB-Bypass]` messages
3. If app still detects JB → use `objection> ios jailbreak simulate`
4. Check if detection is network-side (server validates JB status remotely)

### 3.2 SSL Pinning
1. Set up Burp Suite proxy on your Mac
2. Configure device to use Mac as proxy (Settings → WiFi → Proxy)
3. Run `scripts/ssl-pinning-bypass.js`
4. Check Burp for intercepted traffic
5. If still failing → check for custom `SecTrustEvaluate` callback or OkHttp (React Native)

### 3.3 Anti-Debug
1. Run `scripts/debugger-bypass.js`
2. Try attaching lldb: `lldb -p $(frida-ps -U | grep App | awk '{print $1}')`
3. If app crashes → `ptrace` is likely called very early; use `-f` (spawn) not attach

### 3.4 Anti-Frida
1. Run `scripts/frida-detection-bypass.js` FIRST before any other script
2. If Frida still detected → app may be scanning memory; check for `memory_search`-based detection
3. Try Frida Gadget injection instead of frida-server

### 3.5 Integrity Checks
1. Run `scripts/integrity-bypass.js`
2. Check SHA256 output in console — if app compares a hardcoded hash, you'll see it
3. Use a hex editor (Hex Fiend) to patch the expected hash in the binary

---

## Phase 4: Reporting Findings

### RASP Finding Severity Matrix

| Finding | Severity |
|---|---|
| No jailbreak detection | High |
| Jailbreak detection bypassable with 1 script | Medium |
| No SSL pinning | Critical |
| SSL pinning bypassable | High |
| No anti-debug | Low |
| No integrity checks | Medium |
| Anti-Frida detection absent | Low |

### Report Template
```
Finding: [RASP Control Name]
Severity: [Critical/High/Medium/Low]
Description: The application does not implement [X] or the implementation 
             is trivially bypassable using [tool/technique].
Evidence: [Console output / Burp screenshot]
Impact: An attacker with a jailbroken device can [X].
Recommendation: Implement [hardened SDK / server-side validation / etc.]
```

---

## Tools Reference

| Tool | Install | Purpose |
|---|---|---|
| Frida | `pip3 install frida-tools` | Dynamic instrumentation |
| Objection | `pip3 install objection` | Frida-powered pentest framework |
| frida-ios-dump | `pip3 install frida-ios-dump` | IPA extraction |
| Burp Suite | [portswigger.net](https://portswigger.net) | HTTP/S proxy |
| Hex Fiend | Mac App Store | Binary patching |
| MobSF | Docker | Static + dynamic analysis |
| class-dump | Homebrew | ObjC header extraction |

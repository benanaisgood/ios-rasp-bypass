# iOS RASP Bypass Toolkit

> **Runtime Application Self-Protection (RASP) Security Assessment**
>
> A comprehensive penetration testing toolkit for evaluating iOS application
> runtime protections. Covers jailbreak detection, SSL pinning, binary hardening,
> data leakage, and more — aligned with OWASP MASTG methodology.

## Prerequisites

| Tool | Purpose |
|------|---------|
| [Frida](https://frida.re/) | Dynamic instrumentation |
| [Objection](https://github.com/sensepost/objection) | Runtime exploration |
| [Sideloadly](https://sideloadly.io/) | Side-loading patched IPAs |
| [otool](https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/MachOTopics/) | Mach-O binary inspection |
| macOS with Xcode CLI tools | Shell scripts require `otool`, `codesign`, `plutil` |
| Jailbroken iOS device (or corellium) | Frida server target |

## Quick Start

```bash
# Attach to a running app
frida -U -f com.example.app -l scripts/01-root-detection-bypass.js --no-pause

# Run binary checks
chmod +x scripts/05-binary-checks.sh scripts/07-ats-check.sh
./scripts/05-binary-checks.sh /path/to/App.app/App
./scripts/07-ats-check.sh /path/to/App.app/Info.plist
```

## How to Use

### 1. Setup

> **Windows user?** See the [Windows Setup](#windows-setup) section below.

```bash
# Install Frida on your Mac
pip3 install frida-tools

# Install Frida server on jailbroken device
# Download matching version from: https://github.com/frida/frida/releases
# Copy to device and run:
# scp frida-server root@<device-ip>:/usr/sbin/frida-server
# ssh root@<device-ip> "chmod +x /usr/sbin/frida-server && frida-server &"

# Find your app's bundle ID
frida-ps -Ua
```

### 2. Running Frida Scripts (Tests 01, 02, 03, 09, 10)

```bash
# Spawn app and inject script
frida -U -f com.example.app -l scripts/01-root-detection-bypass.js --no-pause

# Attach to already-running app
frida -U -n "AppName" -l scripts/02-ssl-pinning-bypass.js

# Replace the script name for each test:
# 01-root-detection-bypass.js   → Root/jailbreak detection
# 02-ssl-pinning-bypass.js      → SSL pinning bypass
# 03-runtime-injection.js       → Runtime code injection
# 09-sensitive-info-logs.js     → Log monitoring for sensitive data
# 10-local-storage.js           → Local storage inspection
```

### 3. Running Shell Scripts (Tests 05, 07)

```bash
# Make scripts executable (one-time)
chmod +x scripts/05-binary-checks.sh scripts/07-ats-check.sh

# Test 05 — Check binary protections (PIE, Stack Canary, ARC)
# Extract IPA first: unzip App.ipa -d App/
./scripts/05-binary-checks.sh /path/to/App.app/AppBinary

# Test 07 — Check ATS configuration
./scripts/07-ats-check.sh /path/to/App.app/Info.plist
```

### 4. Manual Guides (Tests 04, 06, 08)

Open the markdown files and follow the step-by-step instructions:

```bash
# Test 04 — Tampering & repatching with Frida Gadget + Sideloadly
open scripts/04-tampering-repatching.md

# Test 06 — Keyboard cache testing
open scripts/06-keyboard-cache.md

# Test 08 — Background snapshot leakage
open scripts/08-background-image-caching.md
```

### 5. Update Results

After running each test, update the **Status** column in the checklist below:
- Change `TODO` → `PASS` if the control is properly implemented
- Change `TODO` → `FAIL` if the control is missing or bypassable
- Add notes in a comment beside the status if needed

---

## Windows Setup

Everything works on Windows — here's what to install:

| Tool | Install |
|------|---------|
| Python 3 | https://python.org |
| Frida | `pip install frida-tools` |
| lief (binary checks) | `pip install lief` |
| Sideloadly | https://sideloadly.io (Windows version available) |

### Running on Windows

```powershell
# Run the interactive runner (PowerShell)
.\run.ps1

# Or run individual Frida scripts manually
frida -U -f com.example.app -l scripts\01-root-detection-bypass.js --no-pause

# Binary checks (Python instead of shell script)
python scripts\05-binary-checks.py C:\path\to\App.ipa

# ATS check (Python instead of shell script)
python scripts\07-ats-check.py C:\path\to\App.ipa
```

> **Note:** The `.sh` shell scripts are macOS only. Use the `.py` equivalents on Windows:
> - `05-binary-checks.sh` → `05-binary-checks.py`
> - `07-ats-check.sh` → `07-ats-check.py`

## Test Case Checklist

| # | Test Name | Script / Guide | Method | Expected Result | Status |
|---|-----------|---------------|--------|-----------------|--------|
| 01 | Root / Jailbreak Detection Bypass | `scripts/01-root-detection-bypass.js` | Frida hooks on common jailbreak-detection APIs, file-existence checks, and sandbox escape tests | App runs normally on jailbroken device without detecting jailbreak | `TODO` |
| 02 | SSL / Certificate Pinning Bypass | `scripts/02-ssl-pinning-bypass.js` | Frida hooks on `NSURLSession`, `SecTrustEvaluate`, and popular pinning libraries | HTTPS traffic is interceptable via proxy (e.g., Burp Suite) | `TODO` |
| 03 | Runtime Code Injection | `scripts/03-runtime-injection.js` | Frida-based method swizzling and Objective-C runtime manipulation | Ability to inject and execute arbitrary code in app process | `TODO` |
| 04 | Tampering & Repatching | `scripts/04-tampering-repatching.md` | Frida Gadget injection + Sideloadly re-signing | Modified IPA installs and runs with instrumentation intact | `TODO` |
| 05 | Binary Protection Checks | `scripts/05-binary-checks.sh` | `otool` inspection for PIE, Stack Canary, ARC | All protections enabled: PIE=true, Canary=true, ARC=true | `TODO` |
| 06 | Keyboard Cache Analysis | `scripts/06-keyboard-cache.md` | Manual testing of keyboard cache on sensitive input fields | Sensitive fields disable autocomplete / no cached suggestions | `TODO` |
| 07 | App Transport Security (ATS) | `scripts/07-ats-check.sh` | `plutil` / `PlistBuddy` inspection of `Info.plist` | `NSAllowsArbitraryLoads` is `false` or absent | `TODO` |
| 08 | Background Snapshot Caching | `scripts/08-background-image-caching.md` | Manual test: background the app while sensitive data is visible | App masks content or shows splash screen on backgrounding | `TODO` |
| 09 | Sensitive Data in Logs | `scripts/09-sensitive-info-logs.js` | Frida hooks on `NSLog`, `os_log`, `os_signpost` | No PII, tokens, or credentials appear in system logs | `TODO` |
| 10 | Local Storage Security | `scripts/10-local-storage.js` | Frida hooks on `NSUserDefaults`, Keychain, SQLite, plist APIs | Sensitive data is encrypted or stored in Keychain with appropriate protection class | `TODO` |

## Status Legend

| Badge | Meaning |
|-------|---------|
| `PASS` | Control is properly implemented |
| `FAIL` | Control is missing or bypassable |
| `TODO` | Not yet tested |

## Directory Structure

```
ios-rasp-bypass/
├── README.md                              # This file — master checklist
├── scripts/
│   ├── 01-root-detection-bypass.js        # Frida: jailbreak detection bypass
│   ├── 02-ssl-pinning-bypass.js           # Frida: SSL pinning bypass
│   ├── 03-runtime-injection.js            # Frida: runtime code injection
│   ├── 04-tampering-repatching.md         # Guide: IPA patching with Frida Gadget
│   ├── 05-binary-checks.sh               # Shell: PIE / Canary / ARC checks
│   ├── 06-keyboard-cache.md              # Guide: keyboard cache testing
│   ├── 07-ats-check.sh                   # Shell: ATS configuration audit
│   ├── 08-background-image-caching.md    # Guide: background snapshot leakage
│   ├── 09-sensitive-info-logs.js         # Frida: log hooking for PII
│   └── 10-local-storage.js              # Frida: local storage inspection
```

## References

- [OWASP Mobile Application Security Testing Guide (MASTG)](https://mas.owasp.org/MASTG/)
- [OWASP Mobile Application Security Verification Standard (MASVS)](https://mas.owasp.org/MASVS/)
- [Frida Documentation](https://frida.re/docs/home/)
- [Objection Wiki](https://github.com/sensepost/objection/wiki)

## License

For authorized security testing and educational purposes only.

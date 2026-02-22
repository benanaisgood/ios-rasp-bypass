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

# iOS RASP Bypass Toolkit 🔓

A comprehensive Frida-based toolkit for penetration testers to identify and bypass Runtime Application Self-Protection (RASP) mechanisms in iOS applications.

> **⚠️ Legal Disclaimer:** This toolkit is intended for authorized security testing only. Use only on applications you own or have explicit written permission to test. Unauthorized use against third-party applications may violate laws including the Computer Fraud and Abuse Act (CFAA) and equivalent legislation in your jurisdiction. The authors assume no liability for misuse.

---

## Prerequisites

- Jailbroken iOS device (checkra1n, unc0ver, Palera1n, etc.)
- [Frida](https://frida.re) >= 16.x installed on both your Mac and the device
- `frida-tools` on your Mac: `pip3 install frida-tools`
- `frida-server` running on the jailbroken device (see [setup/device-setup.md](setup/device-setup.md))
- [Objection](https://github.com/sensepost/objection) (optional but recommended): `pip3 install objection`

---

## Installation

```bash
git clone https://github.com/yourhandle/ios-rasp-bypass.git
cd ios-rasp-bypass
pip3 install frida-tools objection
```

---

## Usage

### Basic — inject a single script

```bash
# By app bundle ID (device connected via USB)
frida -U -l scripts/jailbreak-bypass.js com.target.app

# Spawn the app fresh with the script loaded
frida -U -f com.target.app -l scripts/all-bypass.js --no-pause

# By process name
frida -U -n TargetApp -l scripts/ssl-pinning-bypass.js
```

### Nuclear option — load everything

```bash
frida -U -f com.target.app -l scripts/all-bypass.js --no-pause
```

---

## Scripts

| Script | What it bypasses |
|--------|-----------------|
| `jailbreak-bypass.js` | File-based JB detection, `fork()`, `stat()`, `access()`, `/etc/hosts` checks |
| `debugger-bypass.js` | `ptrace`, `sysctl`, anti-debug flags |
| `ssl-pinning-bypass.js` | NSURLSession, AFNetworking, TrustKit, OkHttp |
| `frida-detection-bypass.js` | Port scanning for Frida, library name checks, `DYLD_INSERT_LIBRARIES` |
| `integrity-bypass.js` | Code signing checks, binary hash validation |
| `all-bypass.js` | Master script — loads all of the above |

---

## Methodology

See [notes/methodology.md](notes/methodology.md) for a step-by-step RASP testing methodology.

---

## Resources

- [Frida Docs](https://frida.re/docs/)
- [Objection](https://github.com/sensepost/objection)
- [OWASP Mobile Security Testing Guide](https://owasp.org/www-project-mobile-app-security/)
- [iOS Security Guide](https://support.apple.com/guide/security/welcome/web)

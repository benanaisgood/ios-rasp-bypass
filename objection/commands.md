# Objection Cheatsheet — iOS RASP Testing

Quick reference for `objection` commands during iOS RASP pentests.

## Starting Objection

```bash
# Attach to running app
objection -g com.target.app explore

# Spawn fresh
objection -g com.target.app explore --startup-command "ios sslpinning disable"
```

---

## SSL Pinning

```bash
# Disable SSL pinning (most common — works on NSURLSession, AFNetworking, etc.)
ios sslpinning disable

# With verbose output
ios sslpinning disable --quiet false
```

---

## Jailbreak Detection

```bash
# Simulate non-jailbroken environment
ios jailbreak simulate

# Check what jailbreak paths the app queries
ios monitor jailbreak
```

---

## Anti-Debug

```bash
# Bypass debugger checks
ios hooking search methods ptrace
ios hooking search methods sysctl
```

---

## Heap & Class Inspection

```bash
# List all ObjC classes
ios hooking list classes

# Search for a class
ios hooking list classes | grep -i security

# List methods on a class
ios hooking list methods AFSecurityPolicy

# Watch method calls on a class
ios hooking watch class AFSecurityPolicy

# Watch a specific method
ios hooking watch method "-[AFSecurityPolicy evaluateServerTrust:forDomain:]" --dump-args --dump-return
```

---

## File System

```bash
# List app directories
ios filesystem ls /

# Download a file from the app sandbox
ios filesystem download /var/mobile/Containers/Data/Application/<UUID>/Documents/db.sqlite
```

---

## Keychain

```bash
# Dump keychain items
ios keychain dump

# Dump with raw output
ios keychain dump --json
```

---

## Memory

```bash
# Search memory for strings
memory search "password" --string

# Dump module
memory dump from_base com.target.app

# List modules
ios hooking list modules
```

---

## Cookies & Storage

```bash
# Dump cookies
ios cookies get

# NSUserDefaults
ios nsuserdefaults get
```

---

## Useful One-Liners

```bash
# Full auto bypass on startup
objection -g com.target.app explore --startup-command "ios sslpinning disable; ios jailbreak simulate"

# Dump all class methods matching a pattern
ios hooking list methods <ClassName>

# Watch all methods on a class live
ios hooking watch class <ClassName> --dump-args --dump-backtrace --dump-return
```

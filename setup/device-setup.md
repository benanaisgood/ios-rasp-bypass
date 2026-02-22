# Device Setup — Frida Server on Jailbroken iOS

## Requirements
- Jailbroken device (checkra1n, unc0ver, Palera1n, dopamine, etc.)
- SSH access to device (via NewTerm or OpenSSH from Cydia/Sileo)
- Mac with Frida installed: `pip3 install frida-tools`

---

## Step 1: Find your device architecture

```bash
# On your Mac
frida-ls-devices

# Or check in Cydia/Sileo — look for arm64 or arm64e
```

---

## Step 2: Download frida-server

Go to: https://github.com/frida/frida/releases

Download the correct binary:
- `frida-server-<version>-ios-arm64.xz` → for A12+ devices (arm64e)
- `frida-server-<version>-ios-arm64.xz` → for older devices (arm64)

```bash
# On Mac — decompress
xz -d frida-server-*.xz

# Rename for convenience
mv frida-server-*-ios-arm64 frida-server
```

---

## Step 3: Copy to device via SCP

```bash
# Default SSH credentials: root / alpine (CHANGE THIS!)
scp frida-server root@<device-ip>:/usr/local/bin/frida-server

# Or via USB (if SSH over USB configured)
scp -P 2222 frida-server root@localhost:/usr/local/bin/frida-server
```

---

## Step 4: Set permissions and run

```bash
# SSH into device
ssh root@<device-ip>

# Set executable
chmod +x /usr/local/bin/frida-server

# Run in background
frida-server &

# Or run on a custom port (if 27042 is blocked)
frida-server -l 0.0.0.0:27999 &
```

---

## Step 5: Verify connection

```bash
# On your Mac
frida-ls-devices
# Should show your iOS device

frida-ps -U
# Should list running processes
```

---

## SSH over USB (no WiFi needed)

```bash
# Install iproxy (part of libimobiledevice)
brew install libimobiledevice

# Forward USB port 22 to local port 2222
iproxy 2222 22 &

# SSH via USB
ssh -p 2222 root@localhost

# Frida via USB
frida -U com.target.app
```

---

## Auto-start frida-server on boot (optional)

On device via SSH:

```bash
cat > /Library/LaunchDaemons/re.frida.server.plist << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>re.frida.server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/frida-server</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
EOF

launchctl load /Library/LaunchDaemons/re.frida.server.plist
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `frida-server` crashes immediately | Wrong architecture binary — re-download |
| `Unable to connect` | Check device IP, firewall, frida-server running? |
| `Permission denied` | `chmod +x frida-server` |
| App crashes on attach | Use spawn mode: `frida -U -f bundle.id --no-pause` |
| Frida detected by app | Use `frida-detection-bypass.js` first |
| Port 27042 blocked | Run `frida-server -l 0.0.0.0:PORT` and `frida -U -H 127.0.0.1:PORT` |

---

## Change default SSH password!

```bash
# SSH into device
ssh root@<device-ip>

# Change root password
passwd root
# Enter new password twice

# Change mobile password too
passwd mobile
```

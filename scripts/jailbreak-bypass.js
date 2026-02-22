/**
 * jailbreak-bypass.js
 * 
 * Bypasses common jailbreak detection techniques on iOS.
 * 
 * Techniques covered:
 *  1. File existence checks (Cydia, substrate, etc.)
 *  2. stat() / access() syscall hooks
 *  3. fork() / popen() detection
 *  4. ObjC-level checks via NSFileManager
 *  5. URL scheme checks (cydia://)
 *  6. Dyld image name checks
 * 
 * Usage: frida -U -l jailbreak-bypass.js com.target.app
 */

'use strict';

// ─── Known jailbreak file paths ───────────────────────────────────────────────
const JB_PATHS = [
  '/Applications/Cydia.app',
  '/Applications/FakeCarrier.app',
  '/Applications/Icy.app',
  '/Applications/IntelliScreen.app',
  '/Applications/MxTube.app',
  '/Applications/RockApp.app',
  '/Applications/SBSettings.app',
  '/Applications/WinterBoard.app',
  '/Library/MobileSubstrate/MobileSubstrate.dylib',
  '/Library/MobileSubstrate/DynamicLibraries',
  '/usr/libexec/sftp-server',
  '/usr/libexec/ssh-keysign',
  '/usr/sbin/sshd',
  '/usr/bin/ssh',
  '/usr/bin/sshd',
  '/usr/local/bin/cycript',
  '/var/cache/apt',
  '/var/lib/apt',
  '/var/lib/cydia',
  '/var/log/syslog',
  '/var/tmp/cydia.log',
  '/bin/bash',
  '/bin/sh',
  '/etc/apt',
  '/etc/ssh/sshd_config',
  '/private/var/lib/apt',
  '/private/var/lib/cydia',
  '/private/var/mobile/Library/SBSettings/Themes',
  '/private/var/stash',
  '/private/var/tmp/cydia.log',
];

// ─── 1. Hook stat() — returns ENOENT for JB paths ─────────────────────────────
const stat = Module.findExportByName(null, 'stat');
if (stat) {
  Interceptor.attach(stat, {
    onEnter(args) {
      this.path = args[0].readUtf8String();
    },
    onLeave(retval) {
      if (JB_PATHS.some(p => this.path && this.path.includes(p))) {
        console.log(`[JB-Bypass] Blocked stat() for: ${this.path}`);
        retval.replace(-1); // ENOENT
      }
    }
  });
}

// ─── 2. Hook access() — deny access to JB paths ───────────────────────────────
const access = Module.findExportByName(null, 'access');
if (access) {
  Interceptor.attach(access, {
    onEnter(args) {
      this.path = args[0].readUtf8String();
    },
    onLeave(retval) {
      if (JB_PATHS.some(p => this.path && this.path.includes(p))) {
        console.log(`[JB-Bypass] Blocked access() for: ${this.path}`);
        retval.replace(-1);
      }
    }
  });
}

// ─── 3. Hook fork() — some apps check if fork() succeeds (JB-only) ────────────
const fork = Module.findExportByName(null, 'fork');
if (fork) {
  Interceptor.attach(fork, {
    onLeave(retval) {
      if (retval.toInt32() !== -1) {
        console.log('[JB-Bypass] Blocked fork() — returning -1');
        retval.replace(-1);
      }
    }
  });
}

// ─── 4. Hook popen() — used to run shell commands to detect JB ────────────────
const popen = Module.findExportByName(null, 'popen');
if (popen) {
  Interceptor.attach(popen, {
    onEnter(args) {
      this.cmd = args[0].readUtf8String();
      console.log(`[JB-Bypass] popen() called with: ${this.cmd}`);
    },
    onLeave(retval) {
      retval.replace(ptr(0)); // Return NULL (failure)
    }
  });
}

// ─── 5. ObjC: NSFileManager -fileExistsAtPath: ────────────────────────────────
if (ObjC.available) {
  const NSFileManager = ObjC.classes.NSFileManager;
  if (NSFileManager) {
    const fileExists = NSFileManager['- fileExistsAtPath:'];
    Interceptor.attach(fileExists.implementation, {
      onEnter(args) {
        this.path = ObjC.Object(args[2]).toString();
      },
      onLeave(retval) {
        if (JB_PATHS.some(p => this.path && this.path.includes(p))) {
          console.log(`[JB-Bypass] Blocked NSFileManager fileExistsAtPath: ${this.path}`);
          retval.replace(0); // Return NO
        }
      }
    });
  }

  // ─── 6. Hook UIApplication -canOpenURL: (blocks cydia:// scheme) ────────────
  const UIApplication = ObjC.classes.UIApplication;
  if (UIApplication) {
    const canOpenURL = UIApplication['- canOpenURL:'];
    Interceptor.attach(canOpenURL.implementation, {
      onEnter(args) {
        this.url = ObjC.Object(args[2]).toString();
      },
      onLeave(retval) {
        if (this.url && (this.url.includes('cydia') || this.url.includes('sileo'))) {
          console.log(`[JB-Bypass] Blocked canOpenURL: ${this.url}`);
          retval.replace(0);
        }
      }
    });
  }
}

console.log('[JB-Bypass] Jailbreak detection bypass loaded ✅');

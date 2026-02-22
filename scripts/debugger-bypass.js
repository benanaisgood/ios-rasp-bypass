/**
 * debugger-bypass.js
 * 
 * Bypasses anti-debugging protections on iOS.
 * 
 * Techniques covered:
 *  1. ptrace(PT_DENY_ATTACH) — most common anti-debug trick
 *  2. sysctl() — checks if a debugger is attached (P_TRACED flag)
 *  3. getppid() — sandboxed apps expect ppid=1 (launchd)
 *  4. isatty() — some apps check if stdin/stdout is a TTY
 *  5. raise(SIGSTOP) — some obfuscated apps call this
 * 
 * Usage: frida -U -l debugger-bypass.js com.target.app
 */

'use strict';

// ─── 1. Hook ptrace — deny PT_DENY_ATTACH (request 31) ────────────────────────
// PT_DENY_ATTACH = 31 on iOS/macOS
const ptrace = Module.findExportByName(null, 'ptrace');
if (ptrace) {
  Interceptor.attach(ptrace, {
    onEnter(args) {
      const request = args[0].toInt32();
      if (request === 31) { // PT_DENY_ATTACH
        console.log('[DBG-Bypass] Blocked ptrace(PT_DENY_ATTACH)');
        args[0] = ptr(0); // Replace with PT_TRACE_ME (harmless)
      }
    }
  });
} else {
  console.log('[DBG-Bypass] ptrace not found directly — trying syscall hook');
  // Some apps call ptrace via syscall() to avoid symbol-level hooks
  const syscall = Module.findExportByName(null, 'syscall');
  if (syscall) {
    Interceptor.attach(syscall, {
      onEnter(args) {
        const num = args[0].toInt32();
        const ptrace_syscall = 26; // syscall number for ptrace on iOS
        if (num === ptrace_syscall && args[1].toInt32() === 31) {
          console.log('[DBG-Bypass] Blocked ptrace via syscall()');
          args[1] = ptr(0);
        }
      }
    });
  }
}

// ─── 2. Hook sysctl() — used to detect P_TRACED debugger flag ─────────────────
const sysctl = Module.findExportByName(null, 'sysctl');
if (sysctl) {
  Interceptor.attach(sysctl, {
    onEnter(args) {
      this.namelen = args[1].toInt32();
      // CTL_KERN=1, KERN_PROC=14, KERN_PROC_PID=1 → checking own process info
      if (this.namelen >= 4) {
        const mib0 = args[0].readInt();
        const mib1 = args[0].add(4).readInt();
        if (mib0 === 1 && mib1 === 14) {
          this.isProcessQuery = true;
          this.oldp = args[2]; // Pointer to kinfo_proc struct
        }
      }
    },
    onLeave(retval) {
      if (this.isProcessQuery && this.oldp && !this.oldp.isNull()) {
        // kinfo_proc.kp_proc.p_flag is at offset 32
        // P_TRACED = 0x00000800
        // Clear the P_TRACED bit to hide debugger
        try {
          const flagOffset = 32;
          const flags = this.oldp.add(flagOffset).readU32();
          if (flags & 0x800) {
            console.log('[DBG-Bypass] Cleared P_TRACED flag in sysctl kinfo_proc');
            this.oldp.add(flagOffset).writeU32(flags & ~0x800);
          }
        } catch (_) {}
      }
    }
  });
}

// ─── 3. Hook getppid() — apps may check parent PID ────────────────────────────
// On a normal device, ppid should be 1 (launchd). Debuggers may show different.
const getppid = Module.findExportByName(null, 'getppid');
if (getppid) {
  Interceptor.attach(getppid, {
    onLeave(retval) {
      const ppid = retval.toInt32();
      if (ppid !== 1) {
        console.log(`[DBG-Bypass] getppid() was ${ppid}, spoofing to 1`);
        retval.replace(ptr(1));
      }
    }
  });
}

// ─── 4. ObjC: Some apps use NSProcessInfo environment checks ──────────────────
if (ObjC.available) {
  const NSProcessInfo = ObjC.classes.NSProcessInfo;
  if (NSProcessInfo) {
    const env = NSProcessInfo['- environment'];
    Interceptor.attach(env.implementation, {
      onLeave(retval) {
        // Return empty dict to hide debug environment variables
        const empty = ObjC.classes.NSDictionary.dictionary();
        retval.replace(empty);
        console.log('[DBG-Bypass] Spoofed NSProcessInfo.environment to empty dict');
      }
    });
  }
}

console.log('[DBG-Bypass] Anti-debug bypass loaded ✅');

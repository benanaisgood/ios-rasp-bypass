/**
 * frida-detection-bypass.js
 * 
 * Bypasses anti-Frida and anti-hooking detection on iOS.
 * 
 * Techniques covered:
 *  1. Port 27042 scan detection (default Frida port)
 *  2. Dyld image name checks (FridaGadget, frida-agent)
 *  3. DYLD_INSERT_LIBRARIES environment variable detection
 *  4. _dyld_get_image_name() hooks
 *  5. Memory region scanning for Frida artifacts
 *  6. Symbol name detection (frida_agent_main etc.)
 * 
 * Usage: frida -U -l frida-detection-bypass.js com.target.app
 * Note: Load this FIRST or combine with all-bypass.js
 */

'use strict';

// ─── Strings that betray Frida's presence ─────────────────────────────────────
const FRIDA_SIGNATURES = [
  'frida',
  'FridaGadget',
  'frida-agent',
  'gum-js-loop',
  'gmain',
  'linjector',
  'libfrida',
  '/re.frida.server',
  'frida_agent_main',
];

// ─── 1. Hook _dyld_get_image_name() — hides Frida dylib from image list ───────
const dyld_get_image_name = Module.findExportByName(null, '_dyld_get_image_name');
if (dyld_get_image_name) {
  Interceptor.attach(dyld_get_image_name, {
    onLeave(retval) {
      if (retval.isNull()) return;
      try {
        const name = retval.readUtf8String();
        if (name && FRIDA_SIGNATURES.some(sig => name.toLowerCase().includes(sig.toLowerCase()))) {
          console.log(`[Frida-Bypass] Hiding dyld image: ${name}`);
          retval.replace(Memory.allocUtf8String('/usr/lib/system/libsystem_kernel.dylib'));
        }
      } catch (_) {}
    }
  });
}

// ─── 2. Hook _dyld_image_count() — return a reduced count ─────────────────────
// Some apps iterate all images looking for Frida
const dyld_image_count = Module.findExportByName(null, '_dyld_image_count');
let fridaImageCount = 0;

// Pre-scan to count Frida images so we can subtract them
if (dyld_image_count) {
  const realCount = new NativeFunction(dyld_image_count, 'uint32', [])();
  const getName = new NativeFunction(
    Module.findExportByName(null, '_dyld_get_image_name'),
    'pointer', ['uint32']
  );
  for (let i = 0; i < realCount; i++) {
    try {
      const name = getName(i).readUtf8String();
      if (name && FRIDA_SIGNATURES.some(sig => name.toLowerCase().includes(sig.toLowerCase()))) {
        fridaImageCount++;
      }
    } catch (_) {}
  }

  if (fridaImageCount > 0) {
    Interceptor.attach(dyld_image_count, {
      onLeave(retval) {
        const real = retval.toInt32();
        retval.replace(ptr(real - fridaImageCount));
        console.log(`[Frida-Bypass] _dyld_image_count: ${real} → ${real - fridaImageCount}`);
      }
    });
  }
}

// ─── 3. Block TCP connection to port 27042 (Frida default port) ───────────────
const connect = Module.findExportByName(null, 'connect');
if (connect) {
  Interceptor.attach(connect, {
    onEnter(args) {
      // args[1] is sockaddr*, check sin_port
      try {
        const sockaddr = args[1];
        const family = sockaddr.readU16();
        if (family === 2) { // AF_INET
          const port = sockaddr.add(2).readU16();
          // Frida ports: 27042 (big-endian: 0x699A)
          const hostPort = ((port & 0xFF) << 8) | ((port >> 8) & 0xFF);
          if (hostPort === 27042 || hostPort === 27043) {
            console.log(`[Frida-Bypass] Blocked connect() to port ${hostPort} (Frida)`);
            this.blockConnect = true;
          }
        }
      } catch (_) {}
    },
    onLeave(retval) {
      if (this.blockConnect) {
        retval.replace(ptr(-1)); // ECONNREFUSED
      }
    }
  });
}

// ─── 4. Hide DYLD_INSERT_LIBRARIES from environment ───────────────────────────
const getenv = Module.findExportByName(null, 'getenv');
if (getenv) {
  Interceptor.attach(getenv, {
    onEnter(args) {
      this.key = args[0].readUtf8String();
    },
    onLeave(retval) {
      if (this.key && (
        this.key === 'DYLD_INSERT_LIBRARIES' ||
        this.key === 'DYLD_FRAMEWORK_PATH'
      )) {
        retval.replace(ptr(0)); // Return NULL
        console.log(`[Frida-Bypass] Hid env var: ${this.key}`);
      }
    }
  });
}

// ─── 5. Hook strstr() — blocks string searches for "frida" ────────────────────
// Some apps scan their own memory for "frida" strings
const strstr = Module.findExportByName(null, 'strstr');
if (strstr) {
  Interceptor.attach(strstr, {
    onEnter(args) {
      try {
        const needle = args[1].readUtf8String();
        if (needle && FRIDA_SIGNATURES.some(sig => needle.toLowerCase().includes(sig.toLowerCase()))) {
          this.block = true;
        }
      } catch (_) {}
    },
    onLeave(retval) {
      if (this.block) {
        console.log('[Frida-Bypass] Blocked strstr() Frida search');
        retval.replace(ptr(0));
      }
    }
  });
}

console.log('[Frida-Bypass] Anti-Frida detection bypass loaded ✅');

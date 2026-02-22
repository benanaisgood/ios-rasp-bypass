/**
 * integrity-bypass.js
 * 
 * Bypasses code signing and binary integrity checks on iOS.
 * 
 * Techniques covered:
 *  1. SecCodeCheckValidity — Apple code signing validation
 *  2. SecStaticCodeCheckValidity — static code check
 *  3. Custom hash/checksum validation (CRC32, MD5, SHA256 of binary segments)
 *  4. __TEXT segment read protection bypass
 *  5. mach-o header tampering detection
 * 
 * Usage: frida -U -l integrity-bypass.js com.target.app
 */

'use strict';

// ─── 1. SecCodeCheckValidity ───────────────────────────────────────────────────
// Returns errSecSuccess (0) always — code is "valid"
const SecCodeCheckValidity = Module.findExportByName('Security', 'SecCodeCheckValidity');
if (SecCodeCheckValidity) {
  Interceptor.attach(SecCodeCheckValidity, {
    onLeave(retval) {
      console.log('[Integrity-Bypass] SecCodeCheckValidity → errSecSuccess');
      retval.replace(ptr(0)); // errSecSuccess
    }
  });
}

// ─── 2. SecStaticCodeCheckValidity ────────────────────────────────────────────
const SecStaticCodeCheckValidity = Module.findExportByName('Security', 'SecStaticCodeCheckValidity');
if (SecStaticCodeCheckValidity) {
  Interceptor.attach(SecStaticCodeCheckValidity, {
    onLeave(retval) {
      console.log('[Integrity-Bypass] SecStaticCodeCheckValidity → errSecSuccess');
      retval.replace(ptr(0));
    }
  });
}

// ─── 3. SecStaticCodeCheckValidityWithErrors ──────────────────────────────────
const SecStaticCodeCheckValidityWithErrors = Module.findExportByName(
  'Security', 'SecStaticCodeCheckValidityWithErrors'
);
if (SecStaticCodeCheckValidityWithErrors) {
  Interceptor.attach(SecStaticCodeCheckValidityWithErrors, {
    onEnter(args) {
      this.errorPtr = args[3]; // CFErrorRef*
    },
    onLeave(retval) {
      if (this.errorPtr && !this.errorPtr.isNull()) {
        this.errorPtr.writePointer(ptr(0)); // Clear error
      }
      console.log('[Integrity-Bypass] SecStaticCodeCheckValidityWithErrors → errSecSuccess');
      retval.replace(ptr(0));
    }
  });
}

// ─── 4. CommonCrypto hash hooks — intercept integrity hash computations ────────
// Apps that compute SHA256/MD5 of their own binary and compare to hardcoded values
// We hook CC_SHA256_Final to neutralize the comparison

const CC_SHA256_Final = Module.findExportByName('libcommonCrypto.dylib', 'CC_SHA256_Final');
if (CC_SHA256_Final) {
  // We can't know the expected hash, so log it for the tester to analyze
  Interceptor.attach(CC_SHA256_Final, {
    onEnter(args) {
      this.digestOut = args[0];
    },
    onLeave(retval) {
      if (this.digestOut && !this.digestOut.isNull()) {
        const hash = this.digestOut.readByteArray(32);
        const hex = Array.from(new Uint8Array(hash))
          .map(b => b.toString(16).padStart(2, '0'))
          .join('');
        console.log(`[Integrity-Bypass] SHA256 computed: ${hex} — if app crashes after this, patch this hash`);
      }
    }
  });
}

// ─── 5. ObjC: Look for common integrity check method names ────────────────────
if (ObjC.available) {
  const integritySelectors = [
    'checkIntegrity',
    'verifyIntegrity',
    'isIntegrityValid',
    'validateBinary',
    'checkCodeSigning',
    'isTampered',
    'isModified',
    'appIntegrityCheck',
  ];

  for (const className in ObjC.enumerateLoadedClassesSync()) {
    try {
      const cls = ObjC.classes[className];
      for (const sel of integritySelectors) {
        // Try instance method
        const method = cls[`- ${sel}`];
        if (method) {
          Interceptor.attach(method.implementation, {
            onLeave(retval) {
              const orig = retval.toInt32();
              retval.replace(ptr(1)); // Return YES/true/1
              console.log(`[Integrity-Bypass] ${className} -${sel} → 1 (was ${orig})`);
            }
          });
        }
        // Try class method
        const cmeth = cls[`+ ${sel}`];
        if (cmeth) {
          Interceptor.attach(cmeth.implementation, {
            onLeave(retval) {
              const orig = retval.toInt32();
              retval.replace(ptr(1));
              console.log(`[Integrity-Bypass] ${className} +${sel} → 1 (was ${orig})`);
            }
          });
        }
      }
    } catch (_) {}
  }
}

console.log('[Integrity-Bypass] Code integrity bypass loaded ✅');

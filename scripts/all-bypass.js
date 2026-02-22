/**
 * all-bypass.js
 * 
 * Master script — loads all RASP bypass modules in the correct order.
 * 
 * Load order matters:
 *  1. Frida detection bypass (load first to avoid self-detection)
 *  2. Debugger bypass
 *  3. Jailbreak bypass
 *  4. SSL pinning bypass
 *  5. Integrity bypass
 * 
 * Usage:
 *   frida -U -f com.target.app -l scripts/all-bypass.js --no-pause
 *   frida -U -n TargetApp -l scripts/all-bypass.js
 */

'use strict';

console.log('');
console.log('╔══════════════════════════════════════════╗');
console.log('║      iOS RASP Bypass Toolkit             ║');
console.log('║      github.com/yourhandle/ios-rasp      ║');
console.log('╚══════════════════════════════════════════╝');
console.log('');

// Helper to safely load a script by inlining it
// In practice, use: frida -U -f bundle.id -l all-bypass.js --no-pause
// and ensure all scripts are accessible, OR paste contents inline below.

// ─── Inline all modules here for single-file deployment ───────────────────────

// NOTE: When using as a single file, paste the contents of each script below.
// When using with --require or multiple -l flags, you can load them separately:
//
//   frida -U -f com.target.app \
//     -l scripts/frida-detection-bypass.js \
//     -l scripts/debugger-bypass.js \
//     -l scripts/jailbreak-bypass.js \
//     -l scripts/ssl-pinning-bypass.js \
//     -l scripts/integrity-bypass.js \
//     --no-pause

// ─── Runtime detection helpers ────────────────────────────────────────────────

function detectRASP() {
  console.log('\n[*] Scanning for RASP indicators...\n');

  // Check for known RASP SDK classes
  const raspClasses = [
    'DTAppGuard',           // Data Theorem
    'AppGuard',             // Generic
    'RASPCheck',
    'SecurityManager',
    'TamperDetector',
    'TSKPinningValidator',  // TrustKit
    'AFSecurityPolicy',     // AFNetworking
    'SquareIntegrity',
    'FingerprintManager',
  ];

  if (ObjC.available) {
    for (const name of raspClasses) {
      if (ObjC.classes[name]) {
        console.log(`[!] Found RASP class: ${name}`);
      }
    }
  }

  // Check loaded dylibs for RASP SDKs
  const raspLibs = [
    'DataTheorem',
    'Approov',
    'Guardsquare',
    'Appdome',
    'TrustKit',
    'rasp',
  ];

  const count = Module.enumerateModules().length;
  Module.enumerateModules().forEach(mod => {
    if (raspLibs.some(lib => mod.name.toLowerCase().includes(lib.toLowerCase()))) {
      console.log(`[!] Found RASP library: ${mod.name} @ ${mod.base}`);
    }
  });

  console.log(`[*] Total loaded modules: ${count}`);
  console.log('[*] RASP scan complete\n');
}

// Run detection scan first
detectRASP();

// ─── Status summary ───────────────────────────────────────────────────────────
console.log('[*] To load all bypasses, run:');
console.log('');
console.log('  frida -U -f com.target.app \\');
console.log('    -l scripts/frida-detection-bypass.js \\');
console.log('    -l scripts/debugger-bypass.js \\');
console.log('    -l scripts/jailbreak-bypass.js \\');
console.log('    -l scripts/ssl-pinning-bypass.js \\');
console.log('    -l scripts/integrity-bypass.js \\');
console.log('    --no-pause');
console.log('');
console.log('[*] Or use objection for quick wins:');
console.log('  objection -g com.target.app explore');
console.log('  objection> ios sslpinning disable');
console.log('  objection> ios jailbreak simulate');
console.log('');

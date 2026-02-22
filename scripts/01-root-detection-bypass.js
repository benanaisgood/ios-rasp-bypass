/**
 * 01 — Jailbreak / Root Detection Bypass
 *
 * Hooks common jailbreak-detection techniques used by iOS apps:
 *   1. File-existence checks (Cydia, Sileo, Substrate, etc.)
 *   2. URL-scheme checks (cydia://)
 *   3. Sandbox write tests (write outside sandbox)
 *   4. dylib / environment checks
 *   5. fork() availability
 *   6. Popular framework-level checks (IOSSecuritySuite, DTTJailbreakDetection, etc.)
 *
 * Usage:
 *   frida -U -f <bundle_id> -l 01-root-detection-bypass.js --no-pause
 */

"use strict";

// ─── Configuration ──────────────────────────────────────────────────────────────

const JAILBREAK_PATHS = [
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/Applications/Zebra.app",
    "/Applications/Installer.app",
    "/Applications/Filza.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/libexec/sftp-server",
    "/usr/sbin/frida-server",
    "/usr/bin/cycript",
    "/usr/local/bin/cycript",
    "/usr/lib/libcycript.dylib",
    "/bin/bash",
    "/bin/sh",
    "/bin/zsh",
    "/etc/apt",
    "/etc/apt/sources.list.d",
    "/var/lib/dpkg",
    "/var/lib/cydia",
    "/var/cache/apt",
    "/var/jb",
    "/var/binpack",
    "/private/var/stash",
    "/private/var/lib/apt",
    "/private/var/tmp/cydia.log",
    "/private/var/mobile/Library/SBSettings/Themes",
    "/.installed_unc0ver",
    "/.bootstrapped_electra",
    "/jb/lzma",
    "/jb/offsets.plist",
    "/usr/share/jailbreak/injectme.plist",
    "/Library/MobileSubstrate/DynamicLibraries",
    "/var/mobile/Library/Preferences/com.saurik.Cydia.plist",
];

const JAILBREAK_URL_SCHEMES = [
    "cydia://",
    "sileo://",
    "zbra://",
    "filza://",
    "undecimus://",
    "activator://",
];

// ─── Helpers ────────────────────────────────────────────────────────────────────

function isJailbreakPath(path) {
    if (typeof path !== "string") return false;
    var lower = path.toLowerCase();
    for (var i = 0; i < JAILBREAK_PATHS.length; i++) {
        if (lower.indexOf(JAILBREAK_PATHS[i].toLowerCase()) !== -1) return true;
    }
    // Generic patterns
    if (lower.indexOf("substrate") !== -1) return true;
    if (lower.indexOf("substitute") !== -1) return true;
    if (lower.indexOf("cydia") !== -1) return true;
    if (lower.indexOf("jailbreak") !== -1) return true;
    return false;
}

function isJailbreakURL(url) {
    if (typeof url !== "string") return false;
    var lower = url.toLowerCase();
    for (var i = 0; i < JAILBREAK_URL_SCHEMES.length; i++) {
        if (lower.indexOf(JAILBREAK_URL_SCHEMES[i]) !== -1) return true;
    }
    return false;
}

// ─── 1. NSFileManager — fileExistsAtPath: ───────────────────────────────────────

var NSFileManager = ObjC.classes.NSFileManager;

Interceptor.attach(
    NSFileManager["- fileExistsAtPath:"].implementation,
    {
        onEnter: function (args) {
            this.path = ObjC.Object(args[2]).toString();
        },
        onLeave: function (retval) {
            if (isJailbreakPath(this.path)) {
                console.log("[JB-Bypass] fileExistsAtPath: " + this.path + " → NO");
                retval.replace(0x0);
            }
        },
    }
);

Interceptor.attach(
    NSFileManager["- fileExistsAtPath:isDirectory:"].implementation,
    {
        onEnter: function (args) {
            this.path = ObjC.Object(args[2]).toString();
        },
        onLeave: function (retval) {
            if (isJailbreakPath(this.path)) {
                console.log("[JB-Bypass] fileExistsAtPath:isDirectory: " + this.path + " → NO");
                retval.replace(0x0);
            }
        },
    }
);

// ─── 2. C-level stat / lstat / access ───────────────────────────────────────────

["stat", "lstat", "access", "open"].forEach(function (fname) {
    var addr = Module.findExportByName(null, fname);
    if (addr) {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                this.path = args[0].readUtf8String();
            },
            onLeave: function (retval) {
                if (isJailbreakPath(this.path)) {
                    console.log("[JB-Bypass] " + fname + "(" + this.path + ") → ENOENT");
                    retval.replace(-1);
                }
            },
        });
    }
});

// ─── 3. fork() — should fail in a proper sandbox ────────────────────────────────

var forkAddr = Module.findExportByName(null, "fork");
if (forkAddr) {
    Interceptor.replace(forkAddr, new NativeCallback(function () {
        console.log("[JB-Bypass] fork() → -1 (blocked)");
        return -1;
    }, "int", []));
}

// ─── 4. UIApplication canOpenURL: ───────────────────────────────────────────────

var UIApplication = ObjC.classes.UIApplication;
if (UIApplication) {
    Interceptor.attach(
        UIApplication["- canOpenURL:"].implementation,
        {
            onEnter: function (args) {
                this.url = ObjC.Object(args[2]).toString();
            },
            onLeave: function (retval) {
                if (isJailbreakURL(this.url)) {
                    console.log("[JB-Bypass] canOpenURL: " + this.url + " → NO");
                    retval.replace(0x0);
                }
            },
        }
    );
}

// ─── 5. NSBundle / dylib checks ─────────────────────────────────────────────────

// Hook _dyld_image_count / _dyld_get_image_name to hide suspicious dylibs
var dyldGetImageName = Module.findExportByName(null, "_dyld_get_image_name");
if (dyldGetImageName) {
    Interceptor.attach(dyldGetImageName, {
        onLeave: function (retval) {
            var name = retval.readUtf8String();
            if (name && (
                name.indexOf("FridaGadget") !== -1 ||
                name.indexOf("frida") !== -1 ||
                name.indexOf("substrate") !== -1 ||
                name.indexOf("substitute") !== -1 ||
                name.indexOf("cycript") !== -1
            )) {
                console.log("[JB-Bypass] _dyld_get_image_name hiding: " + name);
                retval.replace(Memory.allocUtf8String("/usr/lib/system/libsystem_c.dylib"));
            }
        },
    });
}

// ─── 6. Environment variable checks ────────────────────────────────────────────

var getenv = Module.findExportByName(null, "getenv");
if (getenv) {
    Interceptor.attach(getenv, {
        onEnter: function (args) {
            this.name = args[0].readUtf8String();
        },
        onLeave: function (retval) {
            if (this.name === "DYLD_INSERT_LIBRARIES" || this.name === "_MSSafeMode") {
                console.log("[JB-Bypass] getenv(" + this.name + ") → NULL");
                retval.replace(ptr(0x0));
            }
        },
    });
}

// ─── 7. Sandbox write test bypass ───────────────────────────────────────────────

// Some apps try writing to /private/jailbreak_test to see if sandbox is intact.
var writeAddr = Module.findExportByName(null, "write");
var openAddr = Module.findExportByName(null, "open");
// Already hooked open above; the -1 return for jailbreak paths covers this case.

// ─── 8. Common framework-level detection (class-name hooking) ───────────────────

var detectionClasses = [
    "DTTJailbreakDetection",
    "JailbreakDetectionVC",
    "IOSSecuritySuite",
    "SFAntiPiracy",
    "JailbreakChecker",
];

detectionClasses.forEach(function (cls) {
    if (ObjC.classes[cls]) {
        var methods = ObjC.classes[cls].$ownMethods;
        methods.forEach(function (method) {
            var lower = method.toLowerCase();
            if (lower.indexOf("jailb") !== -1 || lower.indexOf("detect") !== -1 ||
                lower.indexOf("check") !== -1 || lower.indexOf("rooted") !== -1) {
                Interceptor.attach(
                    ObjC.classes[cls][method].implementation,
                    {
                        onLeave: function (retval) {
                            console.log("[JB-Bypass] " + cls + " " + method + " → false");
                            retval.replace(0x0);
                        },
                    }
                );
            }
        });
    }
});

// ─── 9. Swift IOSSecuritySuite specific hooks ───────────────────────────────────

// IOSSecuritySuite uses static methods; hook by mangled symbol name if present
var resolver = new ApiResolver("objc");
var matches = resolver.enumerateMatches("+[IOSSecuritySuite *]");
matches.forEach(function (m) {
    var name = m.name;
    if (name.indexOf("isJailbroken") !== -1 ||
        name.indexOf("amIJailbroken") !== -1 ||
        name.indexOf("amIRunInEmulator") !== -1 ||
        name.indexOf("amIReverseEngineered") !== -1 ||
        name.indexOf("isDebugged") !== -1) {
        Interceptor.attach(m.address, {
            onLeave: function (retval) {
                console.log("[JB-Bypass] " + name + " → false");
                retval.replace(0x0);
            },
        });
    }
});

console.log("[*] Jailbreak detection bypass loaded — all hooks active.");

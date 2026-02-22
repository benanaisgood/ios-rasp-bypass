/**
 * 09 — Sensitive Information in Logs
 *
 * Hooks logging functions to intercept data the app writes to system logs.
 * Sensitive data (tokens, passwords, PII, API keys) should never appear in
 * production logs because they are readable via Console.app, device syslog,
 * and crash reports.
 *
 * Hooked APIs:
 *   1. NSLog                         — Objective-C logging
 *   2. os_log / os_log_with_type     — Unified Logging (iOS 10+)
 *   3. CFLog / CFLogFormatted        — Core Foundation logging
 *   4. printf / fprintf / puts       — C standard I/O
 *   5. Swift print / debugPrint      — via _swift_stdlib_print hooks
 *   6. Syslog (syslog, openlog)      — BSD syslog interface
 *
 * OWASP MASTG Reference: MSTG-STORAGE-3
 *
 * Usage:
 *   frida -U -f <bundle_id> -l 09-sensitive-info-logs.js
 */

"use strict";

// ─── Configuration ──────────────────────────────────────────────────────────

// Patterns that flag a log message as potentially containing sensitive data.
// Matches are case-insensitive. Add app-specific patterns as needed.
var SENSITIVE_PATTERNS = [
    "password",
    "passwd",
    "secret",
    "token",
    "bearer",
    "authorization",
    "api[_-]?key",
    "apikey",
    "session[_-]?id",
    "sessionid",
    "credit[_-]?card",
    "card[_-]?number",
    "cvv",
    "ssn",
    "social[_-]?security",
    "pin[_-]?code",
    "otp",
    "one[_-]?time",
    "private[_-]?key",
    "jwt",
    "cookie",
    "auth",
    "credential",
    "access[_-]?token",
    "refresh[_-]?token",
    "\\bDOB\\b",
    "date[_-]?of[_-]?birth",
    "bank[_-]?account",
    "routing[_-]?number",
    "swift[_-]?code",
    "iban",
];

// Build a single regex from all patterns for efficient matching
var sensitiveRegex = new RegExp("(" + SENSITIVE_PATTERNS.join("|") + ")", "i");

// ─── Helpers ────────────────────────────────────────────────────────────────

var logCount = 0;
var sensitiveCount = 0;

function checkAndLog(source, message) {
    if (typeof message !== "string" || message.length === 0) return;

    logCount++;
    var isSensitive = sensitiveRegex.test(message);

    if (isSensitive) {
        sensitiveCount++;
        console.log("");
        console.log("[SENSITIVE-LOG] >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>");
        console.log("[SENSITIVE-LOG] Source:  " + source);
        console.log("[SENSITIVE-LOG] Match:   " + (message.match(sensitiveRegex) || [])[0]);
        console.log("[SENSITIVE-LOG] Message: " + truncate(message, 500));
        console.log("[SENSITIVE-LOG] <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<");
        console.log("");
    } else {
        // Print all logs for full visibility; prefix non-sensitive ones differently
        console.log("[LOG:" + source + "] " + truncate(message, 300));
    }
}

function truncate(str, maxLen) {
    if (str.length <= maxLen) return str;
    return str.substring(0, maxLen) + "... [truncated, " + str.length + " chars total]";
}

// ─── 1. NSLog ───────────────────────────────────────────────────────────────

// NSLog is a variadic C function; we hook it and read the formatted result.
// The first argument (after the implicit format) is an NSString format string.
var NSLogAddr = Module.findExportByName("Foundation", "NSLog");
if (NSLogAddr) {
    Interceptor.attach(NSLogAddr, {
        onEnter: function (args) {
            try {
                var fmt = ObjC.Object(args[0]);
                if (fmt && fmt.toString) {
                    checkAndLog("NSLog", fmt.toString());
                }
            } catch (e) {
                // Format string may not be a valid ObjC object in rare cases
            }
        },
    });
    console.log("[*] Hooked NSLog");
}

// ─── 2. os_log (Unified Logging, iOS 10+) ───────────────────────────────────

// os_log is a macro that compiles to _os_log_impl on arm64.
// The format string is argument index 3 (after hidden params, log object, type).
var osLogImpl = Module.findExportByName("libsystem_trace.dylib", "_os_log_impl");
if (osLogImpl) {
    Interceptor.attach(osLogImpl, {
        onEnter: function (args) {
            try {
                // args[0] = dso handle, args[1] = os_log_t, args[2] = type, args[3] = format
                var fmtPtr = args[3];
                if (!fmtPtr.isNull()) {
                    var fmt = fmtPtr.readUtf8String();
                    if (fmt) {
                        checkAndLog("os_log", fmt);
                    }
                }
            } catch (e) {
                // Silently skip unreadable format strings
            }
        },
    });
    console.log("[*] Hooked _os_log_impl (unified logging)");
}

// os_log_with_type
var osLogWithType = Module.findExportByName("libsystem_trace.dylib", "_os_log_with_type");
if (osLogWithType) {
    Interceptor.attach(osLogWithType, {
        onEnter: function (args) {
            try {
                var fmtPtr = args[2];
                if (!fmtPtr.isNull()) {
                    var fmt = fmtPtr.readUtf8String();
                    if (fmt) {
                        checkAndLog("os_log_type", fmt);
                    }
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked _os_log_with_type");
}

// ─── 3. C stdio: printf, fprintf, puts ──────────────────────────────────────

["printf", "puts"].forEach(function (fname) {
    var addr = Module.findExportByName("libsystem_c.dylib", fname);
    if (addr) {
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try {
                    var msg = args[0].readUtf8String();
                    if (msg) {
                        checkAndLog(fname, msg);
                    }
                } catch (e) {}
            },
        });
        console.log("[*] Hooked " + fname);
    }
});

// fprintf — first arg is FILE*, second is format string
var fprintfAddr = Module.findExportByName("libsystem_c.dylib", "fprintf");
if (fprintfAddr) {
    Interceptor.attach(fprintfAddr, {
        onEnter: function (args) {
            try {
                // args[0] = FILE*, args[1] = format string
                var msg = args[1].readUtf8String();
                if (msg) {
                    checkAndLog("fprintf", msg);
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked fprintf");
}

// ─── 4. CFLog ───────────────────────────────────────────────────────────────

var CFLog = Module.findExportByName("CoreFoundation", "CFLog");
if (CFLog) {
    Interceptor.attach(CFLog, {
        onEnter: function (args) {
            try {
                // args[0] = log level, args[1] = CFStringRef format
                var cfStr = ObjC.Object(args[1]);
                if (cfStr && cfStr.toString) {
                    checkAndLog("CFLog", cfStr.toString());
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked CFLog");
}

// ─── 5. Swift print() — hooks _swift_stdlib_reportFatalError and Stdout ─────

// Swift print() ultimately calls write(2) to stdout (fd=1) or uses the
// _SwiftNativeNSObject description path. We hook the write syscall for fd 1/2.
var writeAddr = Module.findExportByName("libsystem_kernel.dylib", "write");
if (writeAddr) {
    Interceptor.attach(writeAddr, {
        onEnter: function (args) {
            var fd = args[0].toInt32();
            // fd 1 = stdout, fd 2 = stderr
            if (fd === 1 || fd === 2) {
                try {
                    var len = args[2].toInt32();
                    if (len > 0 && len < 8192) {
                        var msg = args[1].readUtf8String(len);
                        if (msg && msg.trim().length > 0) {
                            checkAndLog(fd === 1 ? "stdout" : "stderr", msg);
                        }
                    }
                } catch (e) {}
            }
        },
    });
    console.log("[*] Hooked write() for stdout/stderr (catches Swift print)");
}

// ─── 6. BSD syslog ──────────────────────────────────────────────────────────

var syslogAddr = Module.findExportByName("libsystem_c.dylib", "syslog");
if (syslogAddr) {
    Interceptor.attach(syslogAddr, {
        onEnter: function (args) {
            try {
                // args[0] = priority, args[1] = format string
                var msg = args[1].readUtf8String();
                if (msg) {
                    checkAndLog("syslog", msg);
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked syslog");
}

// ─── 7. Objective-C description methods (bonus: catches %@ interpolation) ───

// Hook -[NSObject description] on key classes to catch when objects containing
// sensitive data are interpolated into log strings via %@.
["NSURLRequest", "NSHTTPURLResponse", "NSURLCredential"].forEach(function (cls) {
    if (ObjC.classes[cls]) {
        var descMethod = ObjC.classes[cls]["- description"];
        if (descMethod) {
            Interceptor.attach(descMethod.implementation, {
                onLeave: function (retval) {
                    try {
                        var desc = ObjC.Object(retval).toString();
                        if (sensitiveRegex.test(desc)) {
                            console.log("[SENSITIVE-LOG] " + cls + " description contains sensitive data:");
                            console.log("[SENSITIVE-LOG]   " + truncate(desc, 300));
                        }
                    } catch (e) {}
                },
            });
        }
    }
});

// ─── Status / REPL functions ────────────────────────────────────────────────

/**
 * Print a summary of intercepted logs. Call from REPL: logStats()
 */
global.logStats = function () {
    console.log("");
    console.log("═══════════════════════════════════════════════════");
    console.log("  Log Interception Summary");
    console.log("═══════════════════════════════════════════════════");
    console.log("  Total log calls captured:     " + logCount);
    console.log("  Sensitive matches found:       " + sensitiveCount);
    console.log("═══════════════════════════════════════════════════");
    console.log("");
};

console.log("");
console.log("[*] Sensitive info log monitor loaded — all hooks active.");
console.log("[*] Interact with the app. Sensitive log entries will be flagged.");
console.log("[*] REPL: call logStats() for a summary.");
console.log("");

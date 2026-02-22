/**
 * 10 — Local Data Storage Monitor
 *
 * Hooks local storage APIs to detect sensitive data being persisted insecurely.
 * Monitors reads AND writes so you can see what the app stores and retrieves.
 *
 * Hooked APIs:
 *   1. NSUserDefaults         — get/set for all value types
 *   2. Keychain Services      — SecItemAdd, SecItemCopyMatching, SecItemUpdate
 *   3. SQLite                 — sqlite3_exec, sqlite3_prepare_v2 (queries)
 *   4. NSFileManager / Plist  — NSDictionary/NSArray read/write to plist files
 *   5. Core Data              — NSManagedObjectContext save
 *   6. UIPasteboard           — clipboard read/write (often overlooked)
 *
 * OWASP MASTG Reference: MSTG-STORAGE-1, MSTG-STORAGE-2
 *
 * Usage:
 *   frida -U -f <bundle_id> -l 10-local-storage.js
 */

"use strict";

// ─── Configuration ──────────────────────────────────────────────────────────

// Patterns that flag stored values as potentially sensitive.
var SENSITIVE_PATTERNS = [
    "password",
    "passwd",
    "secret",
    "token",
    "bearer",
    "authorization",
    "api[_-]?key",
    "session[_-]?id",
    "credit[_-]?card",
    "card[_-]?number",
    "cvv",
    "ssn",
    "social[_-]?security",
    "pin[_-]?code",
    "private[_-]?key",
    "jwt",
    "cookie",
    "credential",
    "access[_-]?token",
    "refresh[_-]?token",
    "bank[_-]?account",
    "biometric",
    "encryption[_-]?key",
];

var sensitiveRegex = new RegExp("(" + SENSITIVE_PATTERNS.join("|") + ")", "i");

// ─── Helpers ────────────────────────────────────────────────────────────────

var stats = {
    userDefaults: 0,
    keychain: 0,
    sqlite: 0,
    plist: 0,
    coreData: 0,
    pasteboard: 0,
    sensitiveFindings: 0,
};

function truncate(str, maxLen) {
    if (typeof str !== "string") str = String(str);
    if (str.length <= maxLen) return str;
    return str.substring(0, maxLen) + "... [" + str.length + " chars]";
}

function flagIfSensitive(source, key, value) {
    var keyStr = String(key || "");
    var valStr = String(value || "");
    var combined = keyStr + " " + valStr;

    if (sensitiveRegex.test(combined)) {
        stats.sensitiveFindings++;
        console.log("");
        console.log("[SENSITIVE] >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>");
        console.log("[SENSITIVE] Source: " + source);
        console.log("[SENSITIVE] Key:    " + truncate(keyStr, 200));
        console.log("[SENSITIVE] Value:  " + truncate(valStr, 300));
        console.log("[SENSITIVE] <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<");
        console.log("");
        return true;
    }
    return false;
}

// ─── 1. NSUserDefaults ──────────────────────────────────────────────────────

// Hook all commonly used setters
var defaultsSetters = [
    "- setObject:forKey:",
    "- setBool:forKey:",
    "- setInteger:forKey:",
    "- setFloat:forKey:",
    "- setDouble:forKey:",
    "- setURL:forKey:",
    "- setValue:forKey:",
];

var NSUserDefaults = ObjC.classes.NSUserDefaults;

defaultsSetters.forEach(function (sel) {
    if (NSUserDefaults[sel]) {
        Interceptor.attach(NSUserDefaults[sel].implementation, {
            onEnter: function (args) {
                stats.userDefaults++;
                try {
                    var value, key;
                    if (sel === "- setBool:forKey:" || sel === "- setInteger:forKey:" ||
                        sel === "- setFloat:forKey:" || sel === "- setDouble:forKey:") {
                        value = args[2].toString();
                        key = ObjC.Object(args[3]).toString();
                    } else {
                        value = ObjC.Object(args[2]).toString();
                        key = ObjC.Object(args[3]).toString();
                    }

                    if (!flagIfSensitive("NSUserDefaults SET", key, value)) {
                        console.log("[UserDefaults] SET " + truncate(key, 80) +
                            " = " + truncate(value, 120));
                    }
                } catch (e) {}
            },
        });
    }
});

// Hook getters to see what the app reads
var defaultsGetters = [
    "- objectForKey:",
    "- stringForKey:",
    "- boolForKey:",
    "- integerForKey:",
    "- floatForKey:",
    "- doubleForKey:",
    "- dataForKey:",
    "- arrayForKey:",
    "- dictionaryForKey:",
    "- URLForKey:",
];

defaultsGetters.forEach(function (sel) {
    if (NSUserDefaults[sel]) {
        Interceptor.attach(NSUserDefaults[sel].implementation, {
            onEnter: function (args) {
                try {
                    this.key = ObjC.Object(args[2]).toString();
                } catch (e) {
                    this.key = null;
                }
            },
            onLeave: function (retval) {
                if (!this.key) return;
                stats.userDefaults++;
                try {
                    var value = retval.isNull() ? "(null)" : ObjC.Object(retval).toString();
                    if (!flagIfSensitive("NSUserDefaults GET", this.key, value)) {
                        console.log("[UserDefaults] GET " + truncate(this.key, 80) +
                            " → " + truncate(value, 120));
                    }
                } catch (e) {
                    console.log("[UserDefaults] GET " + truncate(this.key, 80) +
                        " → (primitive: " + retval + ")");
                }
            },
        });
    }
});

console.log("[*] Hooked NSUserDefaults (setters + getters)");

// ─── 2. Keychain Services ───────────────────────────────────────────────────

// Helper to extract readable info from a Keychain query dictionary
function parseKeychainQuery(queryPtr) {
    try {
        var query = ObjC.Object(queryPtr);
        var info = {};

        // Extract common attributes
        var keys = ["kSecClass", "kSecAttrService", "kSecAttrAccount",
                    "kSecAttrLabel", "kSecAttrAccessGroup", "kSecAttrGeneric"];
        var readableKeys = ["class", "service", "account", "label", "group", "generic"];

        for (var i = 0; i < keys.length; i++) {
            try {
                var val = query.objectForKey_(keys[i]);
                if (val && !val.isNull()) {
                    info[readableKeys[i]] = val.toString();
                }
            } catch (e) {}
        }

        // Try extracting kSecValueData (the actual stored value)
        try {
            var valueData = query.objectForKey_("v_Data");
            if (valueData && !valueData.isNull()) {
                var nsData = ObjC.Object(valueData);
                var str = ObjC.classes.NSString.alloc()
                    .initWithData_encoding_(nsData, 4); // NSUTF8StringEncoding
                if (str) {
                    info.valueData = str.toString();
                }
            }
        } catch (e) {}

        return info;
    } catch (e) {
        return { raw: queryPtr.toString() };
    }
}

// SecItemAdd — store new keychain item
var SecItemAdd = Module.findExportByName("Security", "SecItemAdd");
if (SecItemAdd) {
    Interceptor.attach(SecItemAdd, {
        onEnter: function (args) {
            stats.keychain++;
            var info = parseKeychainQuery(args[0]);
            var summary = JSON.stringify(info);
            if (!flagIfSensitive("Keychain ADD", info.service || info.account || "", summary)) {
                console.log("[Keychain] ADD " + truncate(summary, 300));
            }
        },
        onLeave: function (retval) {
            var status = retval.toInt32();
            if (status !== 0) {
                console.log("[Keychain] ADD result: " + status +
                    (status === -25299 ? " (duplicate item)" : ""));
            }
        },
    });
    console.log("[*] Hooked SecItemAdd");
}

// SecItemCopyMatching — read keychain item
var SecItemCopyMatching = Module.findExportByName("Security", "SecItemCopyMatching");
if (SecItemCopyMatching) {
    Interceptor.attach(SecItemCopyMatching, {
        onEnter: function (args) {
            stats.keychain++;
            this.resultPtr = args[1];
            var info = parseKeychainQuery(args[0]);
            this.info = info;
            var summary = JSON.stringify(info);
            if (!flagIfSensitive("Keychain READ", info.service || info.account || "", summary)) {
                console.log("[Keychain] READ query: " + truncate(summary, 300));
            }
        },
        onLeave: function (retval) {
            var status = retval.toInt32();
            if (status === 0 && this.resultPtr && !this.resultPtr.isNull()) {
                try {
                    var resultRef = this.resultPtr.readPointer();
                    if (!resultRef.isNull()) {
                        var result = ObjC.Object(resultRef);
                        var desc = result.toString();
                        flagIfSensitive("Keychain RESULT",
                            this.info.service || this.info.account || "", desc);
                    }
                } catch (e) {}
            }
        },
    });
    console.log("[*] Hooked SecItemCopyMatching");
}

// SecItemUpdate — update keychain item
var SecItemUpdate = Module.findExportByName("Security", "SecItemUpdate");
if (SecItemUpdate) {
    Interceptor.attach(SecItemUpdate, {
        onEnter: function (args) {
            stats.keychain++;
            var query = parseKeychainQuery(args[0]);
            var update = parseKeychainQuery(args[1]);
            var summary = "query=" + JSON.stringify(query) + " update=" + JSON.stringify(update);
            if (!flagIfSensitive("Keychain UPDATE", query.service || query.account || "", summary)) {
                console.log("[Keychain] UPDATE " + truncate(summary, 300));
            }
        },
    });
    console.log("[*] Hooked SecItemUpdate");
}

// SecItemDelete — delete keychain item
var SecItemDelete = Module.findExportByName("Security", "SecItemDelete");
if (SecItemDelete) {
    Interceptor.attach(SecItemDelete, {
        onEnter: function (args) {
            stats.keychain++;
            var info = parseKeychainQuery(args[0]);
            console.log("[Keychain] DELETE " + truncate(JSON.stringify(info), 300));
        },
    });
    console.log("[*] Hooked SecItemDelete");
}

// ─── 3. SQLite ──────────────────────────────────────────────────────────────

// sqlite3_exec — executes SQL directly
var sqlite3Exec = Module.findExportByName("libsqlite3.dylib", "sqlite3_exec");
if (sqlite3Exec) {
    Interceptor.attach(sqlite3Exec, {
        onEnter: function (args) {
            stats.sqlite++;
            try {
                var sql = args[1].readUtf8String();
                if (sql) {
                    if (!flagIfSensitive("SQLite EXEC", "", sql)) {
                        console.log("[SQLite] EXEC: " + truncate(sql, 300));
                    }
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked sqlite3_exec");
}

// sqlite3_prepare_v2 — prepared statements (most common path)
var sqlite3PrepareV2 = Module.findExportByName("libsqlite3.dylib", "sqlite3_prepare_v2");
if (sqlite3PrepareV2) {
    Interceptor.attach(sqlite3PrepareV2, {
        onEnter: function (args) {
            stats.sqlite++;
            try {
                var sql = args[1].readUtf8String();
                if (sql) {
                    if (!flagIfSensitive("SQLite PREPARE", "", sql)) {
                        console.log("[SQLite] PREPARE: " + truncate(sql, 300));
                    }
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked sqlite3_prepare_v2");
}

// sqlite3_open — track which databases are opened
var sqlite3Open = Module.findExportByName("libsqlite3.dylib", "sqlite3_open");
if (sqlite3Open) {
    Interceptor.attach(sqlite3Open, {
        onEnter: function (args) {
            try {
                var path = args[0].readUtf8String();
                if (path) {
                    console.log("[SQLite] OPEN: " + path);
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked sqlite3_open");
}

var sqlite3OpenV2 = Module.findExportByName("libsqlite3.dylib", "sqlite3_open_v2");
if (sqlite3OpenV2) {
    Interceptor.attach(sqlite3OpenV2, {
        onEnter: function (args) {
            try {
                var path = args[0].readUtf8String();
                if (path) {
                    console.log("[SQLite] OPEN_V2: " + path);
                }
            } catch (e) {}
        },
    });
    console.log("[*] Hooked sqlite3_open_v2");
}

// ─── 4. Plist File I/O ──────────────────────────────────────────────────────

// NSDictionary writeToFile:atomically: / writeToURL:error:
var NSDictionary = ObjC.classes.NSDictionary;

if (NSDictionary["- writeToFile:atomically:"]) {
    Interceptor.attach(NSDictionary["- writeToFile:atomically:"].implementation, {
        onEnter: function (args) {
            stats.plist++;
            try {
                var path = ObjC.Object(args[2]).toString();
                var dict = ObjC.Object(args[0]);
                var desc = dict.description().toString();
                if (!flagIfSensitive("Plist WRITE", path, desc)) {
                    console.log("[Plist] WRITE: " + truncate(path, 200));
                }
            } catch (e) {}
        },
    });
}

if (NSDictionary["- writeToURL:error:"]) {
    Interceptor.attach(NSDictionary["- writeToURL:error:"].implementation, {
        onEnter: function (args) {
            stats.plist++;
            try {
                var url = ObjC.Object(args[2]).toString();
                if (!flagIfSensitive("Plist WRITE", url, "")) {
                    console.log("[Plist] WRITE URL: " + truncate(url, 200));
                }
            } catch (e) {}
        },
    });
}

// NSDictionary initWithContentsOfFile: — read plist
if (NSDictionary["- initWithContentsOfFile:"]) {
    Interceptor.attach(NSDictionary["- initWithContentsOfFile:"].implementation, {
        onEnter: function (args) {
            stats.plist++;
            try {
                this.path = ObjC.Object(args[2]).toString();
            } catch (e) {
                this.path = null;
            }
        },
        onLeave: function (retval) {
            if (!this.path) return;
            try {
                if (!retval.isNull()) {
                    var dict = ObjC.Object(retval);
                    var desc = dict.description().toString();
                    if (!flagIfSensitive("Plist READ", this.path, desc)) {
                        console.log("[Plist] READ: " + truncate(this.path, 200));
                    }
                }
            } catch (e) {}
        },
    });
}

// NSArray write/read for plist arrays
var NSArray = ObjC.classes.NSArray;

if (NSArray["- writeToFile:atomically:"]) {
    Interceptor.attach(NSArray["- writeToFile:atomically:"].implementation, {
        onEnter: function (args) {
            stats.plist++;
            try {
                var path = ObjC.Object(args[2]).toString();
                console.log("[Plist] ARRAY WRITE: " + truncate(path, 200));
            } catch (e) {}
        },
    });
}

console.log("[*] Hooked Plist read/write (NSDictionary, NSArray)");

// ─── 5. Core Data ───────────────────────────────────────────────────────────

var NSManagedObjectContext = ObjC.classes.NSManagedObjectContext;
if (NSManagedObjectContext && NSManagedObjectContext["- save:"]) {
    Interceptor.attach(NSManagedObjectContext["- save:"].implementation, {
        onEnter: function (args) {
            stats.coreData++;
            try {
                var ctx = ObjC.Object(args[0]);
                var inserted = ctx.insertedObjects();
                var updated = ctx.updatedObjects();

                console.log("[CoreData] SAVE — inserted: " + inserted.count() +
                    ", updated: " + updated.count());

                // Log inserted objects for sensitive data detection
                var insertEnum = inserted.objectEnumerator();
                var obj;
                while ((obj = insertEnum.nextObject()) !== null) {
                    try {
                        var entity = obj.entity().name().toString();
                        var desc = obj.description().toString();
                        flagIfSensitive("CoreData INSERT (" + entity + ")", entity, desc);
                    } catch (e) {}
                }
            } catch (e) {}
        },
        onLeave: function (retval) {
            var success = retval.toInt32();
            if (!success) {
                console.log("[CoreData] SAVE failed");
            }
        },
    });
    console.log("[*] Hooked NSManagedObjectContext save:");
}

// ─── 6. UIPasteboard (Clipboard) ────────────────────────────────────────────

var UIPasteboard = ObjC.classes.UIPasteboard;
if (UIPasteboard) {
    // Write to clipboard
    if (UIPasteboard["- setString:"]) {
        Interceptor.attach(UIPasteboard["- setString:"].implementation, {
            onEnter: function (args) {
                stats.pasteboard++;
                try {
                    var value = ObjC.Object(args[2]).toString();
                    if (!flagIfSensitive("Pasteboard SET", "string", value)) {
                        console.log("[Pasteboard] SET string: " + truncate(value, 200));
                    }
                } catch (e) {}
            },
        });
    }

    // Read from clipboard
    if (UIPasteboard["- string"]) {
        Interceptor.attach(UIPasteboard["- string"].implementation, {
            onLeave: function (retval) {
                stats.pasteboard++;
                try {
                    if (!retval.isNull()) {
                        var value = ObjC.Object(retval).toString();
                        if (!flagIfSensitive("Pasteboard GET", "string", value)) {
                            console.log("[Pasteboard] GET string: " + truncate(value, 200));
                        }
                    }
                } catch (e) {}
            },
        });
    }

    // setItems (generic pasteboard write)
    if (UIPasteboard["- setItems:"]) {
        Interceptor.attach(UIPasteboard["- setItems:"].implementation, {
            onEnter: function (args) {
                stats.pasteboard++;
                try {
                    var items = ObjC.Object(args[2]).toString();
                    flagIfSensitive("Pasteboard SET items", "items", items);
                    console.log("[Pasteboard] SET items: " + truncate(items, 200));
                } catch (e) {}
            },
        });
    }

    console.log("[*] Hooked UIPasteboard (clipboard read/write)");
}

// ─── Status / REPL functions ────────────────────────────────────────────────

/**
 * Print a summary of intercepted storage operations. Call from REPL: storageStats()
 */
global.storageStats = function () {
    console.log("");
    console.log("═══════════════════════════════════════════════════════════");
    console.log("  Local Storage Monitor — Summary");
    console.log("═══════════════════════════════════════════════════════════");
    console.log("  NSUserDefaults operations:   " + stats.userDefaults);
    console.log("  Keychain operations:          " + stats.keychain);
    console.log("  SQLite queries:               " + stats.sqlite);
    console.log("  Plist file operations:        " + stats.plist);
    console.log("  Core Data saves:              " + stats.coreData);
    console.log("  Pasteboard operations:        " + stats.pasteboard);
    console.log("  ─────────────────────────────────────────────────────");
    console.log("  SENSITIVE FINDINGS:            " + stats.sensitiveFindings);
    console.log("═══════════════════════════════════════════════════════════");
    console.log("");
};

console.log("");
console.log("[*] Local storage monitor loaded — all hooks active.");
console.log("[*] Monitoring: NSUserDefaults, Keychain, SQLite, Plist, Core Data, Pasteboard");
console.log("[*] Interact with the app. Sensitive data access will be flagged.");
console.log("[*] REPL: call storageStats() for a summary.");
console.log("");

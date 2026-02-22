/**
 * 03 — Runtime Code Injection
 *
 * Demonstrates that the app is vulnerable to runtime manipulation:
 *   1. Method swizzling (Objective-C runtime)
 *   2. Arbitrary method invocation
 *   3. Instance variable manipulation
 *   4. Class registration / method addition
 *   5. Block/closure interception
 *   6. Return-value tampering on authentication flows
 *
 * This script proves that without runtime integrity checks the app's control
 * flow can be hijacked at will.
 *
 * Usage:
 *   frida -U -f <bundle_id> -l 03-runtime-injection.js --no-pause
 */

"use strict";

// ─── Helpers ────────────────────────────────────────────────────────────────────

function listClasses(filter) {
    var classes = [];
    for (var name in ObjC.classes) {
        if (!filter || name.indexOf(filter) !== -1) {
            classes.push(name);
        }
    }
    return classes;
}

function listMethods(className) {
    if (!ObjC.classes[className]) {
        console.log("[-] Class not found: " + className);
        return [];
    }
    return ObjC.classes[className].$ownMethods;
}

function listIvars(className) {
    if (!ObjC.classes[className]) {
        console.log("[-] Class not found: " + className);
        return {};
    }
    return ObjC.classes[className].$ivars || {};
}

// ─── 1. Method Swizzling Engine ─────────────────────────────────────────────────

/**
 * Swizzle an Objective-C method with a custom implementation.
 *
 * @param {string} className - Target class
 * @param {string} methodName - Selector (e.g., "- isAuthenticated")
 * @param {function} newImpl - Replacement function receiving (original, args...)
 */
function swizzle(className, methodName, newImpl) {
    if (!ObjC.classes[className]) {
        console.log("[-] Swizzle: class not found — " + className);
        return null;
    }
    var target = ObjC.classes[className][methodName];
    if (!target) {
        console.log("[-] Swizzle: method not found — " + className + " " + methodName);
        return null;
    }

    var originalImpl = target.implementation;

    Interceptor.attach(target.implementation, {
        onEnter: function (args) {
            this.args = args;
            this.self = ObjC.Object(args[0]);
        },
        onLeave: function (retval) {
            var result = newImpl(this.self, retval, this.args);
            if (result !== undefined) {
                retval.replace(result);
            }
        },
    });

    console.log("[Inject] Swizzled: " + className + " " + methodName);
    return originalImpl;
}

// ─── 2. Authentication Bypass Patterns ──────────────────────────────────────────

// Common method names used for auth checks
var authPatterns = [
    "isAuthenticated",
    "isLoggedIn",
    "isAuthorized",
    "isValidSession",
    "checkAuthentication",
    "validateToken",
    "isUserLoggedIn",
    "hasValidCredentials",
    "isSessionValid",
    "requiresAuthentication",
    "isPremium",
    "isPremiumUser",
    "isSubscribed",
    "hasSubscription",
    "isLicensed",
    "isTrialExpired",
];

// Scan all classes for auth-related methods and hook them
var resolver = new ApiResolver("objc");
authPatterns.forEach(function (pattern) {
    var matches = resolver.enumerateMatches("-[* " + pattern + "]");
    matches = matches.concat(resolver.enumerateMatches("-[* " + pattern + ":]"));

    matches.forEach(function (match) {
        Interceptor.attach(match.address, {
            onLeave: function (retval) {
                var original = retval.toInt32();
                if (original === 0) {
                    console.log("[Inject] Auth bypass: " + match.name + " (was false → true)");
                    retval.replace(0x1);
                }
            },
        });
    });
});

// ─── 3. Demonstrate ivar manipulation ───────────────────────────────────────────

/**
 * Read or write instance variables on a live Objective-C object.
 *
 * @param {ObjC.Object} obj - Target object
 * @param {string} ivarName - Instance variable name
 * @param {*} [newValue] - If provided, sets the ivar to this value
 * @returns {*} Current value of the ivar
 */
function manipulateIvar(obj, ivarName, newValue) {
    try {
        var currentValue = obj.$ivars[ivarName];
        console.log("[Inject] ivar " + ivarName + " = " + currentValue);

        if (newValue !== undefined) {
            // Use the ObjC runtime to set the ivar
            var cls = obj.$class;
            var ivar = ObjC.api.class_getInstanceVariable(cls.handle, Memory.allocUtf8String(ivarName));
            if (!ivar.isNull()) {
                ObjC.api.object_setIvar(obj.handle, ivar, newValue);
                console.log("[Inject] ivar " + ivarName + " set to " + newValue);
            }
        }
        return currentValue;
    } catch (e) {
        console.log("[-] ivar manipulation failed: " + e);
        return null;
    }
}

// ─── 4. Dynamic class registration ─────────────────────────────────────────────

// Register a new class at runtime to prove arbitrary code execution
var HookProof = ObjC.registerClass({
    name: "FridaInjectionProof",
    super: ObjC.classes.NSObject,
    methods: {
        "- description": function () {
            return ObjC.classes.NSString.stringWithString_(
                "This class was injected at runtime by Frida — " +
                "proof that the app lacks runtime integrity protection."
            );
        },
        "- injectedMethod": function () {
            console.log("[Inject] Injected method called on custom class.");
            return ObjC.classes.NSString.stringWithString_("Injected!");
        },
    },
});

console.log("[Inject] Registered runtime class: " + HookProof.$className);
var proofInstance = HookProof.alloc().init();
console.log("[Inject] Proof: " + proofInstance.description().toString());

// ─── 5. Block/closure interception ──────────────────────────────────────────────

// Hook dispatch_async to log all dispatched blocks (sampling, not exhaustive)
var dispatchAsync = Module.findExportByName("libdispatch.dylib", "dispatch_async");
if (dispatchAsync) {
    var hookCount = 0;
    Interceptor.attach(dispatchAsync, {
        onEnter: function (args) {
            // Log first 10 dispatch_async calls as proof of interception
            if (hookCount < 10) {
                var queue = args[0];
                console.log("[Inject] dispatch_async intercepted (queue: " + queue + ")");
                hookCount++;
            }
        },
    });
}

// ─── 6. View hierarchy inspection ───────────────────────────────────────────────

/**
 * Dump the current UI view hierarchy. Call from REPL:
 *   dumpUI()
 */
global.dumpUI = function () {
    ObjC.schedule(ObjC.mainQueue, function () {
        var app = ObjC.classes.UIApplication.sharedApplication();
        var windows = app.windows();
        for (var i = 0; i < windows.count(); i++) {
            var window = windows.objectAtIndex_(i);
            console.log(window.recursiveDescription().toString());
        }
    });
};

// ─── 7. Exported REPL functions ─────────────────────────────────────────────────

// Make helpers available in the Frida REPL
global.listClasses = listClasses;
global.listMethods = listMethods;
global.listIvars = listIvars;
global.swizzle = swizzle;
global.manipulateIvar = manipulateIvar;

console.log("[*] Runtime injection toolkit loaded.");
console.log("[*] REPL functions: listClasses(filter), listMethods(cls), listIvars(cls)");
console.log("[*]                 swizzle(cls, method, fn), manipulateIvar(obj, name, val)");
console.log("[*]                 dumpUI()");

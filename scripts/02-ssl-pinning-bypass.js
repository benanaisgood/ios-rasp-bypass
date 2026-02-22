/**
 * 02 — SSL / Certificate Pinning Bypass
 *
 * Disables certificate pinning across multiple layers:
 *   1. Apple SecTrust API (SecTrustEvaluate, SecTrustEvaluateWithError, etc.)
 *   2. NSURLSession delegate-based pinning
 *   3. TrustKit
 *   4. Alamofire / AFNetworking ServerTrustPolicy
 *   5. Custom NSURLSessionDelegate implementations
 *
 * After loading this script, route traffic through a proxy (Burp Suite, mitmproxy)
 * with its CA certificate installed on the device.
 *
 * Usage:
 *   frida -U -f <bundle_id> -l 02-ssl-pinning-bypass.js --no-pause
 */

"use strict";

// ─── 1. SecTrustEvaluate (deprecated but still used) ────────────────────────────

var SecTrustEvaluate = Module.findExportByName("Security", "SecTrustEvaluate");
if (SecTrustEvaluate) {
    Interceptor.replace(SecTrustEvaluate, new NativeCallback(function (trust, result) {
        // Write kSecTrustResultProceed (1) into the result pointer
        if (!result.isNull()) {
            result.writeU32(1);
        }
        console.log("[SSL-Bypass] SecTrustEvaluate → kSecTrustResultProceed");
        return 0; // errSecSuccess
    }, "int", ["pointer", "pointer"]));
}

// ─── 2. SecTrustEvaluateWithError (iOS 12+) ─────────────────────────────────────

var SecTrustEvaluateWithError = Module.findExportByName(
    "Security", "SecTrustEvaluateWithError"
);
if (SecTrustEvaluateWithError) {
    Interceptor.replace(SecTrustEvaluateWithError, new NativeCallback(function (trust, error) {
        // Clear error pointer if provided
        if (!error.isNull()) {
            error.writePointer(ptr(0x0));
        }
        console.log("[SSL-Bypass] SecTrustEvaluateWithError → true (trusted)");
        return 1; // true = trusted
    }, "bool", ["pointer", "pointer"]));
}

// ─── 3. SecTrustEvaluateAsync ───────────────────────────────────────────────────

var SecTrustEvaluateAsync = Module.findExportByName(
    "Security", "SecTrustEvaluateAsync"
);
if (SecTrustEvaluateAsync) {
    Interceptor.replace(SecTrustEvaluateAsync, new NativeCallback(function (trust, queue, handler) {
        console.log("[SSL-Bypass] SecTrustEvaluateAsync → calling handler with kSecTrustResultProceed");
        // Invoke the handler block with kSecTrustResultProceed
        var handlerImpl = new NativeFunction(
            handler.add(Process.pointerSize * 2).readPointer(),
            "void", ["pointer", "pointer", "int"]
        );
        handlerImpl(handler, trust, 1); // kSecTrustResultProceed
        return 0; // errSecSuccess
    }, "int", ["pointer", "pointer", "pointer"]));
}

// ─── 4. SecTrustGetTrustResult ──────────────────────────────────────────────────

var SecTrustGetTrustResult = Module.findExportByName(
    "Security", "SecTrustGetTrustResult"
);
if (SecTrustGetTrustResult) {
    Interceptor.attach(SecTrustGetTrustResult, {
        onLeave: function (retval) {
            retval.replace(0); // errSecSuccess
            console.log("[SSL-Bypass] SecTrustGetTrustResult → errSecSuccess");
        },
    });
}

// ─── 5. NSURLSession challenge handler — accept all server trusts ───────────────

// Hook all classes implementing URLSession:didReceiveChallenge:completionHandler:
var resolver = new ApiResolver("objc");

// Session-level challenge
var sessionChallengeMatches = resolver.enumerateMatches(
    "-[* URLSession:didReceiveChallenge:completionHandler:]"
);

sessionChallengeMatches.forEach(function (match) {
    Interceptor.attach(match.address, {
        onEnter: function (args) {
            // args[4] = completionHandler block
            var completionHandler = new ObjC.Block(args[4]);
            // Call with UseCredential disposition (0) and server trust credential
            var challenge = ObjC.Object(args[3]);
            var protectionSpace = challenge.protectionSpace();
            var serverTrust = protectionSpace.serverTrust();

            var NSURLCredential = ObjC.classes.NSURLCredential;
            var credential = NSURLCredential.credentialForTrust_(serverTrust);

            completionHandler.implementation(0, credential); // NSURLSessionAuthChallengeUseCredential
            console.log("[SSL-Bypass] " + match.name + " → UseCredential");
        },
        onLeave: function (retval) {
            // Prevent original from executing
        },
    });
});

// Task-level challenge
var taskChallengeMatches = resolver.enumerateMatches(
    "-[* URLSession:task:didReceiveChallenge:completionHandler:]"
);

taskChallengeMatches.forEach(function (match) {
    Interceptor.attach(match.address, {
        onEnter: function (args) {
            var completionHandler = new ObjC.Block(args[5]);
            var challenge = ObjC.Object(args[4]);
            var protectionSpace = challenge.protectionSpace();
            var serverTrust = protectionSpace.serverTrust();

            var NSURLCredential = ObjC.classes.NSURLCredential;
            var credential = NSURLCredential.credentialForTrust_(serverTrust);

            completionHandler.implementation(0, credential);
            console.log("[SSL-Bypass] " + match.name + " → UseCredential");
        },
    });
});

// ─── 6. TrustKit hooks ─────────────────────────────────────────────────────────

if (ObjC.classes.TSKPinningValidator) {
    var tskmethods = ObjC.classes.TSKPinningValidator.$ownMethods;
    tskmethods.forEach(function (method) {
        if (method.indexOf("evaluateTrust") !== -1 ||
            method.indexOf("handleChallenge") !== -1) {
            Interceptor.attach(
                ObjC.classes.TSKPinningValidator[method].implementation,
                {
                    onLeave: function (retval) {
                        console.log("[SSL-Bypass] TrustKit " + method + " → pass");
                        retval.replace(0x0); // TSKTrustDecisionShouldAllowConnection
                    },
                }
            );
        }
    });
}

// ─── 7. AFNetworking AFSecurityPolicy ───────────────────────────────────────────

if (ObjC.classes.AFSecurityPolicy) {
    Interceptor.attach(
        ObjC.classes.AFSecurityPolicy["- evaluateServerTrust:forDomain:"].implementation,
        {
            onLeave: function (retval) {
                console.log("[SSL-Bypass] AFSecurityPolicy evaluateServerTrust → YES");
                retval.replace(0x1);
            },
        }
    );
}

// ─── 8. Alamofire ServerTrustEvaluating ─────────────────────────────────────────

// Alamofire 5+ uses Swift protocols; hook known concrete evaluator classes
["PinnedCertificatesTrustEvaluator", "PublicKeysTrustEvaluator",
 "RevocationTrustEvaluator", "DefaultTrustEvaluator",
 "CompositeTrustEvaluator", "DisabledTrustEvaluator"].forEach(function (cls) {
    var fullClass = "Alamofire." + cls;
    if (ObjC.classes[fullClass]) {
        var methods = ObjC.classes[fullClass].$ownMethods;
        methods.forEach(function (method) {
            if (method.indexOf("evaluate") !== -1) {
                Interceptor.attach(
                    ObjC.classes[fullClass][method].implementation,
                    {
                        onLeave: function (retval) {
                            console.log("[SSL-Bypass] Alamofire " + cls + " " + method + " → pass");
                            retval.replace(0x0);
                        },
                    }
                );
            }
        });
    }
});

// ─── 9. SSLSetSessionOption / SSLHandshake (legacy) ─────────────────────────────

var SSLSetSessionOption = Module.findExportByName("Security", "SSLSetSessionOption");
if (SSLSetSessionOption) {
    Interceptor.attach(SSLSetSessionOption, {
        onEnter: function (args) {
            var option = args[1].toInt32();
            // kSSLSessionOptionBreakOnServerAuth = 0
            if (option === 0) {
                console.log("[SSL-Bypass] SSLSetSessionOption(BreakOnServerAuth) → noop");
                this.shouldBlock = true;
            }
        },
        onLeave: function (retval) {
            if (this.shouldBlock) {
                retval.replace(0);
            }
        },
    });
}

var SSLHandshake = Module.findExportByName("Security", "SSLHandshake");
if (SSLHandshake) {
    Interceptor.attach(SSLHandshake, {
        onLeave: function (retval) {
            var result = retval.toInt32();
            // -9841 = errSSLServerAuthCompleted
            if (result === -9841) {
                console.log("[SSL-Bypass] SSLHandshake errSSLServerAuthCompleted → noErr");
                retval.replace(0);
            }
        },
    });
}

// ─── 10. BoringSSL (iOS 15+) ────────────────────────────────────────────────────

var boringVerify = Module.findExportByName(
    "libboringssl.dylib", "SSL_CTX_set_custom_verify"
);
if (boringVerify) {
    Interceptor.attach(boringVerify, {
        onEnter: function (args) {
            // Replace the verify callback with one that always succeeds
            var alwaysSucceed = new NativeCallback(function (ssl, outAlert) {
                return 0; // ssl_verify_ok
            }, "int", ["pointer", "pointer"]);
            args[2] = alwaysSucceed;
            console.log("[SSL-Bypass] SSL_CTX_set_custom_verify → always succeed");
        },
    });
}

var boringGetResult = Module.findExportByName(
    "libboringssl.dylib", "SSL_get_psk_identity"
);
// Hook ssl_verify_peer_cert if found
try {
    var modules = Process.enumerateModules();
    modules.forEach(function (mod) {
        if (mod.name === "libboringssl.dylib") {
            mod.enumerateExports().forEach(function (exp) {
                if (exp.name.indexOf("ssl_verify") !== -1 && exp.type === "function") {
                    Interceptor.attach(exp.address, {
                        onLeave: function (retval) {
                            console.log("[SSL-Bypass] " + exp.name + " → success");
                            retval.replace(0x0);
                        },
                    });
                }
            });
        }
    });
} catch (e) {
    // BoringSSL symbols may not be exported; this is fine
}

console.log("[*] SSL pinning bypass loaded — all hooks active.");
console.log("[*] Configure your proxy and install the proxy CA on the device.");

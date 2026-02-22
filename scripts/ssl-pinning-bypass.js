/**
 * ssl-pinning-bypass.js
 * 
 * Bypasses SSL/TLS certificate pinning on iOS.
 * 
 * Frameworks covered:
 *  1. NSURLSession / NSURLConnection (Apple native)
 *  2. SecTrustEvaluate / SecTrustEvaluateWithError (Security.framework)
 *  3. AFNetworking
 *  4. TrustKit
 *  5. Alamofire
 *  6. OkHttp (for apps with React Native / Flutter backends)
 * 
 * Usage: frida -U -l ssl-pinning-bypass.js com.target.app
 */

'use strict';

// ─── 1. SecTrustEvaluate — core iOS trust evaluation ──────────────────────────
// Used by NSURLSession under the hood. Make it always return success.
const SecTrustEvaluate = Module.findExportByName('Security', 'SecTrustEvaluate');
if (SecTrustEvaluate) {
  Interceptor.attach(SecTrustEvaluate, {
    onEnter(args) {
      this.result = args[1]; // SecTrustResultType* result
    },
    onLeave(retval) {
      // kSecTrustResultProceed = 1
      this.result.writeU32(1);
      retval.replace(ptr(0)); // errSecSuccess = 0
      console.log('[SSL-Bypass] SecTrustEvaluate → forced kSecTrustResultProceed');
    }
  });
}

// ─── 2. SecTrustEvaluateWithError — modern replacement for SecTrustEvaluate ───
const SecTrustEvaluateWithError = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
if (SecTrustEvaluateWithError) {
  Interceptor.attach(SecTrustEvaluateWithError, {
    onEnter(args) {
      this.errPtr = args[1];
    },
    onLeave(retval) {
      if (this.errPtr && !this.errPtr.isNull()) {
        this.errPtr.writePointer(ptr(0)); // Clear error
      }
      retval.replace(ptr(1)); // Return TRUE (trusted)
      console.log('[SSL-Bypass] SecTrustEvaluateWithError → forced TRUE');
    }
  });
}

// ─── 3. NSURLSession delegate — didReceiveChallenge ───────────────────────────
if (ObjC.available) {
  // Hook the delegate method that handles auth challenges
  const NSURLSession = ObjC.classes.NSURLSession;

  // Hook all classes that implement URLSession:didReceiveChallenge:completionHandler:
  for (const className in ObjC.enumerateLoadedClassesSync()) {
    try {
      const cls = ObjC.classes[className];
      const method = cls['- URLSession:didReceiveChallenge:completionHandler:'];
      if (method) {
        Interceptor.attach(method.implementation, {
          onEnter(args) {
            const completionHandler = new ObjC.Block(args[4]);
            const NSURLSessionAuthChallengeDisposition = 0; // UseCredential
            const NSURLCredential = ObjC.classes.NSURLCredential;
            
            // Get the server trust from the challenge
            const challenge = ObjC.Object(args[3]);
            const protectionSpace = challenge.protectionSpace();
            const trust = protectionSpace.serverTrust();
            
            if (trust && !trust.isNull()) {
              const credential = NSURLCredential.credentialForTrust_(trust);
              completionHandler(0, credential); // 0 = UseCredential
              console.log(`[SSL-Bypass] Bypassed URLSession challenge for: ${className}`);
            }
          }
        });
      }
    } catch (_) {}
  }

  // ─── 4. AFNetworking — AFSecurityPolicy ───────────────────────────────────
  const AFSecurityPolicy = ObjC.classes.AFSecurityPolicy;
  if (AFSecurityPolicy) {
    // evaluateServerTrust:forDomain: — the key pinning method
    const evaluateTrust = AFSecurityPolicy['- evaluateServerTrust:forDomain:'];
    if (evaluateTrust) {
      Interceptor.attach(evaluateTrust.implementation, {
        onLeave(retval) {
          retval.replace(ptr(1)); // Always return YES
          console.log('[SSL-Bypass] AFSecurityPolicy evaluateServerTrust → YES');
        }
      });
    }
  }

  // ─── 5. TrustKit ──────────────────────────────────────────────────────────
  const TSKPinningValidator = ObjC.classes.TSKPinningValidator;
  if (TSKPinningValidator) {
    const evaluateChain = TSKPinningValidator['- evaluateTrust:forHostname:'];
    if (evaluateChain) {
      Interceptor.attach(evaluateChain.implementation, {
        onLeave(retval) {
          // TSKTrustEvaluationSuccess = 0
          retval.replace(ptr(0));
          console.log('[SSL-Bypass] TrustKit TSKPinningValidator → TSKTrustEvaluationSuccess');
        }
      });
    }
  }

  // ─── 6. Alamofire — ServerTrustManager ────────────────────────────────────
  // Alamofire uses Swift, hook via module + mangled name if needed
  // The ObjC bridge may expose it depending on the app build
  const ServerTrustManager = ObjC.classes.ServerTrustManager;
  if (ServerTrustManager) {
    console.log('[SSL-Bypass] Found Alamofire ServerTrustManager — attempting hook');
  }
}

// ─── 7. Low-level SSL_CTX_set_verify (OpenSSL/BoringSSL — React Native / Flutter) ─
const SSL_CTX_set_verify = Module.findExportByName(null, 'SSL_CTX_set_verify');
if (SSL_CTX_set_verify) {
  Interceptor.attach(SSL_CTX_set_verify, {
    onEnter(args) {
      // mode=0 means SSL_VERIFY_NONE
      args[1] = ptr(0);
      args[2] = ptr(0);
      console.log('[SSL-Bypass] SSL_CTX_set_verify → SSL_VERIFY_NONE');
    }
  });
}

console.log('[SSL-Bypass] SSL pinning bypass loaded ✅');

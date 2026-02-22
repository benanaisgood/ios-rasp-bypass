#!/usr/bin/env python3
"""
iOS RASP Bypass Toolkit — ATS Configuration Checker (Cross-Platform)
Checks NSAllowsArbitraryLoads and other ATS flags in an iOS app's Info.plist.

Requirements:
    pip install plistlib (built-in on Python 3.x)
    For IPA input: no extra deps needed

Usage:
    python3 07-ats-check.py /path/to/Info.plist
    python3 07-ats-check.py /path/to/App.ipa
"""

import sys
import os
import plistlib
import zipfile
import tempfile
import shutil


def load_plist_from_ipa(ipa_path: str) -> tuple[dict, str]:
    """Extract and load Info.plist from an IPA file."""
    tmpdir = tempfile.mkdtemp(prefix="ats_check_")
    with zipfile.ZipFile(ipa_path, 'r') as z:
        # Find Info.plist inside Payload/*.app/
        plist_entries = [
            name for name in z.namelist()
            if name.startswith("Payload/") and name.endswith("/Info.plist")
            and name.count("/") == 2
        ]
        if not plist_entries:
            print("[!] Info.plist not found in IPA.")
            shutil.rmtree(tmpdir)
            sys.exit(1)

        plist_entry = plist_entries[0]
        plist_path = os.path.join(tmpdir, "Info.plist")
        with z.open(plist_entry) as src, open(plist_path, "wb") as dst:
            dst.write(src.read())

    return plist_path, tmpdir


def load_plist(path: str) -> dict:
    with open(path, "rb") as f:
        return plistlib.load(f)


def color(text: str, ok: bool) -> str:
    green = "\033[92m"
    red = "\033[91m"
    reset = "\033[0m"
    return f"{green if ok else red}{text}{reset}"


def check_result(label: str, value, expected, note: str = ""):
    ok = value == expected
    status = "PASS" if ok else "FAIL"
    icon = "✓" if ok else "✗"
    extra = f"  ({note})" if note else ""
    print(f"  {color(f'[{icon}] {label:<45} {status}', ok)}{extra}")
    return ok


def main():
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <Info.plist or .ipa path>")
        sys.exit(1)

    target = sys.argv[1]
    tmpdir = None

    if not os.path.exists(target):
        print(f"[!] File not found: {target}")
        sys.exit(1)

    if target.endswith(".ipa"):
        print(f"[*] Extracting Info.plist from IPA: {target}")
        target, tmpdir = load_plist_from_ipa(target)

    try:
        plist = load_plist(target)
    except Exception as e:
        print(f"[!] Failed to parse plist: {e}")
        sys.exit(1)
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir)

    ats = plist.get("NSAppTransportSecurity", {})
    bundle_id = plist.get("CFBundleIdentifier", "Unknown")
    app_name = plist.get("CFBundleDisplayName") or plist.get("CFBundleName", "Unknown")
    app_version = plist.get("CFBundleShortVersionString", "?")

    print(f"\n{'='*65}")
    print(f"  iOS ATS Configuration Check")
    print(f"  App:     {app_name} ({bundle_id}) v{app_version}")
    print(f"  Target:  {os.path.basename(target)}")
    print(f"{'='*65}\n")

    results = []

    # NSAllowsArbitraryLoads should be False (or absent = defaults to False)
    arbitrary_loads = ats.get("NSAllowsArbitraryLoads", False)
    results.append(check_result(
        "NSAllowsArbitraryLoads is False",
        arbitrary_loads, False,
        note="FAIL: arbitrary HTTP allowed" if arbitrary_loads else ""
    ))

    # NSAllowsArbitraryLoadsForMedia should be False
    media_loads = ats.get("NSAllowsArbitraryLoadsForMedia", False)
    results.append(check_result(
        "NSAllowsArbitraryLoadsForMedia is False",
        media_loads, False
    ))

    # NSAllowsArbitraryLoadsInWebContent should be False
    web_loads = ats.get("NSAllowsArbitraryLoadsInWebContent", False)
    results.append(check_result(
        "NSAllowsArbitraryLoadsInWebContent is False",
        web_loads, False
    ))

    # NSAllowsLocalNetworking should be False (unless needed)
    local_networking = ats.get("NSAllowsLocalNetworking", False)
    results.append(check_result(
        "NSAllowsLocalNetworking is False",
        local_networking, False,
        note="Acceptable if local networking is intentional"
    ))

    # Check for NSExceptionDomains (domain-specific exceptions)
    exception_domains = ats.get("NSExceptionDomains", {})
    if exception_domains:
        print(f"\n  {color('[!] Exception Domains Found:', False)}")
        for domain, config in exception_domains.items():
            allows_http = config.get("NSExceptionAllowsInsecureHTTPLoads", False)
            min_tls = config.get("NSExceptionMinimumTLSVersion", "TLSv1.2")
            fwd_sec = config.get("NSExceptionRequiresForwardSecrecy", True)
            print(f"      Domain: {domain}")
            print(f"        NSExceptionAllowsInsecureHTTPLoads : {'FAIL - True' if allows_http else 'OK - False'}")
            print(f"        NSExceptionMinimumTLSVersion        : {min_tls}")
            print(f"        NSExceptionRequiresForwardSecrecy   : {'OK - True' if fwd_sec else 'WARN - False'}")
        results.append(False)  # Flag as noteworthy
    else:
        print(f"\n  {color('[✓] No NSExceptionDomains defined.', True)}")
        results.append(True)

    print()
    passed = results.count(True)
    total = len(results)

    if all(results):
        print(f"  {color(f'✓ ATS is properly configured. ({passed}/{total} checks passed)', True)}")
    else:
        print(f"  {color(f'✗ ATS misconfiguration detected. ({passed}/{total} checks passed)', False)}")

    print()
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()

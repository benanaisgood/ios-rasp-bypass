#!/usr/bin/env python3
"""
iOS RASP Bypass Toolkit — Binary Protection Checker (Cross-Platform)
Checks for PIE, Stack Canary, and ARC in an iOS Mach-O binary.

Requirements:
    pip install lief

Usage:
    python3 05-binary-checks.py /path/to/AppBinary
    python3 05-binary-checks.py /path/to/App.ipa
"""

import sys
import os
import zipfile
import tempfile
import shutil

try:
    import lief
except ImportError:
    print("[!] lief not installed. Run: pip install lief")
    sys.exit(1)


def check_binary(binary_path: str) -> dict:
    """Parse a Mach-O binary and return protection flags."""
    binary = lief.parse(binary_path)

    if binary is None:
        print(f"[!] Could not parse binary: {binary_path}")
        sys.exit(1)

    if not isinstance(binary, lief.MachO.FatBinary) and not isinstance(binary, lief.MachO.Binary):
        # Try treating as fat binary
        pass

    results = {
        "pie": False,
        "arc": False,
        "stack_canary": False,
    }

    # Handle fat binary (multi-arch)
    if isinstance(binary, lief.MachO.FatBinary):
        slices = list(binary)
        print(f"[*] Fat binary with {len(slices)} slice(s). Using first slice.")
        binary = slices[0]

    # PIE — Position Independent Executable
    # Set when MH_PIE flag is present in the Mach-O header
    if hasattr(lief.MachO, 'Header') and hasattr(binary.header, 'flags'):
        flags = binary.header.flags
        pie_flag = lief.MachO.Header.FLAGS.PIE
        results["pie"] = pie_flag in flags

    # Stack Canary — look for ___stack_chk_fail or ___stack_chk_guard imports
    imports = [sym.name for sym in binary.imported_symbols]
    canary_symbols = {"___stack_chk_fail", "___stack_chk_guard", "__stack_chk_fail"}
    results["stack_canary"] = bool(canary_symbols & set(imports))

    # ARC — look for _objc_release or _objc_retain imports
    arc_symbols = {"_objc_release", "_objc_retain", "_objc_autorelease"}
    results["arc"] = bool(arc_symbols & set(imports))

    return results


def extract_binary_from_ipa(ipa_path: str) -> tuple[str, str]:
    """Extract the main binary from an IPA file. Returns (binary_path, tempdir)."""
    tmpdir = tempfile.mkdtemp(prefix="rasp_check_")
    with zipfile.ZipFile(ipa_path, 'r') as z:
        z.extractall(tmpdir)

    payload = os.path.join(tmpdir, "Payload")
    if not os.path.isdir(payload):
        print("[!] No Payload/ directory found in IPA.")
        shutil.rmtree(tmpdir)
        sys.exit(1)

    app_dirs = [d for d in os.listdir(payload) if d.endswith(".app")]
    if not app_dirs:
        print("[!] No .app bundle found in Payload/")
        shutil.rmtree(tmpdir)
        sys.exit(1)

    app_dir = os.path.join(payload, app_dirs[0])
    app_name = app_dirs[0].replace(".app", "")
    binary = os.path.join(app_dir, app_name)

    if not os.path.isfile(binary):
        # Try finding the binary by scanning the app dir
        for f in os.listdir(app_dir):
            candidate = os.path.join(app_dir, f)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                binary = candidate
                break

    return binary, tmpdir


def print_result(label: str, value: bool, expected: bool = True):
    status = "PASS" if value == expected else "FAIL"
    color = "\033[92m" if status == "PASS" else "\033[91m"
    reset = "\033[0m"
    check = "✓" if status == "PASS" else "✗"
    print(f"  {color}[{check}] {label:<30} {status}{reset}")


def main():
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <binary_or_ipa_path>")
        sys.exit(1)

    target = sys.argv[1]
    tmpdir = None

    if not os.path.exists(target):
        print(f"[!] File not found: {target}")
        sys.exit(1)

    if target.endswith(".ipa"):
        print(f"[*] Extracting binary from IPA: {target}")
        target, tmpdir = extract_binary_from_ipa(target)
        print(f"[*] Found binary: {target}")

    print(f"\n{'='*55}")
    print(f"  iOS Binary Protection Check")
    print(f"  Target: {os.path.basename(target)}")
    print(f"{'='*55}\n")

    try:
        results = check_binary(target)
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir)

    print_result("PIE (Position Independent Exec)", results["pie"])
    print_result("Stack Canary", results["stack_canary"])
    print_result("ARC (Automatic Reference Count)", results["arc"])

    print()
    all_pass = all(results.values())
    if all_pass:
        print("  \033[92m✓ All binary protections are ENABLED.\033[0m")
    else:
        failed = [k.upper() for k, v in results.items() if not v]
        print(f"  \033[91m✗ Missing protections: {', '.join(failed)}\033[0m")

    print()
    sys.exit(0 if all_pass else 1)


if __name__ == "__main__":
    main()

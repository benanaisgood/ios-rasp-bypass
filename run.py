#!/usr/bin/env python3
"""
iOS RASP Bypass Toolkit — Interactive Runner (Cross-Platform)
Works on macOS, Windows, and Linux.

Requirements:
    pip install frida-tools lief

Usage:
    python run.py
    python3 run.py
"""

import os
import sys
import platform
import subprocess
import shutil

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPTS_DIR = os.path.join(SCRIPT_DIR, "scripts")
IS_WINDOWS = platform.system() == "Windows"

# =============================================================================
# Colors (cross-platform via ANSI — works on Windows 10+ and all Unix)
# =============================================================================
if IS_WINDOWS:
    os.system("color")  # Enable ANSI on Windows console

RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
CYAN   = "\033[96m"


def c(text, color):
    return f"{color}{text}{RESET}"


# =============================================================================
# State (cache answers so user doesn't re-type every run)
# =============================================================================
state = {
    "bundle_id": "",
    "binary_path": "",
    "plist_path": "",
}


# =============================================================================
# Header & Menu
# =============================================================================
def print_header():
    print()
    print(c("╔══════════════════════════════════════════════════════╗", BLUE))
    print(c("║        iOS RASP Bypass Toolkit — Runner v1.0         ║", BLUE))
    print(c("╚══════════════════════════════════════════════════════╝", BLUE))
    print()


def print_menu():
    tests = [
        ("01", "Root / Jailbreak Detection Bypass",      "Frida"),
        ("02", "SSL / Certificate Pinning Bypass",        "Frida"),
        ("03", "Runtime Code Injection",                  "Frida"),
        ("04", "Tampering & Repatching",                  "Guide"),
        ("05", "Binary Protection Checks (PIE/Canary/ARC)", "Python"),
        ("06", "Keyboard Cache Analysis",                 "Guide"),
        ("07", "App Transport Security (ATS) Check",      "Python"),
        ("08", "Background Snapshot Caching",             "Guide"),
        ("09", "Sensitive Data in Logs",                  "Frida"),
        ("10", "Local Storage Security",                  "Frida"),
    ]
    print(c("Available Test Cases:", BOLD))
    print()
    for num, name, method in tests:
        print(f"  {c(f'[{num}]', CYAN)} {name:<45} {c(f'({method})', YELLOW)}")
    print()
    print(f"  {c('[all]', CYAN)} Run all automated tests (01, 02, 03, 05, 07, 09, 10)")
    print(f"  {c('[q]',   CYAN)} Quit")
    print()


# =============================================================================
# Helpers
# =============================================================================
def require_frida() -> bool:
    if not shutil.which("frida"):
        print(c("[!] Frida not found. Install with: pip install frida-tools", RED))
        return False
    return True


def require_python_dep(dep: str, install: str) -> bool:
    try:
        __import__(dep)
        return True
    except ImportError:
        print(c(f"[!] '{dep}' not installed. Run: pip install {install}", RED))
        return False


def prompt_bundle_id():
    if not state["bundle_id"]:
        val = input(c("  Enter app bundle ID (e.g. com.example.app): ", YELLOW)).strip()
        if not val:
            print(c("[!] Bundle ID is required for Frida tests.", RED))
            return False
        state["bundle_id"] = val
    return True


def prompt_binary_path():
    if not state["binary_path"]:
        val = input(c("  Enter path to app binary or .ipa: ", YELLOW)).strip()
        if not os.path.isfile(val):
            print(c(f"[!] File not found: {val}", RED))
            return False
        state["binary_path"] = val
    return True


def prompt_plist_path():
    if not state["plist_path"]:
        val = input(c("  Enter path to Info.plist or .ipa: ", YELLOW)).strip()
        if not os.path.isfile(val):
            print(c(f"[!] File not found: {val}", RED))
            return False
        state["plist_path"] = val
    return True


def open_file(path: str):
    """Open a file with the default system application."""
    if IS_WINDOWS:
        os.startfile(path)
    elif platform.system() == "Darwin":
        subprocess.run(["open", path])
    else:
        subprocess.run(["xdg-open", path])


def run_frida(script_file: str):
    """Run a Frida script against the target app."""
    script_path = os.path.join(SCRIPTS_DIR, script_file)
    cmd = ["frida", "-U", "-f", state["bundle_id"], "-l", script_path, "--no-pause"]
    print(c(f"  Running: {' '.join(cmd)}", CYAN))
    print(c("  Press Ctrl+C to stop.\n", YELLOW))
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print(c("\n  [stopped]", YELLOW))


def run_python_script(script_file: str, arg: str):
    """Run a Python helper script with a path argument."""
    script_path = os.path.join(SCRIPTS_DIR, script_file)
    cmd = [sys.executable, script_path, arg]
    print(c(f"  Running: {' '.join(cmd)}\n", CYAN))
    subprocess.run(cmd)


# =============================================================================
# Individual test runners
# =============================================================================
def run_01():
    print(f"\n{c('▶ Test 01 — Root / Jailbreak Detection Bypass', GREEN)}")
    if not require_frida(): return
    if not prompt_bundle_id(): return
    run_frida("01-root-detection-bypass.js")


def run_02():
    print(f"\n{c('▶ Test 02 — SSL / Certificate Pinning Bypass', GREEN)}")
    if not require_frida(): return
    if not prompt_bundle_id(): return
    run_frida("02-ssl-pinning-bypass.js")


def run_03():
    print(f"\n{c('▶ Test 03 — Runtime Code Injection', GREEN)}")
    if not require_frida(): return
    if not prompt_bundle_id(): return
    run_frida("03-runtime-injection.js")


def run_04():
    print(f"\n{c('▶ Test 04 — Tampering & Repatching (Manual)', GREEN)}")
    print(c("  Opening guide...", CYAN))
    open_file(os.path.join(SCRIPTS_DIR, "04-tampering-repatching.md"))
    print(c("  Follow the steps in the guide and mark PASS/FAIL in README.md.", YELLOW))


def run_05():
    print(f"\n{c('▶ Test 05 — Binary Protection Checks (PIE / Stack Canary / ARC)', GREEN)}")
    if not prompt_binary_path(): return
    run_python_script("05-binary-checks.py", state["binary_path"])


def run_06():
    print(f"\n{c('▶ Test 06 — Keyboard Cache Analysis (Manual)', GREEN)}")
    print(c("  Opening guide...", CYAN))
    open_file(os.path.join(SCRIPTS_DIR, "06-keyboard-cache.md"))
    print(c("  Follow the steps in the guide and mark PASS/FAIL in README.md.", YELLOW))


def run_07():
    print(f"\n{c('▶ Test 07 — App Transport Security (ATS) Check', GREEN)}")
    if not prompt_plist_path(): return
    run_python_script("07-ats-check.py", state["plist_path"])


def run_08():
    print(f"\n{c('▶ Test 08 — Background Snapshot Caching (Manual)', GREEN)}")
    print(c("  Opening guide...", CYAN))
    open_file(os.path.join(SCRIPTS_DIR, "08-background-image-caching.md"))
    print(c("  Follow the steps in the guide and mark PASS/FAIL in README.md.", YELLOW))


def run_09():
    print(f"\n{c('▶ Test 09 — Sensitive Data in Logs', GREEN)}")
    if not require_frida(): return
    if not prompt_bundle_id(): return
    run_frida("09-sensitive-info-logs.js")


def run_10():
    print(f"\n{c('▶ Test 10 — Local Storage Security', GREEN)}")
    if not require_frida(): return
    if not prompt_bundle_id(): return
    run_frida("10-local-storage.js")


RUNNERS = {
    1: run_01, 2: run_02, 3: run_03, 4: run_04, 5: run_05,
    6: run_06, 7: run_07, 8: run_08, 9: run_09, 10: run_10,
}


def run_all():
    print(f"\n{c('Running all automated tests (01, 02, 03, 05, 07, 09, 10)...', YELLOW)}")
    print(c("Note: Frida tests run sequentially. Press Ctrl+C after each to move to the next.", YELLOW))
    prompt_bundle_id()
    prompt_binary_path()
    prompt_plist_path()
    for num in [1, 2, 3, 5, 7, 9, 10]:
        RUNNERS[num]()
    print(f"\n{c('✓ All automated tests complete!', GREEN)}")
    print(c("  Manual tests (04, 06, 08) require guides — run them individually.", YELLOW))


# =============================================================================
# Main loop
# =============================================================================
def main():
    print_header()

    while True:
        print_menu()
        try:
            raw = input(c("Select test(s) to run (e.g. 01, 02 03, all, q): ", BOLD)).strip().lower()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{c('Bye! 🐾', GREEN)}\n")
            sys.exit(0)

        if raw in ("q", "quit", "exit"):
            print(f"\n{c('Bye! 🐾', GREEN)}\n")
            sys.exit(0)

        if raw == "all":
            run_all()
        else:
            # Support comma or space separated: "01, 02 03"
            tokens = raw.replace(",", " ").split()
            for token in tokens:
                try:
                    num = int(token)
                    if num in RUNNERS:
                        RUNNERS[num]()
                    else:
                        print(c(f"[!] No test #{num}. Choose 01–10.", RED))
                except ValueError:
                    print(c(f"[!] Unknown option: {token}", RED))

        print()
        print(c("─────────────────────────────────────────────────────", CYAN))


if __name__ == "__main__":
    main()

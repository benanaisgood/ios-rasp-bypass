#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# 05 — Binary Protection Checks
#
# Inspects an iOS Mach-O binary for essential hardening flags:
#   1. PIE (Position Independent Executable)  — ASLR support
#   2. Stack Canaries                          — Buffer overflow protection
#   3. ARC (Automatic Reference Counting)      — Memory safety
#
# All three should be ENABLED for a properly hardened binary.
#
# Usage:
#   chmod +x 05-binary-checks.sh
#   ./05-binary-checks.sh /path/to/App.app/AppBinary
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

# ─── Colors ──────────────────────────────────────────────────────────────────

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# ─── Usage ───────────────────────────────────────────────────────────────────

if [ $# -lt 1 ]; then
    echo -e "${BOLD}Usage:${NC} $0 <path-to-mach-o-binary>"
    echo ""
    echo "  Example: $0 /path/to/Payload/App.app/App"
    echo "  Example: $0 ./decrypted_binary"
    exit 1
fi

BINARY="$1"

if [ ! -f "$BINARY" ]; then
    echo -e "${RED}[ERROR]${NC} File not found: $BINARY"
    exit 1
fi

# Verify it's a Mach-O binary
if ! file "$BINARY" | grep -q "Mach-O"; then
    echo -e "${RED}[ERROR]${NC} Not a Mach-O binary: $BINARY"
    echo "  Got: $(file "$BINARY")"
    exit 1
fi

echo ""
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}  iOS Binary Protection Check${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "  Binary: ${CYAN}$BINARY${NC}"
echo -e "  Type:   $(file -b "$BINARY" | head -c 80)"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo ""

PASS_COUNT=0
FAIL_COUNT=0

# ─── 1. PIE Check ───────────────────────────────────────────────────────────

echo -e "${BOLD}[1/3] Position Independent Executable (PIE)${NC}"
echo -e "      Required for ASLR — randomizes memory layout on each launch."
echo ""

if otool -hv "$BINARY" | grep -q "PIE"; then
    echo -e "      Result: ${GREEN}ENABLED${NC} ✓"
    echo -e "      The binary is compiled as position-independent."
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo -e "      Result: ${RED}DISABLED${NC} ✗"
    echo -e "      ${RED}The binary is NOT position-independent. ASLR will not protect it.${NC}"
    echo -e "      Fix: Compile with -fPIE and link with -pie"
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi
echo ""

# ─── 2. Stack Canary Check ──────────────────────────────────────────────────

echo -e "${BOLD}[2/3] Stack Canaries (Stack Smashing Protection)${NC}"
echo -e "      Detects buffer overflows by placing guard values on the stack."
echo ""

if otool -Iv "$BINARY" 2>/dev/null | grep -q "___stack_chk_fail\|___stack_chk_guard"; then
    echo -e "      Result: ${GREEN}ENABLED${NC} ✓"
    echo -e "      Stack canary symbols found: ___stack_chk_fail / ___stack_chk_guard"
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo -e "      Result: ${RED}DISABLED${NC} ✗"
    echo -e "      ${RED}No stack canary symbols found. Binary may be vulnerable to stack overflows.${NC}"
    echo -e "      Fix: Compile with -fstack-protector-all"
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi
echo ""

# ─── 3. ARC Check ───────────────────────────────────────────────────────────

echo -e "${BOLD}[3/3] Automatic Reference Counting (ARC)${NC}"
echo -e "      Prevents use-after-free and memory corruption via automatic memory management."
echo ""

if otool -Iv "$BINARY" 2>/dev/null | grep -q "_objc_release\|_objc_retain\|_objc_storeStrong\|_objc_autoreleaseReturnValue"; then
    echo -e "      Result: ${GREEN}ENABLED${NC} ✓"
    echo -e "      ARC runtime symbols found (objc_release, objc_retain, etc.)"
    PASS_COUNT=$((PASS_COUNT + 1))
else
    echo -e "      Result: ${RED}DISABLED${NC} ✗"
    echo -e "      ${RED}No ARC symbols found. Binary may use manual retain/release.${NC}"
    echo -e "      Fix: Enable ARC in Xcode (CLANG_ENABLE_OBJC_ARC = YES)"
    FAIL_COUNT=$((FAIL_COUNT + 1))
fi
echo ""

# ─── 4. Bonus: Encryption Check ─────────────────────────────────────────────

echo -e "${BOLD}[Bonus] Encryption Status${NC}"
echo ""

CRYPT_INFO=$(otool -l "$BINARY" 2>/dev/null | grep -A4 "LC_ENCRYPTION_INFO" || true)
if [ -n "$CRYPT_INFO" ]; then
    CRYPTID=$(echo "$CRYPT_INFO" | grep "cryptid" | awk '{print $2}' | head -1)
    if [ "$CRYPTID" = "1" ]; then
        echo -e "      Status: ${YELLOW}ENCRYPTED${NC} (FairPlay DRM)"
        echo -e "      Note: Decrypt before analysis using frida-ios-dump or clutch."
    else
        echo -e "      Status: ${CYAN}DECRYPTED${NC} (cryptid=0)"
        echo -e "      The binary is not encrypted or has been decrypted."
    fi
else
    echo -e "      Status: ${CYAN}NO ENCRYPTION HEADER${NC}"
    echo -e "      No LC_ENCRYPTION_INFO load command found."
fi
echo ""

# ─── 5. Bonus: Code Signing Check ───────────────────────────────────────────

echo -e "${BOLD}[Bonus] Code Signature${NC}"
echo ""

if codesign -dvvv "$BINARY" 2>&1 | grep -q "Signature size"; then
    SIGNER=$(codesign -dvvv "$BINARY" 2>&1 | grep "Authority" | head -1 || echo "  Unknown")
    echo -e "      Status: ${GREEN}SIGNED${NC}"
    echo -e "      ${SIGNER}"
else
    echo -e "      Status: ${YELLOW}NOT SIGNED / INVALID${NC}"
fi
echo ""

# ─── Summary ─────────────────────────────────────────────────────────────────

echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}  Summary${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "  Checks passed: ${GREEN}${PASS_COUNT}/3${NC}"
echo -e "  Checks failed: ${RED}${FAIL_COUNT}/3${NC}"
echo ""

if [ "$FAIL_COUNT" -eq 0 ]; then
    echo -e "  ${GREEN}${BOLD}ALL BINARY PROTECTIONS ENABLED${NC}"
    echo -e "  The binary has PIE, Stack Canaries, and ARC enabled."
else
    echo -e "  ${RED}${BOLD}BINARY PROTECTIONS INCOMPLETE${NC}"
    echo -e "  ${FAIL_COUNT} protection(s) missing — see details above."
fi
echo ""

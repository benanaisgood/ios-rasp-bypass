#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# 07 — App Transport Security (ATS) Configuration Check
#
# Extracts Info.plist from an IPA and inspects the NSAppTransportSecurity
# dictionary for insecure overrides:
#   1. NSAllowsArbitraryLoads              — disables ATS entirely
#   2. NSAllowsArbitraryLoadsForMedia      — disables ATS for AV Foundation
#   3. NSAllowsArbitraryLoadsInWebContent  — disables ATS in web views
#   4. NSAllowsLocalNetworking             — allows plain HTTP to local hosts
#   5. Per-domain exceptions               — NSExceptionDomains
#
# A properly hardened app should NOT set NSAllowsArbitraryLoads to true.
#
# Usage:
#   chmod +x 07-ats-check.sh
#   ./07-ats-check.sh /path/to/App.ipa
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
    echo -e "${BOLD}Usage:${NC} $0 <path-to-ipa>"
    echo ""
    echo "  Example: $0 /path/to/TargetApp.ipa"
    exit 1
fi

IPA_PATH="$1"

if [ ! -f "$IPA_PATH" ]; then
    echo -e "${RED}[ERROR]${NC} File not found: $IPA_PATH"
    exit 1
fi

# Verify it's a ZIP/IPA
if ! file "$IPA_PATH" | grep -qi "zip\|archive"; then
    echo -e "${RED}[ERROR]${NC} Not a valid IPA (ZIP archive): $IPA_PATH"
    echo "  Got: $(file "$IPA_PATH")"
    exit 1
fi

# ─── Extract Info.plist ──────────────────────────────────────────────────────

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

echo ""
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}  iOS App Transport Security (ATS) Check${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "  IPA: ${CYAN}$(basename "$IPA_PATH")${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo ""

# Extract only Info.plist from the IPA to save time
echo -e "${BOLD}[*] Extracting Info.plist...${NC}"

# Find the Info.plist path inside the archive
PLIST_ENTRY=$(unzip -l "$IPA_PATH" 2>/dev/null | grep -m1 "Payload/.*.app/Info.plist" | awk '{print $NF}')

if [ -z "$PLIST_ENTRY" ]; then
    echo -e "${RED}[ERROR]${NC} No Info.plist found in IPA."
    exit 1
fi

unzip -o -q "$IPA_PATH" "$PLIST_ENTRY" -d "$WORK_DIR" 2>/dev/null
PLIST_FILE="$WORK_DIR/$PLIST_ENTRY"

if [ ! -f "$PLIST_FILE" ]; then
    echo -e "${RED}[ERROR]${NC} Failed to extract Info.plist."
    exit 1
fi

# Convert binary plist to XML if needed (plutil on macOS, plistutil on Linux)
if command -v plutil &>/dev/null; then
    plutil -convert xml1 "$PLIST_FILE" 2>/dev/null || true
elif command -v plistutil &>/dev/null; then
    plistutil -i "$PLIST_FILE" -o "${PLIST_FILE}.xml" 2>/dev/null && mv "${PLIST_FILE}.xml" "$PLIST_FILE"
fi

# Extract bundle info for display
BUNDLE_ID=$(grep -A1 "CFBundleIdentifier" "$PLIST_FILE" 2>/dev/null | grep "<string>" | sed 's/.*<string>\(.*\)<\/string>.*/\1/' || echo "unknown")
BUNDLE_NAME=$(grep -A1 "CFBundleDisplayName\|CFBundleName" "$PLIST_FILE" 2>/dev/null | grep "<string>" | head -1 | sed 's/.*<string>\(.*\)<\/string>.*/\1/' || echo "unknown")

echo -e "  Bundle ID:   ${CYAN}$BUNDLE_ID${NC}"
echo -e "  App Name:    ${CYAN}$BUNDLE_NAME${NC}"
echo ""

# ─── Check ATS Configuration ────────────────────────────────────────────────

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

# Check if NSAppTransportSecurity key exists at all
if ! grep -q "NSAppTransportSecurity" "$PLIST_FILE" 2>/dev/null; then
    echo -e "${BOLD}[ATS]${NC} NSAppTransportSecurity dictionary: ${GREEN}NOT PRESENT${NC}"
    echo -e "      Default ATS enforcement is active (all connections require HTTPS)."
    echo -e "      Result: ${GREEN}PASS${NC}"
    PASS_COUNT=$((PASS_COUNT + 1))
    echo ""
else
    echo -e "${BOLD}[ATS]${NC} NSAppTransportSecurity dictionary: ${YELLOW}PRESENT${NC}"
    echo -e "      The app defines custom ATS overrides — inspecting..."
    echo ""

    # ─── 1. NSAllowsArbitraryLoads ───────────────────────────────────────

    echo -e "${BOLD}[1/5] NSAllowsArbitraryLoads${NC}"
    echo -e "      If true, ATS is completely disabled — all HTTP traffic is allowed."
    echo ""

    if grep -A1 "NSAllowsArbitraryLoads" "$PLIST_FILE" 2>/dev/null | grep -qi "<true/>"; then
        echo -e "      Value:  ${RED}true${NC}"
        echo -e "      Result: ${RED}FAIL${NC} — ATS is disabled. All plaintext HTTP connections are allowed."
        FAIL_COUNT=$((FAIL_COUNT + 1))
    elif grep -q "NSAllowsArbitraryLoads" "$PLIST_FILE" 2>/dev/null; then
        echo -e "      Value:  ${GREEN}false${NC}"
        echo -e "      Result: ${GREEN}PASS${NC} — ATS enforcement is active."
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        echo -e "      Value:  ${GREEN}not set (defaults to false)${NC}"
        echo -e "      Result: ${GREEN}PASS${NC} — ATS enforcement is active."
        PASS_COUNT=$((PASS_COUNT + 1))
    fi
    echo ""

    # ─── 2. NSAllowsArbitraryLoadsForMedia ───────────────────────────────

    echo -e "${BOLD}[2/5] NSAllowsArbitraryLoadsForMedia${NC}"
    echo -e "      If true, ATS is disabled for AV Foundation media loading."
    echo ""

    if grep -A1 "NSAllowsArbitraryLoadsForMedia" "$PLIST_FILE" 2>/dev/null | grep -qi "<true/>"; then
        echo -e "      Value:  ${YELLOW}true${NC}"
        echo -e "      Result: ${YELLOW}WARN${NC} — ATS disabled for media. Verify this is necessary."
        WARN_COUNT=$((WARN_COUNT + 1))
    else
        echo -e "      Value:  ${GREEN}false / not set${NC}"
        echo -e "      Result: ${GREEN}PASS${NC}"
        PASS_COUNT=$((PASS_COUNT + 1))
    fi
    echo ""

    # ─── 3. NSAllowsArbitraryLoadsInWebContent ───────────────────────────

    echo -e "${BOLD}[3/5] NSAllowsArbitraryLoadsInWebContent${NC}"
    echo -e "      If true, ATS is disabled for WKWebView / UIWebView content."
    echo ""

    if grep -A1 "NSAllowsArbitraryLoadsInWebContent" "$PLIST_FILE" 2>/dev/null | grep -qi "<true/>"; then
        echo -e "      Value:  ${YELLOW}true${NC}"
        echo -e "      Result: ${YELLOW}WARN${NC} — Web views can load HTTP content. Risk of MitM in web views."
        WARN_COUNT=$((WARN_COUNT + 1))
    else
        echo -e "      Value:  ${GREEN}false / not set${NC}"
        echo -e "      Result: ${GREEN}PASS${NC}"
        PASS_COUNT=$((PASS_COUNT + 1))
    fi
    echo ""

    # ─── 4. NSAllowsLocalNetworking ──────────────────────────────────────

    echo -e "${BOLD}[4/5] NSAllowsLocalNetworking${NC}"
    echo -e "      If true, plain HTTP is allowed for local network (Bonjour, LAN)."
    echo ""

    if grep -A1 "NSAllowsLocalNetworking" "$PLIST_FILE" 2>/dev/null | grep -qi "<true/>"; then
        echo -e "      Value:  ${YELLOW}true${NC}"
        echo -e "      Result: ${YELLOW}WARN${NC} — Local networking exempted from ATS. Common for IoT apps."
        WARN_COUNT=$((WARN_COUNT + 1))
    else
        echo -e "      Value:  ${GREEN}false / not set${NC}"
        echo -e "      Result: ${GREEN}PASS${NC}"
        PASS_COUNT=$((PASS_COUNT + 1))
    fi
    echo ""

    # ─── 5. NSExceptionDomains ───────────────────────────────────────────

    echo -e "${BOLD}[5/5] NSExceptionDomains${NC}"
    echo -e "      Per-domain ATS overrides. Each domain may weaken security individually."
    echo ""

    if grep -q "NSExceptionDomains" "$PLIST_FILE" 2>/dev/null; then
        # Extract domain names from exception list
        # Domains are <key> elements inside the NSExceptionDomains dict
        echo -e "      ${YELLOW}Exception domains found:${NC}"

        # Use awk to extract domains between NSExceptionDomains and the closing dict
        IN_EXCEPTIONS=false
        DEPTH=0
        while IFS= read -r line; do
            if echo "$line" | grep -q "NSExceptionDomains"; then
                IN_EXCEPTIONS=true
                continue
            fi
            if [ "$IN_EXCEPTIONS" = true ]; then
                if echo "$line" | grep -q "<dict>"; then
                    DEPTH=$((DEPTH + 1))
                fi
                if echo "$line" | grep -q "</dict>"; then
                    DEPTH=$((DEPTH - 1))
                    if [ "$DEPTH" -lt 0 ]; then
                        break
                    fi
                fi
                # Domain keys are at depth 1
                if [ "$DEPTH" -eq 1 ]; then
                    DOMAIN=$(echo "$line" | grep "<key>" | sed 's/.*<key>\(.*\)<\/key>.*/\1/' || true)
                    if [ -n "$DOMAIN" ] && ! echo "$DOMAIN" | grep -q "^NS"; then
                        # Check if this domain allows insecure loads
                        echo -e "        - ${CYAN}${DOMAIN}${NC}"
                    fi
                fi
            fi
        done < "$PLIST_FILE"

        echo ""
        echo -e "      Result: ${YELLOW}REVIEW${NC} — Verify each exception domain is necessary."
        WARN_COUNT=$((WARN_COUNT + 1))
    else
        echo -e "      ${GREEN}No exception domains defined.${NC}"
        echo -e "      Result: ${GREEN}PASS${NC}"
        PASS_COUNT=$((PASS_COUNT + 1))
    fi
    echo ""
fi

# ─── Raw ATS dictionary dump ────────────────────────────────────────────────

echo -e "${BOLD}[Raw] Full NSAppTransportSecurity dictionary:${NC}"
echo ""

if command -v plutil &>/dev/null; then
    # macOS: use plutil to extract and pretty-print the ATS dict
    ATS_JSON=$(plutil -extract NSAppTransportSecurity json -o - "$PLIST_FILE" 2>/dev/null || echo "{}")
    if [ "$ATS_JSON" != "{}" ] && [ -n "$ATS_JSON" ]; then
        echo "$ATS_JSON" | python3 -m json.tool 2>/dev/null || echo "$ATS_JSON"
    else
        echo "  (empty or not present)"
    fi
else
    # Fallback: grep the XML
    grep -A 50 "NSAppTransportSecurity" "$PLIST_FILE" 2>/dev/null | head -50 || echo "  (not present)"
fi
echo ""

# ─── Summary ─────────────────────────────────────────────────────────────────

echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "${BOLD}  Summary${NC}"
echo -e "${BOLD}═══════════════════════════════════════════════════════════${NC}"
echo -e "  Checks passed:  ${GREEN}${PASS_COUNT}${NC}"
echo -e "  Warnings:       ${YELLOW}${WARN_COUNT}${NC}"
echo -e "  Checks failed:  ${RED}${FAIL_COUNT}${NC}"
echo ""

if [ "$FAIL_COUNT" -gt 0 ]; then
    echo -e "  ${RED}${BOLD}ATS IS DISABLED OR WEAKENED${NC}"
    echo -e "  The app allows insecure HTTP traffic. Data in transit is at risk of"
    echo -e "  interception via man-in-the-middle attacks."
    echo ""
    echo -e "  ${BOLD}Remediation:${NC}"
    echo -e "    - Remove NSAllowsArbitraryLoads or set it to false"
    echo -e "    - Use NSExceptionDomains only for specific third-party domains that"
    echo -e "      genuinely do not support HTTPS"
    echo -e "    - Enable HTTPS on all backend endpoints"
elif [ "$WARN_COUNT" -gt 0 ]; then
    echo -e "  ${YELLOW}${BOLD}ATS HAS PARTIAL EXCEPTIONS${NC}"
    echo -e "  Review each exception to confirm it is justified."
else
    echo -e "  ${GREEN}${BOLD}ATS CONFIGURATION IS SECURE${NC}"
    echo -e "  All connections enforce HTTPS with default ATS requirements."
fi
echo ""

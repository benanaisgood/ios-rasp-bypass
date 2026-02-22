#!/usr/bin/env bash
# =============================================================================
# iOS RASP Bypass Toolkit — Interactive Runner
# =============================================================================
# Usage: ./run.sh
# Prompts you to select which test cases to run, then executes them.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS="$SCRIPT_DIR/scripts"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# =============================================================================
# Header
# =============================================================================
print_header() {
  echo ""
  echo -e "${BOLD}${BLUE}╔══════════════════════════════════════════════════════╗${RESET}"
  echo -e "${BOLD}${BLUE}║        iOS RASP Bypass Toolkit — Runner v1.0         ║${RESET}"
  echo -e "${BOLD}${BLUE}╚══════════════════════════════════════════════════════╝${RESET}"
  echo ""
}

# =============================================================================
# Menu
# =============================================================================
print_menu() {
  echo -e "${BOLD}Available Test Cases:${RESET}"
  echo ""
  echo -e "  ${CYAN}[01]${RESET} Root / Jailbreak Detection Bypass     ${YELLOW}(Frida)${RESET}"
  echo -e "  ${CYAN}[02]${RESET} SSL / Certificate Pinning Bypass       ${YELLOW}(Frida)${RESET}"
  echo -e "  ${CYAN}[03]${RESET} Runtime Code Injection                 ${YELLOW}(Frida)${RESET}"
  echo -e "  ${CYAN}[04]${RESET} Tampering & Repatching                 ${YELLOW}(Guide)${RESET}"
  echo -e "  ${CYAN}[05]${RESET} Binary Protection Checks (PIE/Canary/ARC) ${YELLOW}(Shell)${RESET}"
  echo -e "  ${CYAN}[06]${RESET} Keyboard Cache Analysis                ${YELLOW}(Guide)${RESET}"
  echo -e "  ${CYAN}[07]${RESET} App Transport Security (ATS) Check     ${YELLOW}(Shell)${RESET}"
  echo -e "  ${CYAN}[08]${RESET} Background Snapshot Caching            ${YELLOW}(Guide)${RESET}"
  echo -e "  ${CYAN}[09]${RESET} Sensitive Data in Logs                 ${YELLOW}(Frida)${RESET}"
  echo -e "  ${CYAN}[10]${RESET} Local Storage Security                 ${YELLOW}(Frida)${RESET}"
  echo ""
  echo -e "  ${CYAN}[all]${RESET} Run all automated tests (01, 02, 03, 05, 07, 09, 10)"
  echo -e "  ${CYAN}[q]${RESET}   Quit"
  echo ""
}

# =============================================================================
# Helpers
# =============================================================================
require_frida() {
  if ! command -v frida &>/dev/null; then
    echo -e "${RED}✗ Frida not found. Install with: pip3 install frida-tools${RESET}"
    exit 1
  fi
}

prompt_bundle_id() {
  if [[ -z "${BUNDLE_ID:-}" ]]; then
    echo -e "${YELLOW}Enter the app bundle ID (e.g. com.example.app):${RESET} "
    read -r BUNDLE_ID
    if [[ -z "$BUNDLE_ID" ]]; then
      echo -e "${RED}✗ Bundle ID is required for Frida tests.${RESET}"
      exit 1
    fi
  fi
}

prompt_binary_path() {
  if [[ -z "${BINARY_PATH:-}" ]]; then
    echo -e "${YELLOW}Enter the path to the app binary or .ipa (e.g. /path/to/App.app/App):${RESET} "
    read -r BINARY_PATH
    if [[ ! -f "$BINARY_PATH" ]]; then
      echo -e "${RED}✗ File not found: $BINARY_PATH${RESET}"
      exit 1
    fi
  fi
}

prompt_plist_path() {
  if [[ -z "${PLIST_PATH:-}" ]]; then
    echo -e "${YELLOW}Enter the path to Info.plist (e.g. /path/to/App.app/Info.plist):${RESET} "
    read -r PLIST_PATH
    if [[ ! -f "$PLIST_PATH" ]]; then
      echo -e "${RED}✗ File not found: $PLIST_PATH${RESET}"
      exit 1
    fi
  fi
}

run_frida_script() {
  local num="$1"
  local name="$2"
  local script="$3"

  echo ""
  echo -e "${BOLD}${GREEN}▶ Running Test $num — $name${RESET}"
  echo -e "${CYAN}  Script: $script${RESET}"
  require_frida
  prompt_bundle_id
  echo ""
  echo -e "${YELLOW}  Spawning app and injecting Frida script...${RESET}"
  echo -e "${YELLOW}  Press Ctrl+C to stop.${RESET}"
  echo ""
  frida -U -f "$BUNDLE_ID" -l "$SCRIPTS/$script" --no-pause
}

open_guide() {
  local num="$1"
  local name="$2"
  local guide="$3"

  echo ""
  echo -e "${BOLD}${GREEN}▶ Test $num — $name${RESET}"
  echo -e "${CYAN}  This is a manual test. Opening guide...${RESET}"
  echo ""
  if command -v open &>/dev/null; then
    open "$SCRIPTS/$guide"
  else
    cat "$SCRIPTS/$guide"
  fi
  echo ""
  echo -e "${YELLOW}  Follow the steps in the guide and mark PASS/FAIL in README.md when done.${RESET}"
}

# =============================================================================
# Individual test runners
# =============================================================================
run_01() { run_frida_script "01" "Root / Jailbreak Detection Bypass" "01-root-detection-bypass.js"; }
run_02() { run_frida_script "02" "SSL / Certificate Pinning Bypass" "02-ssl-pinning-bypass.js"; }
run_03() { run_frida_script "03" "Runtime Code Injection" "03-runtime-injection.js"; }
run_09() { run_frida_script "09" "Sensitive Data in Logs" "09-sensitive-info-logs.js"; }
run_10() { run_frida_script "10" "Local Storage Security" "10-local-storage.js"; }

run_04() { open_guide "04" "Tampering & Repatching" "04-tampering-repatching.md"; }
run_06() { open_guide "06" "Keyboard Cache Analysis" "06-keyboard-cache.md"; }
run_08() { open_guide "08" "Background Snapshot Caching" "08-background-image-caching.md"; }

run_05() {
  echo ""
  echo -e "${BOLD}${GREEN}▶ Running Test 05 — Binary Protection Checks${RESET}"
  chmod +x "$SCRIPTS/05-binary-checks.sh"
  prompt_binary_path
  echo ""
  "$SCRIPTS/05-binary-checks.sh" "$BINARY_PATH"
}

run_07() {
  echo ""
  echo -e "${BOLD}${GREEN}▶ Running Test 07 — App Transport Security (ATS) Check${RESET}"
  chmod +x "$SCRIPTS/07-ats-check.sh"
  prompt_plist_path
  echo ""
  "$SCRIPTS/07-ats-check.sh" "$PLIST_PATH"
}

run_all_automated() {
  echo ""
  echo -e "${BOLD}${YELLOW}Running all automated tests (01, 02, 03, 05, 07, 09, 10)...${RESET}"
  echo -e "${YELLOW}Note: Frida tests will run sequentially. Press Ctrl+C after each to move to the next.${RESET}"
  echo ""

  prompt_bundle_id
  prompt_binary_path
  prompt_plist_path

  run_01
  run_02
  run_03
  run_05
  run_07
  run_09
  run_10

  echo ""
  echo -e "${BOLD}${GREEN}✓ All automated tests complete!${RESET}"
  echo -e "${YELLOW}  Manual tests (04, 06, 08) require guides — run them individually.${RESET}"
}

# =============================================================================
# Main loop
# =============================================================================
print_header

while true; do
  print_menu
  echo -ne "${BOLD}Select test(s) to run (e.g. 01, 02 03, all, q): ${RESET}"
  read -r INPUT

  # Trim whitespace, lowercase
  INPUT=$(echo "$INPUT" | tr '[:upper:]' '[:lower:]' | xargs)

  [[ "$INPUT" == "q" || "$INPUT" == "quit" || "$INPUT" == "exit" ]] && echo -e "\n${GREEN}Bye! 🐾${RESET}\n" && exit 0

  if [[ "$INPUT" == "all" ]]; then
    run_all_automated
  else
    # Support comma or space-separated input
    IFS=', ' read -ra CHOICES <<< "$INPUT"
    for CHOICE in "${CHOICES[@]}"; do
      # Strip leading zeros for comparison but keep formatted
      NUM=$(echo "$CHOICE" | sed 's/^0*//')
      case "$NUM" in
        1)  run_01 ;;
        2)  run_02 ;;
        3)  run_03 ;;
        4)  run_04 ;;
        5)  run_05 ;;
        6)  run_06 ;;
        7)  run_07 ;;
        8)  run_08 ;;
        9)  run_09 ;;
        10) run_10 ;;
        *)  echo -e "${RED}✗ Unknown option: $CHOICE${RESET}" ;;
      esac
    done
  fi

  echo ""
  echo -e "${CYAN}─────────────────────────────────────────────────────${RESET}"
done

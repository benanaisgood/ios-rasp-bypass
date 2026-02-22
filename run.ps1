# =============================================================================
# iOS RASP Bypass Toolkit — Interactive Runner (Windows PowerShell)
# =============================================================================
# Usage: .\run.ps1
# Prompts you to select which test cases to run, then executes them.
# Requirements: Python 3, Frida (pip install frida-tools), pip install lief
# =============================================================================

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Scripts = Join-Path $ScriptDir "scripts"

# Colors via Write-Host
function Write-Header {
    Write-Host ""
    Write-Host "╔══════════════════════════════════════════════════════╗" -ForegroundColor Blue
    Write-Host "║        iOS RASP Bypass Toolkit — Runner v1.0         ║" -ForegroundColor Blue
    Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Blue
    Write-Host ""
}

function Write-Menu {
    Write-Host "Available Test Cases:" -ForegroundColor White
    Write-Host ""
    Write-Host "  [01] Root / Jailbreak Detection Bypass     " -NoNewline -ForegroundColor Cyan
    Write-Host "(Frida)" -ForegroundColor Yellow
    Write-Host "  [02] SSL / Certificate Pinning Bypass      " -NoNewline -ForegroundColor Cyan
    Write-Host "(Frida)" -ForegroundColor Yellow
    Write-Host "  [03] Runtime Code Injection                " -NoNewline -ForegroundColor Cyan
    Write-Host "(Frida)" -ForegroundColor Yellow
    Write-Host "  [04] Tampering & Repatching                " -NoNewline -ForegroundColor Cyan
    Write-Host "(Guide)" -ForegroundColor Yellow
    Write-Host "  [05] Binary Protection Checks (PIE/Canary/ARC) " -NoNewline -ForegroundColor Cyan
    Write-Host "(Python)" -ForegroundColor Yellow
    Write-Host "  [06] Keyboard Cache Analysis               " -NoNewline -ForegroundColor Cyan
    Write-Host "(Guide)" -ForegroundColor Yellow
    Write-Host "  [07] App Transport Security (ATS) Check    " -NoNewline -ForegroundColor Cyan
    Write-Host "(Python)" -ForegroundColor Yellow
    Write-Host "  [08] Background Snapshot Caching           " -NoNewline -ForegroundColor Cyan
    Write-Host "(Guide)" -ForegroundColor Yellow
    Write-Host "  [09] Sensitive Data in Logs                " -NoNewline -ForegroundColor Cyan
    Write-Host "(Frida)" -ForegroundColor Yellow
    Write-Host "  [10] Local Storage Security                " -NoNewline -ForegroundColor Cyan
    Write-Host "(Frida)" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  [all] Run all automated tests (01, 02, 03, 05, 07, 09, 10)" -ForegroundColor Cyan
    Write-Host "  [q]   Quit" -ForegroundColor Cyan
    Write-Host ""
}

function Require-Frida {
    if (-not (Get-Command frida -ErrorAction SilentlyContinue)) {
        Write-Host "[!] Frida not found. Install with: pip install frida-tools" -ForegroundColor Red
        return $false
    }
    return $true
}

function Require-Python {
    if (-not (Get-Command python -ErrorAction SilentlyContinue) -and -not (Get-Command python3 -ErrorAction SilentlyContinue)) {
        Write-Host "[!] Python not found. Install from: https://python.org" -ForegroundColor Red
        return $false
    }
    return $true
}

function Get-PythonCmd {
    if (Get-Command python3 -ErrorAction SilentlyContinue) { return "python3" }
    return "python"
}

$global:BundleId = ""
$global:BinaryPath = ""
$global:PlistPath = ""

function Prompt-BundleId {
    if ($global:BundleId -eq "") {
        $global:BundleId = Read-Host "  Enter app bundle ID (e.g. com.example.app)"
    }
}

function Prompt-BinaryPath {
    if ($global:BinaryPath -eq "") {
        $global:BinaryPath = Read-Host "  Enter path to app binary or .ipa"
        if (-not (Test-Path $global:BinaryPath)) {
            Write-Host "[!] File not found: $global:BinaryPath" -ForegroundColor Red
            $global:BinaryPath = ""
        }
    }
}

function Prompt-PlistPath {
    if ($global:PlistPath -eq "") {
        $global:PlistPath = Read-Host "  Enter path to Info.plist or .ipa"
        if (-not (Test-Path $global:PlistPath)) {
            Write-Host "[!] File not found: $global:PlistPath" -ForegroundColor Red
            $global:PlistPath = ""
        }
    }
}

function Run-FridaScript($num, $name, $script) {
    Write-Host ""
    Write-Host "▶ Running Test $num — $name" -ForegroundColor Green
    Write-Host "  Script: $script" -ForegroundColor Cyan
    if (-not (Require-Frida)) { return }
    Prompt-BundleId
    Write-Host "  Spawning app and injecting Frida script..." -ForegroundColor Yellow
    Write-Host "  Press Ctrl+C to stop." -ForegroundColor Yellow
    Write-Host ""
    $scriptPath = Join-Path $Scripts $script
    frida -U -f $global:BundleId -l $scriptPath --no-pause
}

function Open-Guide($num, $name, $guide) {
    Write-Host ""
    Write-Host "▶ Test $num — $name" -ForegroundColor Green
    Write-Host "  This is a manual test. Opening guide..." -ForegroundColor Cyan
    $guidePath = Join-Path $Scripts $guide
    Start-Process $guidePath
    Write-Host "  Follow the steps in the guide and mark PASS/FAIL in README.md when done." -ForegroundColor Yellow
}

function Run-PythonScript($num, $name, $script, $promptType) {
    Write-Host ""
    Write-Host "▶ Running Test $num — $name" -ForegroundColor Green
    if (-not (Require-Python)) { return }
    $pyCmd = Get-PythonCmd
    $scriptPath = Join-Path $Scripts $script

    if ($promptType -eq "binary") {
        Prompt-BinaryPath
        if ($global:BinaryPath -eq "") { return }
        & $pyCmd $scriptPath $global:BinaryPath
    } elseif ($promptType -eq "plist") {
        Prompt-PlistPath
        if ($global:PlistPath -eq "") { return }
        & $pyCmd $scriptPath $global:PlistPath
    }
}

function Run-01 { Run-FridaScript "01" "Root / Jailbreak Detection Bypass" "01-root-detection-bypass.js" }
function Run-02 { Run-FridaScript "02" "SSL / Certificate Pinning Bypass" "02-ssl-pinning-bypass.js" }
function Run-03 { Run-FridaScript "03" "Runtime Code Injection" "03-runtime-injection.js" }
function Run-04 { Open-Guide "04" "Tampering & Repatching" "04-tampering-repatching.md" }
function Run-05 { Run-PythonScript "05" "Binary Protection Checks" "05-binary-checks.py" "binary" }
function Run-06 { Open-Guide "06" "Keyboard Cache Analysis" "06-keyboard-cache.md" }
function Run-07 { Run-PythonScript "07" "App Transport Security (ATS) Check" "07-ats-check.py" "plist" }
function Run-08 { Open-Guide "08" "Background Snapshot Caching" "08-background-image-caching.md" }
function Run-09 { Run-FridaScript "09" "Sensitive Data in Logs" "09-sensitive-info-logs.js" }
function Run-10 { Run-FridaScript "10" "Local Storage Security" "10-local-storage.js" }

function Run-All {
    Write-Host ""
    Write-Host "Running all automated tests (01, 02, 03, 05, 07, 09, 10)..." -ForegroundColor Yellow
    Write-Host "Note: Frida tests run sequentially. Press Ctrl+C after each to move to the next." -ForegroundColor Yellow
    Prompt-BundleId
    Prompt-BinaryPath
    Prompt-PlistPath
    Run-01; Run-02; Run-03; Run-05; Run-07; Run-09; Run-10
    Write-Host ""
    Write-Host "✓ All automated tests complete!" -ForegroundColor Green
    Write-Host "  Manual tests (04, 06, 08) require guides — run them individually." -ForegroundColor Yellow
}

# =============================================================================
# Main loop
# =============================================================================
Write-Header

while ($true) {
    Write-Menu
    $input = Read-Host "Select test(s) to run (e.g. 01, 02 03, all, q)"
    $input = $input.Trim().ToLower()

    if ($input -eq "q" -or $input -eq "quit" -or $input -eq "exit") {
        Write-Host "`nBye! 🐾`n" -ForegroundColor Green
        break
    }

    if ($input -eq "all") {
        Run-All
    } else {
        # Support comma or space-separated input
        $choices = $input -split '[,\s]+' | Where-Object { $_ -ne "" }
        foreach ($choice in $choices) {
            $num = [int]$choice
            switch ($num) {
                1  { Run-01 }
                2  { Run-02 }
                3  { Run-03 }
                4  { Run-04 }
                5  { Run-05 }
                6  { Run-06 }
                7  { Run-07 }
                8  { Run-08 }
                9  { Run-09 }
                10 { Run-10 }
                default { Write-Host "[!] Unknown option: $choice" -ForegroundColor Red }
            }
        }
    }

    Write-Host ""
    Write-Host "─────────────────────────────────────────────────────" -ForegroundColor Cyan
}

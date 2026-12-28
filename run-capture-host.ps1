# Launches the packet capture service on the Windows host (not in Docker).
# Required so Scapy sees real LAN traffic (192.168.x) instead of Docker bridge
# veth (172.18.x). Must be run as Administrator (Npcap requires it).
#
# Usage:
#     # As Administrator, from the repo root:
#     powershell -ExecutionPolicy Bypass -File .\run-capture-host.ps1
#
#     # Override interface (default: Wi-Fi). Use the *exact* Scapy name --
#     # find yours with:
#     #     python -c "from scapy.arch.windows import get_windows_if_list; \
#     #                [print(i['name']) for i in get_windows_if_list()]"
#     powershell -ExecutionPolicy Bypass -File .\run-capture-host.ps1 -Interface "Ethernet"

param(
    [string]$Interface = $env:CAPTURE_INTERFACE
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

# Native commands (python, etc.) often write progress / warnings to stderr;
# under "Stop" mode PowerShell would otherwise treat that as a terminating
# error and abort the script. Toggle to "Continue" right before each native
# call and rely on $LASTEXITCODE to detect actual failure.
$nativeEAP = "Continue"

# 1) Admin check (Npcap requires elevation for promiscuous capture).
$me = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Must run this script as Administrator. Right-click PowerShell -> Run as administrator."
    exit 1
}

# 2) Default interface -- your machine has 'Wi-Fi' and 'Ethernet'.
if (-not $Interface) { $Interface = "Wi-Fi" }

# 3) Secrets file presence check (clear error beats KeyError later).
$pwFile = Join-Path $PSScriptRoot ".secrets\redis_password"
if (-not (Test-Path $pwFile)) {
    Write-Error "Missing $pwFile -- run scripts/init-secrets.ps1 first."
    exit 1
}

# 4) Verify the chosen interface exists in Scapy's view of the OS.
$probeScript = Join-Path $env:TEMP "outside_probe_iface.py"
@'
import sys
from scapy.arch.windows import get_windows_if_list
target = sys.argv[1]
ifs = get_windows_if_list()
names = [i["name"] for i in ifs]
if target not in names:
    print("AVAILABLE: " + ", ".join(names))
    sys.exit(2)
print("OK " + target)
'@ | Set-Content -Path $probeScript -Encoding UTF8

$prevEAP = $ErrorActionPreference
$ErrorActionPreference = $nativeEAP
$probe = & python $probeScript $Interface 2>&1
$probeExit = $LASTEXITCODE
$ErrorActionPreference = $prevEAP
if ($probeExit -ne 0) {
    Write-Error "Scapy cannot see interface '$Interface'. Available:`n$probe"
    exit 1
}

# 5) Backend imports require backend/ as CWD (e.g. `from config import settings`).
$env:PYTHONPATH    = (Resolve-Path .\backend).Path
$env:REDIS_HOST    = "localhost"
$env:REDIS_PORT    = "6379"
$env:REDIS_DB      = "0"
$env:REDIS_PASSWORD = (Get-Content $pwFile -Raw).Trim()
$env:CAPTURE_INTERFACE = $Interface
$env:LOG_LEVEL     = if ($env:LOG_LEVEL) { $env:LOG_LEVEL } else { "INFO" }

Write-Host ""
Write-Host "=== Outside host capture ===" -ForegroundColor Cyan
Write-Host "  Interface : $Interface"
$redisDisplay = "$($env:REDIS_HOST):$($env:REDIS_PORT) (db=$($env:REDIS_DB))"
Write-Host "  Redis     : $redisDisplay"
Write-Host "  PYTHONPATH: $env:PYTHONPATH"
Write-Host ""
Write-Host "Press Ctrl+C to stop." -ForegroundColor Yellow
Write-Host ""

# 6) Run from inside backend/ so module-relative imports resolve.
Push-Location .\backend
try {
    $ErrorActionPreference = $nativeEAP
    & python capture_service.py
} finally {
    Pop-Location
}


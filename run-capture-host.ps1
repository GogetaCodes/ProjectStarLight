# Launches the packet capture service on the Windows host (not in Docker).
# Required so Scapy sees real LAN traffic (192.168.x) instead of Docker bridge
# veth (172.18.x). Must be run as Administrator.
#
# Usage:  powershell -ExecutionPolicy Bypass -File .\run-capture-host.ps1
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$env:REDIS_HOST     = "localhost"
$env:REDIS_PORT     = "6379"
$env:REDIS_PASSWORD = (Get-Content .secrets\redis_password -Raw).Trim()

Write-Host "Starting host capture -> redis $($env:REDIS_HOST):$($env:REDIS_PORT)" -ForegroundColor Cyan
python backend\capture_service.py

<#
.SYNOPSIS
  AEGIS AI Firewall — initialize runtime secrets (Windows / PowerShell port).
.DESCRIPTION
  PowerShell equivalent of scripts/init-secrets.sh for operators on Windows
  where Git-Bash fork() is unreliable (exit 0xC0000142 "Could not fork child
  process"). Generates 32-byte hex tokens and Ed25519 PEM signing keys for
  every secret referenced by docker-compose.yml. Idempotent: existing
  non-empty files are preserved.
.NOTES
  Requires OpenSSL on PATH (Docker Desktop ships one at
  "C:\Program Files\Docker\Docker\resources\bin\openssl.exe") OR a Python
  interpreter with the `cryptography` package. The script auto-selects.
#>

[CmdletBinding()]
param(
    [string]$SecretsDir = ".secrets"
)

$ErrorActionPreference = "Stop"

# --- Resolve generator backends --------------------------------------------
$opensslCmd = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $opensslCmd) {
    $dockerOpenssl = "C:\Program Files\Docker\Docker\resources\bin\openssl.exe"
    if (Test-Path $dockerOpenssl) { $opensslCmd = @{ Source = $dockerOpenssl } }
}
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $opensslCmd -and -not $pythonCmd) {
    throw "Neither openssl nor python is available on PATH. Install one of them and retry."
}

function New-HexSecret {
    if ($opensslCmd) {
        & $opensslCmd.Source rand -hex 32
    }
    else {
        & $pythonCmd.Source -c "import secrets;print(secrets.token_hex(32))"
    }
}

function New-Ed25519Pem {
    if ($opensslCmd) {
        & $opensslCmd.Source genpkey -algorithm ED25519 2>$null
    }
    else {
        $py = @"
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
k = Ed25519PrivateKey.generate()
import sys
sys.stdout.write(k.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
).decode())
"@
        & $pythonCmd.Source -c $py
    }
}

# --- Ensure secrets dir -----------------------------------------------------
if (-not (Test-Path $SecretsDir)) {
    New-Item -ItemType Directory -Path $SecretsDir | Out-Null
}

# BF6 Ed25519 signing keys vs. hex tokens ------------------------------------
$ed25519Secrets = @('audit_signing_key', 'llm_manifest_signing_key')
$secrets = @(
    'db_password',
    'redis_password',
    'api_key',
    'influx_password',
    'influx_token',
    'audit_signing_key',
    'llm_manifest_signing_key'
)

foreach ($name in $secrets) {
    $path = Join-Path $SecretsDir $name
    if ((Test-Path $path) -and ((Get-Item $path).Length -gt 0)) {
        Write-Host "  $name`: existing (kept)"
        continue
    }
    if ($ed25519Secrets -contains $name) {
        $value = New-Ed25519Pem
    }
    else {
        $value = New-HexSecret
    }
    # -NoNewline avoids a trailing CR/LF that would break PEM consumers on Linux.
    [System.IO.File]::WriteAllText(
        (Resolve-Path -LiteralPath (Split-Path $path -Parent)).Path + "\" + (Split-Path $path -Leaf),
        ($value -join "`n")
    )
    Write-Host "  $name`: generated"
}

# --- Emit .env defaults (no secrets) ---------------------------------------
$envFile = ".env"
if (-not ((Test-Path $envFile) -and ((Get-Item $envFile).Length -gt 0))) {
    @(
        '# AEGIS AI Firewall — generated defaults. Edit as needed.',
        '# Secrets live in .secrets/ and are mounted by docker-compose.yml.',
        'AEGIS_ENV=production',
        'LOG_LEVEL=INFO',
        'CORS_ALLOWED_ORIGINS=http://localhost:3000',
        'CAPTURE_INTERFACE=eth0',
        'VITE_API_BASE=/api'
    ) | Set-Content -LiteralPath $envFile -Encoding UTF8
    Write-Host "  .env: generated"
}
else {
    Write-Host "  .env: existing (kept)"
}

Write-Host "Secrets initialized in $SecretsDir/"

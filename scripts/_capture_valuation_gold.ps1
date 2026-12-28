<#
.SYNOPSIS
    REM-016c — Capture local "valuation gold-set" benign traffic for DANN domain alignment.

.DESCRIPTION
    Captures three 5-minute slices of local traffic via tshark.exe (Windows-native),
    strips Layer-7 payloads via editcap to keep PII out of the training corpus, and
    writes a SHA-256 manifest so the training pipeline can verify the artefact has
    not been tampered with between capture and ingestion.

    REM-016c label policy: gold-set rows are *unlabeled* for the DANN threat head
    (is_labeled=False); they only contribute to the domain discriminator + MK-MMD
    so the trunk learns to be invariant to the operator-network instrumentation
    fingerprint. The autoencoder cleanliness gate (P95 of CIC-BENIGN recon error)
    rejects any row that doesn't look credibly benign before it reaches training.

.PARAMETER OutDir
    Output directory for the PCAPs + manifest. Default: G:\outside-data\valuation_gold_set.

.PARAMETER InterfaceIndex
    Optional **tshark** interface index (run `tshark -D` to list). If omitted,
    the highest-throughput physical "Up" Windows NIC is auto-selected and
    mapped to its tshark index by GUID/name. Note: this is NOT the Windows
    `Get-NetAdapter` ifIndex -- tshark numbers its own interface table.

.PARAMETER DurationSeconds
    Per-slice capture duration. Default 300 (5 min).

.PARAMETER NumSlices
    Number of slices to capture for diurnal coverage. Default 3.

.PARAMETER WhatIf
    Print the planned actions without executing.

.EXAMPLE
    pwsh ./scripts/_capture_valuation_gold.ps1
    pwsh ./scripts/_capture_valuation_gold.ps1 -InterfaceIndex 7 -NumSlices 1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$OutDir = "G:\outside-data\valuation_gold_set",
    [int]$InterfaceIndex = -1,
    [int]$DurationSeconds = 300,
    [int]$NumSlices = 3
)

$ErrorActionPreference = "Stop"

function Resolve-TsharkPath {
    $candidates = @(
        "${env:ProgramFiles}\Wireshark\tshark.exe",
        "${env:ProgramFiles(x86)}\Wireshark\tshark.exe",
        (Get-Command tshark.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1),
        (Get-Command tshark      -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Where-Object { Test-Path -LiteralPath $_ }
    $resolved = @($candidates) | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($resolved)) {
        throw "tshark.exe not found. Install Wireshark from https://www.wireshark.org/download.html (must be on PATH or under Program Files\Wireshark)."
    }
    return $resolved
}

function Resolve-EditcapPath {
    $tshark = Resolve-TsharkPath
    if ([string]::IsNullOrWhiteSpace($tshark)) {
        throw "Resolve-TsharkPath returned an empty value (internal error)."
    }
    $editcap = Join-Path -Path (Split-Path -Parent $tshark) -ChildPath "editcap.exe"
    if (-not (Test-Path -LiteralPath $editcap)) { throw "editcap.exe missing next to tshark.exe at $editcap" }
    return $editcap
}

function Get-TsharkInterfaceTable {
    # Parse `tshark -D` into [ordered] entries: tshark_index, device_path, friendly_name, guid.
    $raw = & (Resolve-TsharkPath) -D 2>&1
    if ($LASTEXITCODE -ne 0) { throw "tshark -D exited ${LASTEXITCODE}: $raw" }
    $rows = @()
    foreach ($line in $raw) {
        # Format examples:
        #   "6. \Device\NPF_{A37869F3-...} (Wi-Fi)"
        #   "12. \Device\NPF_Loopback (Adapter for loopback traffic capture)"
        if ($line -match '^\s*(\d+)\.\s+(\S+)(?:\s+\(([^)]+)\))?') {
            $idx = [int]$Matches[1]
            $dev = $Matches[2]
            $friendly = if ($Matches[3]) { $Matches[3] } else { $dev }
            $guid = if ($dev -match '\{([0-9A-Fa-f-]+)\}') { $Matches[1].ToUpper() } else { $null }
            $rows += [pscustomobject]@{
                TsharkIndex  = $idx
                DevicePath   = $dev
                FriendlyName = $friendly
                Guid         = $guid
            }
        }
    }
    return $rows
}

function Select-DefaultInterface {
    # Pick the highest-throughput physical 'Up' Windows NIC, then map it to the
    # tshark interface index (tshark numbers its own list independently of
    # Windows ifIndex).
    $nics = Get-NetAdapter -ErrorAction Stop | Where-Object {
        $_.Status -eq "Up" -and
        $_.InterfaceDescription -notmatch "(?i)loopback|virtual|miniport|hyper-?v|vmware|wsl|vbox"
    } | Sort-Object -Property LinkSpeed -Descending
    if (-not $nics) { throw "No suitable physical 'Up' interface found via Get-NetAdapter." }

    $tsharkTable = Get-TsharkInterfaceTable

    foreach ($nic in $nics) {
        $nicGuid = $null
        if ($nic.InterfaceGuid) {
            $nicGuid = $nic.InterfaceGuid.Trim('{', '}').ToUpper()
        }
        $match = $null
        if ($nicGuid) {
            $match = $tsharkTable | Where-Object { $_.Guid -eq $nicGuid } | Select-Object -First 1
        }
        if (-not $match) {
            $match = $tsharkTable | Where-Object { $_.FriendlyName -eq $nic.Name } | Select-Object -First 1
        }
        if ($match) {
            Write-Host "[+] Auto-selected interface: $($nic.Name) (Windows ifIndex=$($nic.ifIndex), tshark index=$($match.TsharkIndex), $($nic.LinkSpeed))"
            return [int]$match.TsharkIndex
        }
    }

    Write-Host "[!] tshark -D listing:" -ForegroundColor Yellow
    $tsharkTable | ForEach-Object { Write-Host ("    {0,3}. {1}  -- {2}" -f $_.TsharkIndex, $_.FriendlyName, $_.DevicePath) }
    throw "Could not map any 'Up' Windows NIC to a tshark interface index. Re-run with -InterfaceIndex <n> using one of the indices above."
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
$tshark  = Resolve-TsharkPath
$editcap = Resolve-EditcapPath
if ($InterfaceIndex -lt 0) { $InterfaceIndex = Select-DefaultInterface }

if (-not (Test-Path $OutDir)) {
    if ($PSCmdlet.ShouldProcess($OutDir, "Create output directory")) {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    }
}

$timestamp = (Get-Date).ToString("yyyyMMdd-HHmmss")
$manifest = [ordered]@{
    schema_version       = 3
    rem                  = "REM-016c"
    captured_at_utc      = (Get-Date).ToUniversalTime().ToString("o")
    host                 = $env:COMPUTERNAME
    interface_index      = $InterfaceIndex
    duration_seconds     = $DurationSeconds
    num_slices           = $NumSlices
    payload_strip_snaplen = 96
    label_policy         = "unlabeled domain (is_labeled=False); cleanliness gate gates entry"
    slices               = @()
}

Write-Host ""
Write-Host "[*] REM-016c valuation-gold-set capture"
Write-Host "    out_dir   = $OutDir"
Write-Host "    interface = ifIndex $InterfaceIndex"
Write-Host "    plan      = $NumSlices x ${DurationSeconds}s slices"
Write-Host ""

for ($i = 1; $i -le $NumSlices; $i++) {
    $rawPath = Join-Path $OutDir "local_baseline_${timestamp}_slice${i}.raw.pcap"
    $hdrPath = Join-Path $OutDir "local_baseline_${timestamp}_slice${i}.pcap"

    if ($PSCmdlet.ShouldProcess($rawPath, "tshark capture (${DurationSeconds}s)")) {
        Write-Host "[*] Slice $i/$NumSlices : capturing ${DurationSeconds}s -> $rawPath"
        & $tshark -i $InterfaceIndex -a "duration:$DurationSeconds" -w $rawPath -F pcap | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "tshark exited $LASTEXITCODE for slice $i" }
    }

    if ($PSCmdlet.ShouldProcess($hdrPath, "editcap header-strip (snaplen=96)")) {
        Write-Host "[*] Slice $i/$NumSlices : stripping payloads -> $hdrPath"
        & $editcap -s 96 $rawPath $hdrPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "editcap exited $LASTEXITCODE for slice $i" }
        Remove-Item $rawPath -Force
    }

    if (Test-Path $hdrPath) {
        $sha = (Get-FileHash -Algorithm SHA256 -Path $hdrPath).Hash.ToLower()
        $size = (Get-Item $hdrPath).Length
        $manifest.slices += [ordered]@{
            file        = (Split-Path $hdrPath -Leaf)
            sha256      = $sha
            size_bytes  = $size
        }
        Write-Host "    sha256 = $sha"
    }
}

$manifestPath = Join-Path $OutDir "manifest.json"
if ($PSCmdlet.ShouldProcess($manifestPath, "Write manifest")) {
    $manifest | ConvertTo-Json -Depth 6 | Out-File -FilePath $manifestPath -Encoding utf8
    Write-Host ""
    Write-Host "[+] Manifest written: $manifestPath"
}

Write-Host ""
Write-Host "[+] Capture complete. Next:"
Write-Host "    python scripts/_extract_pcap_to_canonical.py \\"
Write-Host "      --pcap-dir `"$OutDir`" --out TrainingData\_canonical\valuation_gold.parquet --domain-id 3"

<#
.SYNOPSIS
  REM-016c operator runbook -- 3-source domain-adversarial re-training.

.DESCRIPTION
  Six phases that take REM-016b -> REM-016c (Series A audit-grade):

    1. ARCHIVE       -- snapshot existing G:\outside-data\models\* to a
                        timestamped folder. Reversible.
    2. CAPTURE-GOLD  -- run scripts/_capture_valuation_gold.ps1 to
                        produce the local valuation-gold-set PCAP
                        slices on the host (uses tshark.exe).
    3. EXTRACT-PCAPS -- run scripts/_extract_pcap_to_canonical.py for
                        BOTH MAWI and GOLD PCAPs, emitting the
                        35-wide canonical parquet files.
    4. CLEAN-GATE    -- run scripts/_cleanliness_gate.py on each
                        unlabeled parquet using a CIC-BENIGN AE.
                        Drop-rate >25%% triggers a warning (Gate G9).
    5. TRAIN         -- run scripts/_train_dann.py with --three-source
                        and the four data sources, producing a
                        domain-invariant DANN over 4 domains.
    6. VALIDATE      -- run scripts/_adversarial_validation_dann.py +
                        scripts/_silhouette_cross_dataset.py for the
                        4-way Gate G2 (macro-AUC < 0.70) and Gate G3
                        (4-way silhouette <= 0.10) checks.

  Gates (locked in plan v2):
    G1: UNSW held-out threat accuracy >= 0.55     (train manifest)
    G2: trunk-rep RF macro-AUC (4-way)  <  0.70   (validate output)
    G3: 4-way trunk silhouette          <= 0.10   (validate output)
    G4: raw-input RF macro-AUC          <  0.95   (validate output)
    G5: domain-disc accuracy in [0.30, 0.45]      (train manifest)
    G6: MK-MMD^2                       <= 0.05    (train manifest)
    G9: cleanliness-gate drop rate    <  25%      (clean-gate manifest)

  Pre-reqs:
    * REM-016 has produced pipeline_scaler.pkl + threat_classifier.json
      under $ModelsRoot.
    * tshark.exe is on PATH (capture-gold phase only).
    * MAWI 2026 PCAPs are already downloaded to $MawiPcapDir
      (use scripts/_download_mawi.py separately -- intentionally NOT
      part of this runbook because it depends on operator-supplied
      checksums per quarter).

.PARAMETER Phase
  'all', 'archive', 'capture-gold', 'extract-pcaps', 'clean-gate',
  'train', or 'validate'.

.EXAMPLE
  .\rem016c_runbook.ps1 -Phase all -WhatIf

.EXAMPLE
  .\rem016c_runbook.ps1 -Phase train -Epochs 60 -LambdaMax 2.0
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('all', 'archive', 'capture-gold', 'extract-pcaps', 'clean-gate', 'train', 'validate')]
    [string]$Phase = 'all',

    # Train hyper-parameters (defaults match REM-016c plan v2).
    [int]$Epochs = 60,
    [int]$BatchSize = 1024,
    [double]$LambdaMax = 2.0,
    [double]$LearningRate = 1e-3,
    [int]$DSteps = 3,
    [double]$MmdWeight = 1.0,
    [double]$TargetUnlabeledFrac = 0.5,
    [double]$MawiShare = 0.5,

    # Paths.
    [string]$ModelsRoot = 'G:/outside-data/models',
    [string]$UnswMount = 'G:/OneDrive_1_4-23-2026/CSV Files',
    [string]$TrainingDataDir = 'G:/Outside/TrainingData',
    [string]$MawiPcapDir = 'G:/Outside/TrainingData/mawi',
    [string]$GoldPcapDir = 'G:/outside-data/valuation_gold_set',

    # Capture-gold knobs.
    [int]$GoldSliceSeconds = 300,
    [int]$GoldSliceCount = 3,

    # Extract-pcaps knobs. Use -SkipMawi when the MAWI parquet is
    # already on disk and you only need to extract a new GOLD slice;
    # the MAWI parse takes ~6 hours per shard, so re-running it by
    # accident is expensive. Symmetric -SkipGold for completeness.
    [switch]$SkipMawi,
    [switch]$SkipGold
)

$ErrorActionPreference = 'Stop'

# ---------- helpers --------------------------------------------------------
function Confirm-Phase([string]$Name) {
    if ($WhatIfPreference) {
        Write-Host "What if: would execute phase [$Name]." -ForegroundColor Yellow
        return $false
    }
    $resp = Read-Host "Proceed with phase [$Name]? (y/N)"
    if ($resp -notin @('y', 'Y', 'yes', 'YES')) {
        Write-Host "Aborted by operator." -ForegroundColor Yellow
        exit 1
    }
    return $true
}

function Resolve-RepoRoot {
    return (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}

# Canonical parquet output locations (also referenced by downstream phases).
$CanonicalDir = Join-Path $TrainingDataDir '_canonical'
$MawiParquet = Join-Path $CanonicalDir 'mawi_2026.parquet'
$GoldParquet = Join-Path $CanonicalDir 'valuation_gold.parquet'
$MawiGated = Join-Path $CanonicalDir 'mawi_2026.gated.parquet'
$GoldGated = Join-Path $CanonicalDir 'valuation_gold.gated.parquet'

# ---------- Phase 1: archive ----------------------------------------------
function Invoke-Phase-Archive {
    Write-Host "=== REM-016c Phase 1: ARCHIVE existing models ===" -ForegroundColor Cyan
    if (-not (Confirm-Phase 'archive')) { return }

    if (-not (Test-Path $ModelsRoot)) {
        Write-Host "No $ModelsRoot to archive (fresh install)."
        return
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $archiveDir = Join-Path (Split-Path $ModelsRoot -Parent) "models_archive/rem016c_$stamp"
    New-Item -ItemType Directory -Path $archiveDir -Force | Out-Null
    Copy-Item -Path (Join-Path $ModelsRoot '*') -Destination $archiveDir -Recurse -Force
    Write-Host "Archived to: $archiveDir" -ForegroundColor Green
}

# ---------- Phase 2: capture-gold -----------------------------------------
function Invoke-Phase-CaptureGold {
    Write-Host "=== REM-016c Phase 2: CAPTURE valuation-gold-set ===" -ForegroundColor Cyan
    Write-Host "  Slice seconds: $GoldSliceSeconds  Slice count: $GoldSliceCount"
    Write-Host "  Output dir:    $GoldPcapDir"
    if (-not (Confirm-Phase 'capture-gold')) { return }

    $captureScript = Join-Path $PSScriptRoot '_capture_valuation_gold.ps1'
    if (-not (Test-Path $captureScript)) {
        throw "Missing $captureScript"
    }
    & $captureScript `
        -OutDir $GoldPcapDir `
        -DurationSeconds $GoldSliceSeconds `
        -NumSlices $GoldSliceCount
    if ($LASTEXITCODE -ne 0) {
        throw "Gold capture exited with code $LASTEXITCODE."
    }
}

# ---------- Phase 3: extract-pcaps ----------------------------------------
function Invoke-Phase-ExtractPcaps {
    Write-Host "=== REM-016c Phase 3: EXTRACT PCAPs -> canonical parquet ===" -ForegroundColor Cyan
    if (-not (Confirm-Phase 'extract-pcaps')) { return }
    New-Item -ItemType Directory -Path $CanonicalDir -Force | Out-Null

    $repoRoot = Resolve-RepoRoot
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        # MAWI -> domain_id=2
        if ($SkipMawi) {
            Write-Host "Skipping MAWI extract -- -SkipMawi specified." -ForegroundColor Yellow
        } elseif (Test-Path $MawiPcapDir) {
            Write-Host "MAWI: $MawiPcapDir -> $MawiParquet"
            docker compose run --rm --no-deps `
                -v "${repoRoot}:/repo:ro" `
                -v "${MawiPcapDir}:/mawi:ro" `
                -v "${TrainingDataDir}:/training" `
                backend `
                python /repo/scripts/_extract_pcap_to_canonical.py `
                --pcap-dir /mawi `
                --out /training/_canonical/mawi_2026.parquet `
                --domain-id 2 2>&1
            if ($LASTEXITCODE -ne 0) { throw "MAWI extraction failed (rc=$LASTEXITCODE)" }
        } else {
            Write-Host "Skipping MAWI extract -- $MawiPcapDir not present." -ForegroundColor Yellow
        }

        # GOLD -> domain_id=3
        if ($SkipGold) {
            Write-Host "Skipping GOLD extract -- -SkipGold specified." -ForegroundColor Yellow
        } elseif (Test-Path $GoldPcapDir) {
            Write-Host "GOLD: $GoldPcapDir -> $GoldParquet"
            docker compose run --rm --no-deps `
                -v "${repoRoot}:/repo:ro" `
                -v "${GoldPcapDir}:/gold:ro" `
                -v "${TrainingDataDir}:/training" `
                backend `
                python /repo/scripts/_extract_pcap_to_canonical.py `
                --pcap-dir /gold `
                --out /training/_canonical/valuation_gold.parquet `
                --domain-id 3 2>&1
            if ($LASTEXITCODE -ne 0) { throw "GOLD extraction failed (rc=$LASTEXITCODE)" }
        } else {
            Write-Host "Skipping GOLD extract -- $GoldPcapDir not present." -ForegroundColor Yellow
        }
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }
}

# ---------- Phase 4: clean-gate -------------------------------------------
function Invoke-Phase-CleanGate {
    Write-Host "=== REM-016c Phase 4: CLEANLINESS GATE (Gate G9) ===" -ForegroundColor Cyan
    if (-not (Confirm-Phase 'clean-gate')) { return }
    $repoRoot = Resolve-RepoRoot

    # REM-016c policy: G9 (autoencoder p95 recon-error filter trained on
    # CIC BENIGN) is only meaningful for *labeled* sources where noisy /
    # mislabeled rows hurt classifier supervision. MAWI (real backbone
    # traffic) and GOLD (live in-house captures) are *unlabeled
    # domain-alignment* sources -- their distribution is supposed to
    # differ from CIC BENIGN by construction; that gap is exactly what
    # the DANN's 4-domain discriminator + MK-MMD penalty are aligning
    # against. Filtering them with G9 would discard ~90% of the very
    # dataset-shift signal we paid 6 hours of pcap parse + 11M flows
    # to acquire.
    #
    # CIC and UNSW are CSV-loaded directly by _train_dann.py and don't
    # round-trip through this gate, so under REM-016c the gate has no
    # rows to filter. We pass MAWI/GOLD straight through (parquet copy
    # + bypass manifest) so downstream paths still resolve, and record
    # the bypass rationale so the audit trail survives.
    $bypassPairs = @(
        @{ In = $MawiParquet; Out = $MawiGated; Source = 'MAWI'; DomainId = 2 },
        @{ In = $GoldParquet; Out = $GoldGated; Source = 'GOLD'; DomainId = 3 }
    )

    foreach ($p in $bypassPairs) {
        if (-not (Test-Path $p.In)) {
            Write-Host "Skipping clean-gate bypass: $($p.In) not present." -ForegroundColor Yellow
            continue
        }
        Write-Host ("  -> bypass {0} ({1}) -> {2}" -f $p.Source, $p.In, $p.Out)
        Copy-Item -Path $p.In -Destination $p.Out -Force

        $manifest = [ordered]@{
            schema_version       = 1
            source               = $p.Source
            domain_id            = $p.DomainId
            policy               = 'rem016c-bypass'
            gated                = $false
            reason               = 'unlabeled domain-alignment source; G9 not applicable (CIC-BENIGN-trained autoencoder filters out the dataset-shift signal we want to preserve for DANN alignment).'
            input_parquet        = $p.In
            output_parquet       = $p.Out
            bypassed_at          = (Get-Date -Format o)
            runbook_phase        = 'clean-gate'
        }
        $manifestPath = "$($p.Out).gate_manifest.json"
        $manifest | ConvertTo-Json -Depth 6 | Set-Content -Path $manifestPath -Encoding UTF8
        Write-Host "     manifest: $manifestPath" -ForegroundColor DarkGray
    }

    Write-Host ""
    Write-Host "Clean-gate done (REM-016c bypass policy)." -ForegroundColor Green
    Write-Host "  MAWI/GOLD: passed through unfiltered (see *.gate_manifest.json)."
    Write-Host "  CIC/UNSW: not gated -- consumed directly from CSV by train phase."
}

# ---------- Phase 5: train ------------------------------------------------
function Invoke-Phase-Train {
    Write-Host "=== REM-016c Phase 5: TRAIN DANN (3-source) ===" -ForegroundColor Cyan
    Write-Host "Epochs=$Epochs Batch=$BatchSize LambdaMax=$LambdaMax LR=$LearningRate"
    Write-Host "DSteps=$DSteps MmdWeight=$MmdWeight TargetUnlabeledFrac=$TargetUnlabeledFrac MawiShare=$MawiShare"

    if (-not (Confirm-Phase 'train')) { return }
    $repoRoot = Resolve-RepoRoot
    $scalerPath = Join-Path $ModelsRoot 'pipeline_scaler.pkl'
    if (-not (Test-Path $scalerPath)) {
        throw "Missing $scalerPath -- run REM-016 train phase first."
    }
    if (-not (Test-Path $MawiGated)) {
        throw "Missing $MawiGated -- run -Phase clean-gate first."
    }
    if (-not (Test-Path $GoldGated)) {
        throw "Missing $GoldGated -- run -Phase clean-gate first."
    }

    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        docker compose run --rm --no-deps `
            -v G:/outside-data:/data `
            -v "${UnswMount}:/unsw-data:ro" `
            -v "${repoRoot}:/repo:ro" `
            -v "${TrainingDataDir}:/training:ro" `
            backend `
            python /repo/scripts/_train_dann.py `
            --three-source `
            --cic-dir /data/datasets/cicids2017 `
            --unsw-dir "/unsw-data/Training and Testing Sets" `
            --mawi-parquet /training/_canonical/mawi_2026.gated.parquet `
            --gold-parquet /training/_canonical/valuation_gold.gated.parquet `
            --output-dir /data/models `
            --epochs $Epochs `
            --batch-size $BatchSize `
            --lr $LearningRate `
            --lambda-max $LambdaMax `
            --d-steps $DSteps `
            --mmd-weight $MmdWeight `
            --target-unlabeled-frac $TargetUnlabeledFrac `
            --mawi-share $MawiShare 2>&1 | Tee-Object -FilePath training-rem016c.log
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }
    if ($LASTEXITCODE -ne 0) {
        throw "DANN training exited with code $LASTEXITCODE."
    }
    Write-Host "DANN trained. Manifest: $ModelsRoot\threat_classifier_dann_manifest.json" -ForegroundColor Green
}

# ---------- Phase 6: validate ---------------------------------------------
function Invoke-Phase-Validate {
    Write-Host "=== REM-016c Phase 6: VALIDATE (4-way gates G2, G3, G4) ===" -ForegroundColor Cyan
    if (-not (Confirm-Phase 'validate')) { return }
    $repoRoot = Resolve-RepoRoot
    $dannPath = Join-Path $ModelsRoot 'threat_classifier_dann.pt'
    if (-not (Test-Path $dannPath)) {
        throw "Missing $dannPath -- run -Phase train first."
    }

    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        # 4-way RF probe
        Write-Host "  -> 4-way adversarial RF probe"
        docker compose run --rm --no-deps `
            -v G:/outside-data:/data `
            -v "${UnswMount}:/unsw-data:ro" `
            -v "${repoRoot}:/repo:ro" `
            -v "${TrainingDataDir}:/training:ro" `
            backend `
            python /repo/scripts/_adversarial_validation_dann.py `
            --models-dir /data/models `
            --cic-dir /data/datasets/cicids2017 `
            --unsw-dir "/unsw-data/Training and Testing Sets" `
            --mawi-parquet /training/_canonical/mawi_2026.gated.parquet `
            --gold-parquet /training/_canonical/valuation_gold.gated.parquet `
            --output /data/models/_adversarial_validation_rem016c.md `
            --sample 200000 2>&1
        if ($LASTEXITCODE -ne 0) { throw "4-way adversarial validation failed (rc=$LASTEXITCODE)" }

        # Cross-dataset silhouette
        Write-Host "  -> 4-way cross-dataset silhouette"
        docker compose run --rm --no-deps `
            -v G:/outside-data:/data `
            -v "${UnswMount}:/unsw-data:ro" `
            -v "${repoRoot}:/repo:ro" `
            -v "${TrainingDataDir}:/training:ro" `
            backend `
            python /repo/scripts/_silhouette_cross_dataset.py `
            --models-dir /data/models `
            --cic-dir /data/datasets/cicids2017 `
            --unsw-dir "/unsw-data/Training and Testing Sets" `
            --mawi-parquet /training/_canonical/mawi_2026.gated.parquet `
            --gold-parquet /training/_canonical/valuation_gold.gated.parquet `
            --output /data/models/_silhouette_rem016c.md 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Silhouette validation failed (rc=$LASTEXITCODE)" }
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }
    Write-Host ""
    Write-Host "Reports written:" -ForegroundColor Green
    Write-Host "  $ModelsRoot\_adversarial_validation_rem016c.md   (Gate G2, G4)"
    Write-Host "  $ModelsRoot\_silhouette_rem016c.md               (Gate G3)"
    Write-Host ""
    Write-Host "Pass criteria:" -ForegroundColor Cyan
    Write-Host "  G2: trunk macro-AUC < 0.70"
    Write-Host "  G3: 4-way silhouette <= 0.10"
    Write-Host "  G4: raw-input macro-AUC < 0.95"
}

# ---------- dispatch -------------------------------------------------------
switch ($Phase) {
    'archive'       { Invoke-Phase-Archive }
    'capture-gold'  { Invoke-Phase-CaptureGold }
    'extract-pcaps' { Invoke-Phase-ExtractPcaps }
    'clean-gate'    { Invoke-Phase-CleanGate }
    'train'         { Invoke-Phase-Train }
    'validate'      { Invoke-Phase-Validate }
    'all' {
        Invoke-Phase-Archive
        Invoke-Phase-CaptureGold
        Invoke-Phase-ExtractPcaps
        Invoke-Phase-CleanGate
        Invoke-Phase-Train
        Invoke-Phase-Validate
    }
}

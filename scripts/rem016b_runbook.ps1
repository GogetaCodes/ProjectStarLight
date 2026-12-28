<#
.SYNOPSIS
  REM-016b operator runbook -- domain-adversarial (DANN) re-training.

.DESCRIPTION
  Two phases on top of the existing REM-016 artefacts:

    1. TRAIN: run scripts/_train_dann.py to fit a domain-adversarial
       threat classifier on the same combined CIC+UNSW frame produced
       by REM-016. Writes threat_classifier_dann.pt + manifest next to
       the XGBoost artefacts; XGBoost is not touched.

    2. VALIDATE: run scripts/_adversarial_validation_dann.py to probe
       the DANN *trunk* representation (not the raw inputs) for
       residual dataset identity. Acceptance gate: trunk AUC < 0.65.

  Pre-reqs: REM-016 archive + train must already have produced
  pipeline_scaler.pkl in $ModelsRoot. This script does NOT re-archive
  or re-train the XGBoost classifier.

.PARAMETER Phase
  'all' (default), 'train', or 'validate'.

.PARAMETER Epochs / BatchSize / LambdaMax
  DANN hyper-parameters. Defaults match the REM-016b prep entry in the
  ledger (30 epochs, batch 1024, lambda saturating at 1.0).

.EXAMPLE
  .\rem016b_runbook.ps1 -Phase all -WhatIf

.EXAMPLE
  .\rem016b_runbook.ps1 -Phase train -Epochs 50 -LambdaMax 1.5
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('all', 'train', 'validate')]
    [string]$Phase = 'all',

    [int]$Epochs = 60,
    [int]$BatchSize = 1024,
    [double]$LambdaMax = 2.0,
    [double]$LearningRate = 1e-3,
    [int]$DSteps = 3,
    [double]$MmdWeight = 1.0,

    [string]$ModelsRoot = 'G:/outside-data/models',
    [string]$UnswMount = 'G:/OneDrive_1_4-23-2026/CSV Files'
)

$ErrorActionPreference = 'Stop'

function Confirm-Phase([string]$Name) {
    # Returns $true if the caller should proceed with side effects, $false otherwise
    # (e.g. under -WhatIf or when the operator declines the prompt).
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

function Invoke-Phase-Train {
    Write-Host "=== REM-016b Phase 1: TRAIN DANN (v3) ===" -ForegroundColor Cyan
    Write-Host "Epochs=$Epochs  BatchSize=$BatchSize  LambdaMax=$LambdaMax  LR=$LearningRate  DSteps=$DSteps  MmdWeight=$MmdWeight"
    Write-Host "Output: $ModelsRoot\threat_classifier_dann.pt"

    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $scalerPath = Join-Path $ModelsRoot 'pipeline_scaler.pkl'

    if (-not (Confirm-Phase 'train')) { return }
    if (-not (Test-Path $scalerPath)) {
        throw "Missing $scalerPath -- run REM-016 train phase first (it produces the QT scaler)."
    }

    # Docker compose writes harmless dependency-status lines (e.g. "Container outside-redis Running")
    # to stderr; under $ErrorActionPreference='Stop' + 2>&1 PowerShell promotes those to terminating
    # NativeCommandErrors. Locally relax the policy and key off $LASTEXITCODE instead.
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        docker compose run --rm --no-deps `
            -v G:/outside-data:/data `
            -v "${UnswMount}:/unsw-data:ro" `
            -v "${repoRoot}:/repo:ro" `
            backend `
            python /repo/scripts/_train_dann.py `
            --cic-dir /data/datasets/cicids2017 `
            --unsw-dir "/unsw-data/Training and Testing Sets" `
            --output-dir /data/models `
            --epochs $Epochs `
            --batch-size $BatchSize `
            --lr $LearningRate `
            --lambda-max $LambdaMax `
            --d-steps $DSteps `
            --mmd-weight $MmdWeight 2>&1 | Tee-Object -FilePath training-rem016b.log
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }

    if ($LASTEXITCODE -ne 0) {
        throw "DANN training exited with code $LASTEXITCODE -- see training-rem016b.log."
    }
    Write-Host "DANN training complete. Manifest: $ModelsRoot\threat_classifier_dann_manifest.json" -ForegroundColor Green
}

function Invoke-Phase-Validate {
    Write-Host "=== REM-016b Phase 2: VALIDATE (trunk adversarial probe) ===" -ForegroundColor Cyan

    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $dannPath = Join-Path $ModelsRoot 'threat_classifier_dann.pt'

    if (-not (Confirm-Phase 'validate')) { return }
    if (-not (Test-Path $dannPath)) {
        throw "Missing $dannPath -- run -Phase train first."
    }

    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        docker compose run --rm --no-deps `
            -v G:/outside-data:/data `
            -v "${UnswMount}:/unsw-data:ro" `
            -v "${repoRoot}:/repo:ro" `
            backend `
            python /repo/scripts/_adversarial_validation_dann.py `
            --models-dir /data/models `
            --cic-dir /data/datasets/cicids2017 `
            --unsw-dir "/unsw-data/Training and Testing Sets" `
            --output /data/models/_adversarial_validation_rem016b.md `
            --sample 200000 2>&1
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }

    if ($LASTEXITCODE -ne 0) {
        throw "DANN adversarial validation exited with code $LASTEXITCODE."
    }
    Write-Host ""
    Write-Host "Read /data/models/_adversarial_validation_rem016b.md."
    Write-Host "  trunk AUC <  0.65 -> Gate 2 PASSES" -ForegroundColor Green
    Write-Host "  trunk AUC >= 0.65 -> bump -LambdaMax / -Epochs and retrain"
}

switch ($Phase) {
    'train'    { Invoke-Phase-Train }
    'validate' { Invoke-Phase-Validate }
    'all' {
        Invoke-Phase-Train
        Invoke-Phase-Validate
    }
}

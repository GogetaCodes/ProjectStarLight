<#
.SYNOPSIS
  REM-016 operator runbook -- Generalisation re-train & validation run.

.DESCRIPTION
  Three phases: (1) ARCHIVE the REM-001d run-of-record artefacts to a
  dated subdirectory under G:/outside-data/models/_archive/, (2) TRAIN a
  fresh combined CIC+UNSW classifier with the REM-014 schema and
  REM-015 OOD-aware ensemble, (3) VALIDATE against both REM-016
  acceptance gates (UNSW held-out macro-F1 >= 0.85 AND REM-013
  adversarial AUC < 0.65).

  This script is intentionally NOT executed by CI. The user has stated
  they will run it manually on their 2080 Super box. Each phase prints
  the exact docker compose command and prompts for confirmation before
  proceeding so the operator stays in the loop.

.NOTES
  GPU: 2080 Super (8 GB VRAM, Turing, sm_75). The REM-001d run-of-record
  was on a 5070 Ti (16 GB VRAM, Blackwell, sm_120). Two consequences:

    * XGBoost: tree_method='hist' device='cuda' fits comfortably in 8 GB
      for the merged ~3M-row 42-feature frame (~500 MB on-device).
      No change required.
    * Autoencoder + payload CNN: training_pipeline.py already gates the
      batch size on device ('cuda' -> 256, else 64). 256 still fits the
      2080 Super for the autoencoder (small MLP) and the payload CNN
      (1024-byte input). If you see CUDA OOM, the workaround is to
      monkey-patch the two batch_size=256 lines in
      backend/ml/training_pipeline.py (~lines 1050 and 1160) down to 128.
    * Wall-clock: expect ~1.5x the 5070 Ti baseline. The REM-001d
      run-of-record completed in ~20 minutes; budget ~30-45 minutes here.

  Re-running this script is idempotent: the archive phase will refuse to
  overwrite an existing dated directory (use -ArchiveSuffix to vary it).

.PARAMETER Phase
  Which phase to run. 'all' runs the three phases in sequence with a
  confirmation gate between each.

.PARAMETER ArchiveSuffix
  Suffix appended to the archive directory name. Default is the current
  REM-001d marker; bump for re-runs.

.PARAMETER WhatIf
  Standard PowerShell -WhatIf. Prints the commands without executing.

.EXAMPLE
  # Dry-run everything (recommended first pass).
  .\rem016_runbook.ps1 -Phase all -WhatIf

.EXAMPLE
  # Execute the archive phase only.
  .\rem016_runbook.ps1 -Phase archive

.EXAMPLE
  # Train (after archive has been confirmed by the operator).
  .\rem016_runbook.ps1 -Phase train

.EXAMPLE
  # Validate both acceptance gates once training has produced new artefacts.
  .\rem016_runbook.ps1 -Phase validate
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet('all', 'archive', 'train', 'validate')]
    [string]$Phase = 'all',

    [string]$ArchiveSuffix = '2026-04-25-rem001d',

    [string]$ModelsRoot = 'G:/outside-data/models',

    [string]$UnswMount = 'G:/OneDrive_1_4-23-2026/CSV Files'
)

$ErrorActionPreference = 'Stop'

function Confirm-Phase([string]$Name) {
    if ($PSCmdlet.ShouldProcess($Name, 'Proceed')) {
        $resp = Read-Host "Proceed with phase [$Name]? (y/N)"
        if ($resp -notin @('y', 'Y', 'yes', 'YES')) {
            Write-Host "Aborted by operator." -ForegroundColor Yellow
            exit 1
        }
    }
}

function Invoke-Phase-Archive {
    Write-Host "=== REM-016 Phase 1: ARCHIVE ===" -ForegroundColor Cyan
    $archiveDir = Join-Path $ModelsRoot "_archive/$ArchiveSuffix"

    if (Test-Path $archiveDir) {
        throw "Archive directory already exists: $archiveDir. Bump -ArchiveSuffix or remove it manually."
    }

    Write-Host "Will create: $archiveDir"
    Write-Host "Will move all files in $ModelsRoot (excluding _archive/) into the new archive dir."

    Confirm-Phase 'archive'

    New-Item -ItemType Directory -Force -Path $archiveDir | Out-Null
    Get-ChildItem -Path $ModelsRoot -Force | Where-Object { $_.Name -ne '_archive' } | ForEach-Object {
        $dest = Join-Path $archiveDir $_.Name
        Write-Host "  mv $($_.FullName) -> $dest"
        Move-Item -LiteralPath $_.FullName -Destination $dest
    }
    Write-Host "Archive complete." -ForegroundColor Green
}

function Invoke-Phase-Train {
    Write-Host "=== REM-016 Phase 2: TRAIN ===" -ForegroundColor Cyan
    Write-Host "Combined CIC+UNSW training run with REM-014 (42-feature + QuantileTransformer) schema."
    Write-Host "Operator command:"
    Write-Host @"
docker compose run --rm --name outside-train-rem016 ``
  -v ${ModelsRoot}:/data/models ``
  -v G:/outside-data:/data ``
  -v "${UnswMount}:/unsw-data:ro" ``
  backend ``
  python -m ml.train_models --dataset combined ``
    --cic-dir /data/datasets/cicids2017 ``
    --unsw-dir "/unsw-data/Training and Testing Sets" ``
    --output-dir /data/models 2>&1 | Tee-Object -FilePath training-rem016.log
"@ -ForegroundColor White

    Confirm-Phase 'train'

    docker compose run --rm --name outside-train-rem016 `
        -v G:/outside-data:/data `
        -v "${UnswMount}:/unsw-data:ro" `
        backend `
        python -m ml.train_models --dataset combined `
        --cic-dir /data/datasets/cicids2017 `
        --unsw-dir "/unsw-data/Training and Testing Sets" `
        --output-dir /data/models 2>&1 | Tee-Object -FilePath training-rem016.log

    if ($LASTEXITCODE -ne 0) {
        throw "Training run exited with code $LASTEXITCODE -- see training-rem016.log."
    }
    Write-Host "Training complete. Manifest written to G:/outside-data/models/manifest.json." -ForegroundColor Green
}

function Invoke-Phase-Validate {
    Write-Host "=== REM-016 Phase 3: VALIDATE ===" -ForegroundColor Cyan
    Write-Host "Two mandatory gates:"
    Write-Host "  Gate 1 (Generalisation):     UNSW held-out macro-F1 >= 0.85"
    Write-Host "  Gate 2 (Lab-bias eradication): REM-013 adversarial ROC-AUC < 0.65"

    Confirm-Phase 'validate'

    Write-Host "--- Gate 2 first (cheaper, fails fast) ---" -ForegroundColor Cyan
    # Bind-mount the repo at /repo so we can reach scripts/_adversarial_validation.py;
    # the backend image's /app is the backend/ subtree, not the repo root.
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    docker compose run --rm --no-deps `
        -v G:/outside-data:/data `
        -v "${UnswMount}:/unsw-data:ro" `
        -v "${repoRoot}:/repo:ro" `
        backend `
        python /repo/scripts/_adversarial_validation.py `
        --cic-dir /data/datasets/cicids2017 `
        --unsw-dir "/unsw-data/Training and Testing Sets" `
        --output /data/models/_adversarial_validation_rem016.md `
        --sample 200000

    if ($LASTEXITCODE -ne 0) {
        throw "Adversarial validation script failed -- see /data/models/_adversarial_validation_rem016.md."
    }

    Write-Host ""
    Write-Host "Read the AUC line at the top of /data/models/_adversarial_validation_rem016.md."
    Write-Host "  AUC <  0.65  -> Gate 2 PASSES, proceed to Gate 1."
    Write-Host "  AUC >= 0.65  -> Gate 2 FAILS, file REM-016b (residual leakage)."
    Write-Host ""
    Write-Host "--- Gate 1 next (UNSW held-out macro-F1) ---" -ForegroundColor Cyan
    Write-Host "Operator command (pending REM-016a -- UNSW held-out evaluator):"
    Write-Host "  docker compose run --rm -v G:/outside-data:/data -v `"${UnswMount}:/unsw-data:ro`" backend python /app/scripts/_validate_unsw.py --models-dir /data/models --unsw-dir `"/unsw-data/Training and Testing Sets`""
    Write-Host ""
    Write-Host "Both gates green -> close REM-016 in docs/audit/REMEDIATION_LEDGER.md and bump session marker." -ForegroundColor Green
}

switch ($Phase) {
    'archive'  { Invoke-Phase-Archive }
    'train'    { Invoke-Phase-Train }
    'validate' { Invoke-Phase-Validate }
    'all' {
        Invoke-Phase-Archive
        Invoke-Phase-Train
        Invoke-Phase-Validate
    }
}

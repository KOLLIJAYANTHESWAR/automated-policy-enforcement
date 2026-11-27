# =============================================================================
# Automated Policy Enforcement Framework
# Phase 1: Flexible Policy Selection Verification Suite
# =============================================================================
# Tests:
# TEST GROUP A: Evaluation Modes (Tests 1-6)
# TEST GROUP B: Individual Predefined Policy Selection (Tests 7-12)
# TEST GROUP C: Organization Isolation (Tests 13-19)
# TEST GROUP D: Configuration Persistence (Tests 20-24)
# TEST GROUP E: Reporting Compatibility (Tests 25-29)
# =============================================================================

$ErrorActionPreference = "Stop"
$PowerShellExecutable = (Get-Process -Id $PID).Path
$PowerShellExecutionPolicyArguments = if ($env:OS -eq "Windows_NT") { @("-ExecutionPolicy", "Bypass") } else { @() }

$ScriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { "." }
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$PolicyCheckScript = Join-Path $RepoRoot "scripts\policy-check.ps1"
$PolicySelectionScript = Join-Path $RepoRoot "scripts\policy-selection.ps1"

. $PolicySelectionScript

$PassedTests = 0
$FailedTests = 0

function Assert-Test {
    param(
        [string]$TestName,
        [scriptblock]$Action,
        [string]$ExpectedErrorPattern = "",
        [int]$ExpectedExitCode = -1
    )

    Write-Host "Running: $TestName..." -NoNewline

    try {
        $null = & $Action
        $actualExitCode = $LASTEXITCODE

        if ($ExpectedErrorPattern -ne "") {
            Write-Host " FAILED (Expected error matching '$ExpectedErrorPattern', but command succeeded)." -ForegroundColor Red
            $script:FailedTests++
            return
        }

        if ($ExpectedExitCode -ne -1 -and $actualExitCode -ne $ExpectedExitCode) {
            Write-Host " FAILED (Expected exit code $ExpectedExitCode, but got $actualExitCode)." -ForegroundColor Red
            $script:FailedTests++
            return
        }

        Write-Host " PASSED" -ForegroundColor Green
        $script:PassedTests++
    }
    catch {
        $errorMsg = $_.ToString()
        if ($ExpectedErrorPattern -ne "" -and $errorMsg -match $ExpectedErrorPattern) {
            Write-Host " PASSED (Caught expected error)" -ForegroundColor Green
            $script:PassedTests++
        }
        else {
            Write-Host " FAILED (Unexpected error: $errorMsg)" -ForegroundColor Red
            $script:FailedTests++
        }
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Phase 1: Flexible Policy Selection Verification Suite       " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$CompliantPlan = Join-Path $RepoRoot "tests\fixtures\compliant\approved-instance-plan.json"
$OpenSshPlan = Join-Path $RepoRoot "tests\fixtures\non-compliant\plan.json"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("phase1-test-" + [Guid]::NewGuid().ToString("N"))
$null = New-Item -ItemType Directory -Path $TempDir -Force

try {
    # Plan violating ORG-A-001 (unversioned S3) but passes all core policies
    $PlanOrgAOnly = Join-Path $TempDir "org-a-only.json"
    @{
        resource_changes = @(
            @{
                type    = "aws_s3_bucket"
                address = "aws_s3_bucket.bucket_a"
                change  = @{
                    actions = @("create")
                    after   = @{
                        bucket = "compliant-bucket-a"
                        tags   = @{
                            Environment = "production"
                            Owner       = "platform-team"
                            Project     = "secure-iac"
                        }
                    }
                }
            },
            @{
                type    = "aws_s3_bucket_public_access_block"
                address = "aws_s3_bucket_public_access_block.bucket_a"
                change  = @{
                    actions = @("create")
                    after   = @{
                        bucket                  = "compliant-bucket-a"
                        block_public_acls       = $true
                        block_public_policy     = $true
                        ignore_public_acls      = $true
                        restrict_public_buckets = $true
                    }
                }
            }
        )
    } | ConvertTo-Json -Depth 6 | Set-Content $PlanOrgAOnly

    # Plan with open SSH (violates SEC-001) AND unversioned S3 (violates ORG-A-001)
    $PlanCombined = Join-Path $TempDir "combined-plan.json"
    $baseObj = Get-Content -LiteralPath $OpenSshPlan -Raw | ConvertFrom-Json
    $unversionedBucket = [PSCustomObject]@{
        type    = "aws_s3_bucket"
        address = "aws_s3_bucket.unversioned"
        change  = [PSCustomObject]@{
            actions = @("create")
            after   = [PSCustomObject]@{
                bucket = "unversioned-bucket"
                tags   = [PSCustomObject]@{
                    Environment = "production"
                    Owner       = "platform-team"
                    Project     = "secure-iac"
                }
            }
        }
    }
    $pab = [PSCustomObject]@{
        type    = "aws_s3_bucket_public_access_block"
        address = "aws_s3_bucket_public_access_block.unversioned"
        change  = [PSCustomObject]@{
            actions = @("create")
            after   = [PSCustomObject]@{
                bucket                  = "unversioned-bucket"
                block_public_acls       = $true
                block_public_policy     = $true
                ignore_public_acls      = $true
                restrict_public_buckets = $true
            }
        }
    }
    $baseObj.resource_changes = @($baseObj.resource_changes[0], $unversionedBucket, $pab)
    [System.IO.File]::WriteAllText($PlanCombined, ($baseObj | ConvertTo-Json -Depth 10))

    # =========================================================================
    # TEST GROUP A: Evaluation Modes
    # =========================================================================
    Write-Host "--- TEST GROUP A: Evaluation Modes ---" -ForegroundColor Yellow

    Assert-Test -TestName "1. CoreOnly evaluates predefined policies" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshPlan -EvaluationMode "CoreOnly" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 violation in CoreOnly mode" }
    }

    Assert-Test -TestName "2. CoreOnly does not evaluate custom policies" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgAOnly -OrganizationId "organization-a" -EvaluationMode "CoreOnly" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 under CoreOnly, got $LASTEXITCODE. Output: $txt" }
        if ($txt -match "ORG-A-001") { throw "Custom policy ORG-A-001 was evaluated in CoreOnly mode" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "3. Combined evaluates predefined and organization-specific custom policies" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanCombined -OrganizationId "organization-a" -EvaluationMode "Combined" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 in Combined mode" }
        if ($txt -notmatch "ORG-A-001") { throw "Expected ORG-A-001 in Combined mode" }
    }

    Assert-Test -TestName "4. CustomOnly evaluates organization-specific policies only" -Action {
        # PlanCombined has both SEC-001 and ORG-A-001. CustomOnly should report ORG-A-001 and ignore SEC-001!
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanCombined -OrganizationId "organization-a" -EvaluationMode "CustomOnly" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "ORG-A-001") { throw "Expected ORG-A-001 in CustomOnly mode" }
        if ($txt -match "SEC-001") { throw "Core policy SEC-001 leaked into CustomOnly mode" }
    }
    Assert-Test -TestName "5. Invalid evaluation mode is rejected" -Action {
        $previousErrorActionPreference = $ErrorActionPreference

        try {
            # Prevent the expected child-process validation error
            # from terminating this test action.
            $ErrorActionPreference = "Continue"

            $outputLines = & $PowerShellExecutable `
                -NoProfile `
                @PowerShellExecutionPolicyArguments `
                -File $PolicyCheckScript `
                -PlanFile $CompliantPlan `
                -EvaluationMode "InvalidMode" 2>&1

            $exitCode = $LASTEXITCODE
            $output = $outputLines | Out-String

            if ($exitCode -eq 0) {
                throw "Expected invalid evaluation mode to be rejected, but the command succeeded."
            }

            $hasParamError = ($output -match "Cannot validate argument on") -and
                             ($output -match "EvaluationMode")

            if (-not $hasParamError) {
                throw "Expected EvaluationMode parameter validation error. Actual output: $output"
            }

            if ($output -notmatch "does not belong to the set") {
                throw "Expected set membership rejection message. Actual output: $output"
            }
        }
        finally {
            $ErrorActionPreference = $previousErrorActionPreference
        }
    }



    Assert-Test -TestName "6. CustomOnly rejects a missing organization ID" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -EvaluationMode "CustomOnly" 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "CustomOnly evaluation mode requires a valid -OrganizationId") { throw $_ }
        }
    } -ExpectedErrorPattern "CustomOnly evaluation mode requires a valid -OrganizationId"

    # =========================================================================
    # TEST GROUP B: Individual Predefined Policy Selection
    # =========================================================================
    Write-Host "`n--- TEST GROUP B: Individual Predefined Policy Selection ---" -ForegroundColor Yellow

    # Config with all predefined policies enabled
    $ConfigAllCore = Join-Path $TempDir "config-all-core.json"
    @{
        configVersion           = "1.0"
        organization_id         = "organization-a"
        evaluation_mode         = "Combined"
        predefined_policies     = @{
            enabled = @("SEC-001", "SEC-002", "SEC-003", "COMP-001", "COMP-002", "GOV-001")
        }
        custom_policies_enabled = $false
    } | ConvertTo-Json -Depth 5 | Set-Content $ConfigAllCore

    Assert-Test -TestName "7. All enabled predefined policies execute" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshPlan -OrganizationId "organization-a" -ConfigurationPath $ConfigAllCore 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 violation" }
    }

    # Config with SEC-001 disabled (only SEC-002 enabled)
    $ConfigSec001Disabled = Join-Path $TempDir "config-sec001-disabled.json"
    @{
        configVersion           = "1.0"
        organization_id         = "organization-a"
        evaluation_mode         = "Combined"
        predefined_policies     = @{
            enabled = @("SEC-002")
        }
        custom_policies_enabled = $false
    } | ConvertTo-Json -Depth 5 | Set-Content $ConfigSec001Disabled

    Assert-Test -TestName "8. A disabled predefined policy does not execute" -Action {
        # Plan is OpenSshPlan (violates SEC-001), but SEC-001 is disabled in config. Must pass!
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshPlan -OrganizationId "organization-a" -ConfigurationPath $ConfigSec001Disabled 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 when SEC-001 disabled, got $LASTEXITCODE. Output: $txt" }
        if ($txt -match "SEC-001") { throw "Disabled policy SEC-001 produced a violation" }
    } -ExpectedExitCode 0

    # Config with single selected policy SEC-001 enabled
    $ConfigSec001Only = Join-Path $TempDir "config-sec001-only.json"
    @{
        configVersion           = "1.0"
        organization_id         = "organization-a"
        evaluation_mode         = "Combined"
        predefined_policies     = @{
            enabled = @("SEC-001")
        }
        custom_policies_enabled = $false
    } | ConvertTo-Json -Depth 5 | Set-Content $ConfigSec001Only

    Assert-Test -TestName "9. A selected policy executes correctly" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshPlan -OrganizationId "organization-a" -ConfigurationPath $ConfigSec001Only 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected selected policy SEC-001 to execute and block" }
    }

    # Config with multiple selected policies SEC-001 and COMP-001
    $ConfigMultiSelected = Join-Path $TempDir "config-multi-selected.json"
    @{
        configVersion           = "1.0"
        organization_id         = "organization-a"
        evaluation_mode         = "Combined"
        predefined_policies     = @{
            enabled = @("SEC-001", "COMP-001")
        }
        custom_policies_enabled = $false
    } | ConvertTo-Json -Depth 5 | Set-Content $ConfigMultiSelected

    Assert-Test -TestName "10. Multiple selected policies execute correctly" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshPlan -OrganizationId "organization-a" -ConfigurationPath $ConfigMultiSelected 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 violation" }
    }

    # Config with unknown policy ID
    $ConfigUnknownPolicy = Join-Path $TempDir "config-unknown-policy.json"
    @{
        configVersion           = "1.0"
        organization_id         = "organization-a"
        evaluation_mode         = "Combined"
        predefined_policies     = @{
            enabled = @("UNKNOWN-999")
        }
        custom_policies_enabled = $false
    } | ConvertTo-Json -Depth 5 | Set-Content $ConfigUnknownPolicy

    Assert-Test -TestName "11. Unknown policy IDs are rejected" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -ConfigurationPath $ConfigUnknownPolicy 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Unknown predefined policy ID|Invalid predefined policy ID format") { throw $_ }
        }
    } -ExpectedErrorPattern "Unknown predefined policy ID|Invalid predefined policy ID format"

    # Config with empty policy selection
    $ConfigEmptyPolicies = Join-Path $TempDir "config-empty-policies.json"
    @{
        configVersion           = "1.0"
        organization_id         = "organization-a"
        evaluation_mode         = "Combined"
        predefined_policies     = @{
            enabled = @()
        }
        custom_policies_enabled = $false
    } | ConvertTo-Json -Depth 5 | Set-Content $ConfigEmptyPolicies

    Assert-Test -TestName "12. Empty policy selection is rejected" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -ConfigurationPath $ConfigEmptyPolicies 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Empty predefined policy selection|No valid policies are active") { throw $_ }
        }
    } -ExpectedErrorPattern "Empty predefined policy selection|No valid policies are active"

    # =========================================================================
    # TEST GROUP C: Organization Isolation
    # =========================================================================
    Write-Host "`n--- TEST GROUP C: Organization Isolation ---" -ForegroundColor Yellow

    Assert-Test -TestName "13. Organization A loads only its custom policies" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgAOnly -OrganizationId "organization-a" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "ORG-A-001") { throw "Expected ORG-A-001 under Org A" }
        if ($txt -match "ORG-B-001|ORG-C-001") { throw "Foreign org policy evaluated under Org A" }
    }

    # Org B fixture (EBS volume with AWS-managed key)
    $PlanOrgBOnly = Join-Path $TempDir "org-b-only.json"
    @{
        resource_changes = @(
            @{
                type    = "aws_ebs_volume"
                address = "aws_ebs_volume.vol_b"
                change  = @{
                    actions = @("create")
                    after   = @{
                        size       = 20
                        encrypted  = $true
                        kms_key_id = "alias/aws/ebs"
                        tags       = @{
                            Environment = "production"
                            Owner       = "platform-team"
                            Project     = "secure-iac"
                        }
                    }
                }
            }
        )
    } | ConvertTo-Json -Depth 5 | Set-Content $PlanOrgBOnly

    Assert-Test -TestName "14. Organization B loads only its custom policies" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgBOnly -OrganizationId "organization-b" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "ORG-B-001") { throw "Expected ORG-B-001 under Org B" }
        if ($txt -match "ORG-A-001|ORG-C-001") { throw "Foreign org policy evaluated under Org B" }
    }

    # Org C fixture (EC2 instance m4.large)
    $PlanOrgCOnly = Join-Path $TempDir "org-c-only.json"
    @{
        resource_changes = @(
            @{
                type    = "aws_instance"
                address = "aws_instance.server_c"
                change  = @{
                    actions = @("create")
                    after   = @{
                        instance_type = "m4.large"
                        tags          = @{
                            Environment = "production"
                            Owner       = "platform-team"
                            Project     = "secure-iac"
                        }
                    }
                }
            }
        )
    } | ConvertTo-Json -Depth 5 | Set-Content $PlanOrgCOnly

    Assert-Test -TestName "15. Organization C loads only its custom policies" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgCOnly -OrganizationId "organization-c" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "ORG-C-001") { throw "Expected ORG-C-001 under Org C" }
        if ($txt -match "ORG-A-001|ORG-B-001") { throw "Foreign org policy evaluated under Org C" }
    }

    Assert-Test -TestName "16. Organization A cannot load Organization B's policy" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgBOnly -OrganizationId "organization-a" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0, got $LASTEXITCODE. Output: $txt" }
        if ($txt -match "ORG-B-001") { throw "Org B policy evaluated under Org A" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "17. Organization B cannot load Organization C's policy" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgCOnly -OrganizationId "organization-b" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0, got $LASTEXITCODE. Output: $txt" }
        if ($txt -match "ORG-C-001") { throw "Org C policy evaluated under Org B" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "18. Invalid organization references are rejected" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "non-existent-org" 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Unknown organization ID: 'non-existent-org'") { throw $_ }
        }
    } -ExpectedErrorPattern "Unknown organization ID"

    Assert-Test -TestName "19. Path traversal attempts are rejected" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "../../etc/passwd" 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Invalid organization ID format") { throw $_ }
        }
    } -ExpectedErrorPattern "Invalid organization ID format"

    # =========================================================================
    # TEST GROUP D: Configuration Persistence
    # =========================================================================
    Write-Host "`n--- TEST GROUP D: Configuration Persistence ---" -ForegroundColor Yellow

    $PersistentTestOrg = "test-persist-org"

    Assert-Test -TestName "20. Configuration is saved correctly" -Action {
        $saved = Save-OrganizationPolicyConfiguration `
            -OrganizationId $PersistentTestOrg `
            -EvaluationMode "Combined" `
            -EnabledPredefinedPolicies @("SEC-001", "SEC-003") `
            -CustomPoliciesEnabled $true `
            -RepoRoot $RepoRoot

        if (-not (Test-Path -LiteralPath $saved -PathType Leaf)) {
            throw "Saved configuration file not found at '$saved'"
        }

        $content = Get-Content -LiteralPath $saved -Raw | ConvertFrom-Json
        if ($content.organization_id -ne $PersistentTestOrg) { throw "Mismatch in organization_id" }
        if ($content.evaluation_mode -ne "Combined") { throw "Mismatch in evaluation_mode" }
        if (@($content.predefined_policies.enabled).Count -ne 2) { throw "Mismatch in enabled count" }
    }

    Assert-Test -TestName "21. Configuration is loaded in a separate execution" -Action {
        $loaded = Get-OrganizationPolicyConfiguration `
            -OrganizationId $PersistentTestOrg `
            -RepoRoot $RepoRoot

        if ($null -eq $loaded) { throw "Failed to load saved configuration" }
        if ($loaded.organization_id -ne $PersistentTestOrg) { throw "Loaded organization_id mismatch" }
        if ($loaded.evaluation_mode -ne "Combined") { throw "Loaded evaluation_mode mismatch" }
    }

    Assert-Test -TestName "22. Organization A's configuration does not modify Organization B's configuration" -Action {
        $configA = Get-OrganizationPolicyConfiguration -OrganizationId "organization-a" -RepoRoot $RepoRoot
        $configB = Get-OrganizationPolicyConfiguration -OrganizationId "organization-b" -RepoRoot $RepoRoot

        if ($null -eq $configA -or $null -eq $configB) { throw "Configurations for Org A or B missing" }
        if ($configA.organization_id -ne "organization-a") { throw "Org A mismatch" }
        if ($configB.organization_id -ne "organization-b") { throw "Org B mismatch" }
        if ($configA.organization_id -eq $configB.organization_id) { throw "Org A and Org B configurations collided" }
    }

    # Clean up test persist config
    $TestPersistFile = Join-Path $RepoRoot "custom-policies\configurations\$PersistentTestOrg.json"
    if (Test-Path -LiteralPath $TestPersistFile) {
        Remove-Item -LiteralPath $TestPersistFile -Force -ErrorAction SilentlyContinue
    }

    $InvalidJsonConfig = Join-Path $TempDir "invalid-config.json"
    [System.IO.File]::WriteAllText($InvalidJsonConfig, "{ invalid json")

    Assert-Test -TestName "23. Invalid configuration is rejected" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -ConfigurationPath $InvalidJsonConfig 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "contains invalid JSON") { throw $_ }
        }
    } -ExpectedErrorPattern "contains invalid JSON"

    Assert-Test -TestName "24. Missing configuration is handled safely according to the documented default behavior" -Action {
        # When no config exists for an organization, it should evaluate all predefined + custom (Combined default)
        $null = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -ConfigurationPath (Join-Path $TempDir "non-existent-config.json") 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Expected clean pass with default behavior on missing config, got $LASTEXITCODE" }
    } -ExpectedExitCode 0

    # =========================================================================
    # TEST GROUP E: Reporting
    # =========================================================================
    Write-Host "`n--- TEST GROUP E: Reporting ---" -ForegroundColor Yellow

    $ReportCoreOnly = Join-Path $TempDir "report-core-only.json"
    Assert-Test -TestName "25. CoreOnly reports the correct evaluation mode" -Action {
        $null = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -EvaluationMode "CoreOnly" -ReportPath $ReportCoreOnly
        if (-not (Test-Path -LiteralPath $ReportCoreOnly)) { throw "Report was not generated" }
        $rep = Get-Content -LiteralPath $ReportCoreOnly -Raw | ConvertFrom-Json
        if ($rep.evaluationMode -ne "core-only") { throw "Expected evaluationMode 'core-only', got '$($rep.evaluationMode)'" }
        if ($null -ne $rep.organizationId) { throw "Expected organizationId to be null in CoreOnly" }
    }

    $ReportCombined = Join-Path $TempDir "report-combined.json"
    Assert-Test -TestName "26. Combined reports selected core and custom policies" -Action {
        $null = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -EvaluationMode "Combined" -ReportPath $ReportCombined
        if (-not (Test-Path -LiteralPath $ReportCombined)) { throw "Report was not generated" }
        $rep = Get-Content -LiteralPath $ReportCombined -Raw | ConvertFrom-Json
        if ($rep.evaluationMode -ne "core+organization") { throw "Expected evaluationMode 'core+organization', got '$($rep.evaluationMode)'" }
        if ($rep.organizationId -ne "organization-a") { throw "Expected organizationId 'organization-a', got '$($rep.organizationId)'" }
        if ($null -eq $rep.selectedCorePolicies) { throw "Expected selectedCorePolicies in report" }
        if ($rep.selectedCustomPolicies -ne $true) { throw "Expected selectedCustomPolicies to be true" }
    }

    $ReportCustomOnly = Join-Path $TempDir "report-custom-only.json"
    Assert-Test -TestName "27. CustomOnly reports only custom policy results" -Action {
        $null = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -EvaluationMode "CustomOnly" -ReportPath $ReportCustomOnly
        if (-not (Test-Path -LiteralPath $ReportCustomOnly)) { throw "Report was not generated" }
        $rep = Get-Content -LiteralPath $ReportCustomOnly -Raw | ConvertFrom-Json
        if ($rep.evaluationMode -ne "custom-only") { throw "Expected evaluationMode 'custom-only', got '$($rep.evaluationMode)'" }
        if ($rep.organizationId -ne "organization-a") { throw "Expected organizationId 'organization-a', got '$($rep.organizationId)'" }
        if ($rep.summary.coreViolations -ne 0) { throw "Expected 0 core violations in CustomOnly" }
    }

    $ReportDisabled = Join-Path $TempDir "report-disabled.json"
    Assert-Test -TestName "28. Disabled policies do not appear as evaluated policies" -Action {
        $null = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -ConfigurationPath $ConfigSec001Only -ReportPath $ReportDisabled
        if (-not (Test-Path -LiteralPath $ReportDisabled)) { throw "Report was not generated" }
        $rep = Get-Content -LiteralPath $ReportDisabled -Raw | ConvertFrom-Json
        if ($rep.selectedCorePolicies.Count -ne 1) { throw "Expected exactly 1 selected core policy, got $($rep.selectedCorePolicies.Count)" }
        if ($rep.selectedCorePolicies[0] -ne "SEC-001") { throw "Expected SEC-001 in selectedCorePolicies" }
        if ($rep.selectedCorePolicies -contains "SEC-002") { throw "Disabled policy SEC-002 appeared in selectedCorePolicies" }
    }

    Assert-Test -TestName "29. Existing schema 1.0 reports remain compatible" -Action {
        $rep = Get-Content -LiteralPath $ReportCombined -Raw | ConvertFrom-Json
        $RequiredKeys = @("schemaVersion", "generatedAtUtc", "project", "overallStatus", "summary", "scenarios")
        foreach ($k in $RequiredKeys) {
            if (-not $rep.PSObject.Properties[$k]) { throw "Missing Schema 1.0 root key: $k" }
        }
        $SummaryKeys = @("totalScenarios", "passedScenarios", "failedScenarios", "compliantScenarios", "nonCompliantScenarios", "totalViolations", "severityCounts")
        foreach ($k in $SummaryKeys) {
            if (-not $rep.summary.PSObject.Properties[$k]) { throw "Missing Schema 1.0 summary key: $k" }
        }
    }
}
finally {
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Flexible Policy Selection Verification Summary" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Passed : $PassedTests" -ForegroundColor Green
Write-Host "Failed : $FailedTests" -ForegroundColor $(if ($FailedTests -eq 0) { "Green" } else { "Red" })
Write-Host "Total  : $($PassedTests + $FailedTests)"
Write-Host ""

if ($FailedTests -eq 0) {
    Write-Host "RESULT: ALL TESTS PASSED" -ForegroundColor Green
    exit 0
}
else {
    Write-Host "RESULT: VERIFICATION FAILED" -ForegroundColor Red
    exit 1
}

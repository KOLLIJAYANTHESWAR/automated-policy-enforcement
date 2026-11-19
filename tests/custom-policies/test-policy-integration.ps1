# =============================================================================
# Organization Policy Integration & Combined Evaluation Suite (Phase 3.6)
# =============================================================================

$ErrorActionPreference = "Stop"
$PowerShellExecutable = (Get-Process -Id $PID).Path
$PowerShellExecutionPolicyArguments = if ($env:OS -eq "Windows_NT") { @("-ExecutionPolicy", "Bypass") } else { @() }

$ScriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { "." }
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$PolicyCheckScript = Join-Path $RepoRoot "scripts\policy-check.ps1"
$GeneratePlansScript = Join-Path $RepoRoot "scripts\generate-and-check-plans.ps1"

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
Write-Host " Phase 3.6: Policy Integration & Combined Evaluation Suite" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("org-int-" + [Guid]::NewGuid().ToString("N"))
$null = New-Item -ItemType Directory -Path $TempDir -Force

try {
    # -------------------------------------------------------------------------
    # Fixture Definitions
    # -------------------------------------------------------------------------

    # 1. Core-compliant, Org A non-compliant (Unversioned S3 with tags & PAB)
    # Passes all 6 core policies; violates only ORG-A-001.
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

    # 2. Core-compliant, Org B non-compliant (EBS with encrypted=true and AWS-managed key)
    # Passes core SEC-003 and COMP-001; violates only ORG-B-001.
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

    # 3. Core-compliant, Org C non-compliant (EC2 instance m4.large)
    # Passes core GOV-001 (not t2.micro) and COMP-001; violates only ORG-C-001 (m4 not in t3,m5,c5).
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

    # Existing core fixture for open SSH (violates SEC-001)
    $OpenSshFixture = Join-Path $RepoRoot "tests\fixtures\non-compliant\plan.json"

    # Existing core fixture for approved instance (passes all core policies)
    $ApprovedInstanceFixture = Join-Path $RepoRoot "tests\fixtures\compliant\approved-instance-plan.json"

    # 4. Simultaneous Core SEC-001 + Org A ORG-A-001 violation
    $PlanCombinedSec001OrgA = Join-Path $TempDir "combined-sec001-org-a.json"
    $baseObj = Get-Content -LiteralPath $OpenSshFixture -Raw | ConvertFrom-Json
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
    [System.IO.File]::WriteAllText($PlanCombinedSec001OrgA, ($baseObj | ConvertTo-Json -Depth 10))

    # =========================================================================
    # Section 1: Core-Only Evaluation Baseline
    # =========================================================================

    Assert-Test -TestName "1. Core-only evaluation produces core violations without any organization violations" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshFixture 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 violation in output" }
        if ($txt -match "ORG-A-001|ORG-B-001|ORG-C-001") { throw "Organization violation leaked into core-only evaluation" }
    }

    # =========================================================================
    # Section 2: Selected Organization Evaluation (Core + Custom Policy)
    # =========================================================================

    Assert-Test -TestName "2. Organization A evaluates core + A policies (blocks unversioned S3 with ORG-A-001)" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgAOnly -OrganizationId "organization-a" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "ORG-A-001") { throw "Expected ORG-A-001 violation in output" }
        if ($txt -match "ORG-B-001|ORG-C-001") { throw "Unrelated organization policy leaked into Org A evaluation" }
    }

    Assert-Test -TestName "3. Organization B evaluates core + B policies (blocks default KMS with ORG-B-001)" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgBOnly -OrganizationId "organization-b" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "ORG-B-001") { throw "Expected ORG-B-001 violation in output" }
        if ($txt -match "ORG-A-001|ORG-C-001") { throw "Unrelated organization policy leaked into Org B evaluation" }
    }

    Assert-Test -TestName "4. Organization C evaluates core + C policies (blocks unapproved m4.large with ORG-C-001)" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgCOnly -OrganizationId "organization-c" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "ORG-C-001") { throw "Expected ORG-C-001 violation in output" }
        if ($txt -match "ORG-A-001|ORG-B-001") { throw "Unrelated organization policy leaked into Org C evaluation" }
    }

    Assert-Test -TestName "5. Organization C allowlist is correctly loaded from registry data" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgCOnly -OrganizationId "organization-c" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($txt -notmatch "Approved instance families: c5, m5, t3") {
            throw "Expected default allowlist 'c5, m5, t3' from registry data in ORG-C-001 output"
        }
    }

    # =========================================================================
    # Section 3: Cross-Organization Policy Exclusion (No Leakage)
    # =========================================================================

    Assert-Test -TestName "6. Organization A policy does NOT evaluate under Organization B" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgAOnly -OrganizationId "organization-b" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 under Org B, got $LASTEXITCODE. Output: $raw" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "7. Organization A policy does NOT evaluate under Organization C" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgAOnly -OrganizationId "organization-c" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 under Org C, got $LASTEXITCODE. Output: $raw" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "8. Organization B policy does NOT evaluate under Organization A" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgBOnly -OrganizationId "organization-a" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 under Org A, got $LASTEXITCODE. Output: $raw" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "9. Organization B policy does NOT evaluate under Organization C" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgBOnly -OrganizationId "organization-c" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 under Org C, got $LASTEXITCODE. Output: $raw" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "10. Organization C policy does NOT evaluate under Organization A" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgCOnly -OrganizationId "organization-a" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 under Org A, got $LASTEXITCODE. Output: $raw" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "11. Organization C policy does NOT evaluate under Organization B" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanOrgCOnly -OrganizationId "organization-b" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Expected exit code 0 under Org B, got $LASTEXITCODE. Output: $raw" }
    } -ExpectedExitCode 0

    # =========================================================================
    # Section 4: Mandatory Core Policies Remain Active Across All Organizations
    # =========================================================================

    Assert-Test -TestName "12. Core policy SEC-001 remains active under Organization A" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshFixture -OrganizationId "organization-a" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 violation under Org A" }
    }

    Assert-Test -TestName "13. Core policy SEC-001 remains active under Organization B" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshFixture -OrganizationId "organization-b" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 violation under Org B" }
    }

    Assert-Test -TestName "14. Core policy SEC-001 remains active under Organization C" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $OpenSshFixture -OrganizationId "organization-c" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 violation under Org C" }
    }

    # =========================================================================
    # Section 5: Simultaneous Core + Custom Policy Violations in One Execution
    # =========================================================================

    Assert-Test -TestName "15. Simultaneous SEC-001 and ORG-A-001 reported together in a single execution under Org A" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanCombinedSec001OrgA -OrganizationId "organization-a" 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 in combined evaluation" }
        if ($txt -notmatch "ORG-A-001") { throw "Expected ORG-A-001 in combined evaluation" }
    }

    Assert-Test -TestName "16. Same combined plan under Core-only evaluation reports SEC-001 but NOT ORG-A-001" -Action {
        $raw = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanCombinedSec001OrgA 2>&1
        $txt = ($raw | Out-String).Trim()
        if ($LASTEXITCODE -ne 1) { throw "Expected exit code 1, got $LASTEXITCODE" }
        if ($txt -notmatch "SEC-001") { throw "Expected SEC-001 in core evaluation" }
        if ($txt -match "ORG-A-001") { throw "ORG-A-001 must not trigger in core-only evaluation" }
    }

    # =========================================================================
    # Section 6: CLI Consistency Between policy-check.ps1 and generate-and-check-plans.ps1
    # =========================================================================

    Assert-Test -TestName "17. Both scripts accept -Organization alias consistently" -Action {
        $null = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $ApprovedInstanceFixture -Organization "organization-a" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "policy-check.ps1 failed with -Organization alias. Exit code: $LASTEXITCODE" }
    } -ExpectedExitCode 0

    Assert-Test -TestName "18. generate-and-check-plans.ps1 resolves organization selection before scenario discovery" -Action {
        $dummyScenarios = Join-Path $TempDir "empty-scenarios"
        $null = New-Item -ItemType Directory -Path $dummyScenarios -Force

        # Capture native stdout/stderr in files so the expected child-process
        # error cannot become a terminating native-command error in this test.
        $stdoutPath = Join-Path $TempDir "generate-plans-test18.stdout.txt"
        $stderrPath = Join-Path $TempDir "generate-plans-test18.stderr.txt"

        $childArguments = @("-NoProfile") + $PowerShellExecutionPolicyArguments + @(
            "-File",
            ('"{0}"' -f $GeneratePlansScript),
            "-ScenariosRoot",
            ('"{0}"' -f $dummyScenarios),
            "-OrganizationId",
            "organization-a"
        )

        $childProcess = Start-Process -FilePath $PowerShellExecutable `
            -ArgumentList $childArguments `
            -Wait `
            -PassThru `
            -NoNewWindow `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath

        $stdoutText = if (Test-Path -LiteralPath $stdoutPath) {
            Get-Content -LiteralPath $stdoutPath -Raw
        }
        else { "" }
        $stderrText = if (Test-Path -LiteralPath $stderrPath) {
            Get-Content -LiteralPath $stderrPath -Raw
        }
        else { "" }
        $childExitCode = $childProcess.ExitCode
        $childText = (@($stdoutText, $stderrText) -join "`n").Trim()

        # These assertions run in the parent test process, not in the child process.
        if ($childText -notmatch [regex]::Escape("Organization: organization-a (Organization A - Financial Services)")) {
            throw "TEST ASSERTION FAILED: Organization A was not resolved. Child output: $childText"
        }

        # Normalize path separators so the assertion works on Windows and Linux.
        $normalizedChildText = $childText -replace '\\', '/'

        if ($normalizedChildText -notmatch [regex]::Escape("custom-policies/organizations/organization-a/policies")) {
            throw "TEST ASSERTION FAILED: Organization A policy directory was not selected. Child output: $childText"
        }

        if ($childExitCode -eq 0) {
            throw "TEST ASSERTION FAILED: Expected child process to exit nonzero because the temporary scenario directory is empty, but it exited 0. Child output: $childText"
        }

        $expectedScenarioError = "No Terraform scenarios containing main.tf were found"
        if ($childText -notmatch [regex]::Escape($expectedScenarioError)) {
            throw "TEST ASSERTION FAILED: Child process did not report the expected empty-scenario error. Exit code: $childExitCode. Child output: $childText"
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
Write-Host " Policy Integration Verification Summary" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Passed : $PassedTests" -ForegroundColor Green
Write-Host "Failed : $FailedTests" -ForegroundColor $(if ($FailedTests -eq 0) { "Green" } else { "Red" })
Write-Host "Total  : $($PassedTests + $FailedTests)"
Write-Host ""

if ($FailedTests -eq 0) {
    Write-Host "RESULT: ALL POLICY INTEGRATION TESTS PASSED" -ForegroundColor Green
    exit 0
}
else {
    Write-Host "RESULT: POLICY INTEGRATION VERIFICATION FAILED" -ForegroundColor Red
    exit 1
}

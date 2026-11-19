# =============================================================================
# Organization Selection & Validation Test Suite (Phase 3.5 Hardened)
# =============================================================================

$ErrorActionPreference = "Stop"
$PowerShellExecutable = (Get-Process -Id $PID).Path
$PowerShellExecutionPolicyArguments = if ($env:OS -eq "Windows_NT") { @("-ExecutionPolicy", "Bypass") } else { @() }

$ScriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { "." }
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$PolicyCheckScript = Join-Path $RepoRoot "scripts\policy-check.ps1"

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
        } else {
            Write-Host " FAILED (Unexpected error: $errorMsg)" -ForegroundColor Red
            $script:FailedTests++
        }
    }
}

function Assert-UnauthorizedPolicyDirectoryRejected {
    param(
        [string]$OrganizationId,
        [string]$RegistryPath
    )

    $rawOutput = & $PowerShellExecutable -NoProfile `
        @PowerShellExecutionPolicyArguments `
        -File $PolicyCheckScript `
        -PlanFile $CompliantPlan `
        -OrganizationId $OrganizationId `
        -RegistryPath $RegistryPath 2>&1

    $scriptExitCode = $LASTEXITCODE
    $outputText = ($rawOutput | Out-String)

    if ($scriptExitCode -eq 0) {
        throw "Expected unauthorized policy directory to be rejected, but the command succeeded."
    }

    if ($outputText -notmatch "Security violation: Policy directory") {
        throw "Expected security violation was not found. Exit code: $scriptExitCode. Output: $outputText"
    }

    throw "Security violation: Policy directory rejection confirmed."
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Phase 3.5: Organization Selection Verification Suite" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$CompliantPlan = Join-Path $RepoRoot "tests\fixtures\compliant\approved-instance-plan.json"

# Create temporary plan files for testing specific violations
$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("org-test-" + [Guid]::NewGuid().ToString("N"))
$null = New-Item -ItemType Directory -Path $TempDir -Force

# Create a unique test-specific sibling directory with a GUID suffix under custom-policies
$SiblingDirName = "organizations-sibling-" + [Guid]::NewGuid().ToString("N")
$SiblingTestDir = Join-Path $RepoRoot "custom-policies\$SiblingDirName"
$CreatedSiblingTestDir = $false

try {
    # 1. Plan violating ORG-A-001 (unversioned S3 bucket)
    $PlanUnversionedS3 = Join-Path $TempDir "unversioned-s3.json"
    @{
        resource_changes = @(
            @{
                type = "aws_s3_bucket"
                address = "aws_s3_bucket.unversioned"
                change = @{
                    actions = @("create")
                    after = @{ bucket = "unversioned-bucket" }
                }
            }
        )
    } | ConvertTo-Json -Depth 5 | Set-Content $PlanUnversionedS3

    # 2. Plan violating ORG-B-001 (EBS volume with AWS-managed key)
    $PlanAwsManagedKms = Join-Path $TempDir "aws-managed-kms.json"
    @{
        resource_changes = @(
            @{
                type = "aws_ebs_volume"
                address = "aws_ebs_volume.default_key"
                change = @{
                    actions = @("create")
                    after = @{
                        encrypted = $true
                        kms_key_id = "alias/aws/ebs"
                    }
                }
            }
        )
    } | ConvertTo-Json -Depth 5 | Set-Content $PlanAwsManagedKms

    # 3. Plan violating ORG-C-001 (EC2 instance with t2.micro)
    $PlanT2Instance = Join-Path $TempDir "t2-instance.json"
    @{
        resource_changes = @(
            @{
                type = "aws_instance"
                address = "aws_instance.web"
                change = @{
                    actions = @("create")
                    after = @{ instance_type = "t2.micro" }
                }
            }
        )
    } | ConvertTo-Json -Depth 5 | Set-Content $PlanT2Instance

    # 4. Plan compliant with ORG-C-001 (EC2 instance with t3.micro and mandatory tags)
    $PlanT3Instance = Join-Path $TempDir "t3-instance.json"
    @{
        resource_changes = @(
            @{
                type = "aws_instance"
                address = "aws_instance.web"
                change = @{
                    actions = @("create")
                    after = @{
                        instance_type = "t3.micro"
                        tags = @{
                            Environment = "production"
                            Owner = "platform-team"
                            Project = "secure-iac"
                        }
                    }
                }
            }
        )
    } | ConvertTo-Json -Depth 5 | Set-Content $PlanT3Instance

    # --- Section A: Core-Only and Valid Organization Selection ---

    Assert-Test -TestName "1. Core-only evaluation on compliant fixture" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan
    } -ExpectedExitCode 0

    Assert-Test -TestName "2. Valid Organization A directory evaluation on compliant fixture" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a"
    } -ExpectedExitCode 0

    Assert-Test -TestName "3. Valid Organization B directory evaluation on compliant fixture" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-b"
    } -ExpectedExitCode 0

    Assert-Test -TestName "4. Valid Organization C directory evaluation on compliant fixture" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-c"
    } -ExpectedExitCode 0

    # --- Section B: Custom Policy Rule Enforcement ---

    Assert-Test -TestName "5. Organization A blocks unversioned S3" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanUnversionedS3 -OrganizationId "organization-a"
    } -ExpectedExitCode 1

    Assert-Test -TestName "6. Organization B blocks AWS-managed KMS key" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanAwsManagedKms -OrganizationId "organization-b"
    } -ExpectedExitCode 1

    Assert-Test -TestName "7. Organization C accepts approved instance t3.micro" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanT3Instance -OrganizationId "organization-c"
    } -ExpectedExitCode 0

    Assert-Test -TestName "8. Organization C blocks unapproved instance t2.micro" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanT2Instance -OrganizationId "organization-c"
    } -ExpectedExitCode 1

    # --- Section C: Registry Integrity and Validation Gating ---

    Assert-Test -TestName "9. Unknown organization rejection" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "unknown-org" 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Unknown organization ID: 'unknown-org'") { throw $_ }
        }
    } -ExpectedErrorPattern "Unknown organization ID"

    $DisabledRegistry = Join-Path $TempDir "disabled-reg.json"
    @{
        schemaVersion = "1.0"
        organizations = @{
            "disabled-org" = @{
                organization_id = "disabled-org"
                organization_name = "Disabled Org"
                enabled = $false
                policy_directory = "custom-policies/organizations/organization-a/policies"
            }
        }
    } | ConvertTo-Json -Depth 5 | Set-Content $DisabledRegistry

    Assert-Test -TestName "10. Disabled organization rejection" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "disabled-org" -RegistryPath $DisabledRegistry 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "is disabled and cannot be evaluated") { throw $_ }
        }
    } -ExpectedErrorPattern "is disabled and cannot be evaluated"

    Assert-Test -TestName "11. Missing registry file rejection" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -RegistryPath (Join-Path $TempDir "non-existent.json") 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Organization registry file not found") { throw $_ }
        }
    } -ExpectedErrorPattern "Organization registry file not found"

    $InvalidJsonRegistry = Join-Path $TempDir "invalid-json.json"
    [System.IO.File]::WriteAllText($InvalidJsonRegistry, "{ invalid json")

    Assert-Test -TestName "12. Invalid JSON in registry rejection" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "organization-a" -RegistryPath $InvalidJsonRegistry 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Organization registry contains invalid JSON") { throw $_ }
        }
    } -ExpectedErrorPattern "Organization registry contains invalid JSON"

    $MissingDirRegistry = Join-Path $TempDir "missing-dir-reg.json"
    @{
        schemaVersion = "1.0"
        organizations = @{
            "missing-dir-org" = @{
                organization_id = "missing-dir-org"
                organization_name = "Missing Dir Org"
                enabled = $true
                policy_directory = "custom-policies/organizations/non-existent-dir/policies"
            }
        }
    } | ConvertTo-Json -Depth 5 | Set-Content $MissingDirRegistry

    Assert-Test -TestName "13. Missing policy directory rejection" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "missing-dir-org" -RegistryPath $MissingDirRegistry 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Policy directory for organization .* not found") { throw $_ }
        }
    } -ExpectedErrorPattern "Policy directory for organization .* not found"

    # --- Section D: Strict Path Containment & Security Checks ---

    Assert-Test -TestName "14. Path traversal attempt in OrganizationId parameter rejection" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $CompliantPlan -OrganizationId "../../etc/passwd" 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Invalid organization ID format") { throw $_ }
        }
    } -ExpectedErrorPattern "Invalid organization ID format"

    # Path outside the authorized directory (e.g. pointing to scripts directory)
    $OutsideDirRegistry = Join-Path $TempDir "outside-reg.json"
    @{
        schemaVersion = "1.0"
        organizations = @{
            "outside-org" = @{
                organization_id = "outside-org"
                organization_name = "Outside Org"
                enabled = $true
                policy_directory = "scripts"
            }
        }
    } | ConvertTo-Json -Depth 5 | Set-Content $OutsideDirRegistry

    Assert-Test -TestName "15. Path outside authorized custom-policies directory rejection" -Action {
        Assert-UnauthorizedPolicyDirectoryRejected -OrganizationId "outside-org" -RegistryPath $OutsideDirRegistry
    } -ExpectedErrorPattern "Security violation: Policy directory"

    # Path traversal attempt via ../ in policy_directory
    $TraversalDirRegistry = Join-Path $TempDir "traversal-reg.json"
    @{
        schemaVersion = "1.0"
        organizations = @{
            "traversal-org" = @{
                organization_id = "traversal-org"
                organization_name = "Traversal Org"
                enabled = $true
                policy_directory = "custom-policies/organizations/../../scripts"
            }
        }
    } | ConvertTo-Json -Depth 5 | Set-Content $TraversalDirRegistry

    Assert-Test -TestName "16. Path traversal attempt via relative ../ in policy_directory rejection" -Action {
        Assert-UnauthorizedPolicyDirectoryRejected -OrganizationId "traversal-org" -RegistryPath $TraversalDirRegistry
    } -ExpectedErrorPattern "Security violation: Policy directory"

    # Sibling directory whose name starts with authorized directory name (organizations-sibling-<guid>)
    $SiblingPoliciesDir = Join-Path $SiblingTestDir "policies"
    $null = New-Item -ItemType Directory -Path $SiblingPoliciesDir -Force
    $CreatedSiblingTestDir = $true

    $SiblingDirRegistry = Join-Path $TempDir "sibling-reg.json"
    @{
        schemaVersion = "1.0"
        organizations = @{
            "sibling-org" = @{
                organization_id = "sibling-org"
                organization_name = "Sibling Org"
                enabled = $true
                policy_directory = "custom-policies/$SiblingDirName/policies"
            }
        }
    } | ConvertTo-Json -Depth 5 | Set-Content $SiblingDirRegistry

    Assert-Test -TestName "17. Sibling directory matching prefix (organizations-sibling-<guid>) rejection" -Action {
        Assert-UnauthorizedPolicyDirectoryRejected -OrganizationId "sibling-org" -RegistryPath $SiblingDirRegistry
    } -ExpectedErrorPattern "Security violation: Policy directory"

    # --- Section E: Organization C Custom Configuration Loading ---

    $CustomAllowlistRegistry = Join-Path $TempDir "custom-allowlist-reg.json"
    @{
        schemaVersion = "1.0"
        organizations = @{
            "organization-c" = @{
                organization_id = "organization-c"
                organization_name = "Organization C - Custom Allowlist"
                enabled = $true
                policy_directory = "custom-policies/organizations/organization-c/policies"
                approved_instance_families = @("r6i")
            }
        }
    } | ConvertTo-Json -Depth 5 | Set-Content $CustomAllowlistRegistry

    # With allowlist = ["r6i"], t3.micro must specifically violate ORG-C-001 (not core policies)
    Assert-Test -TestName "18. Organization C custom allowlist from registry data (t3.micro specifically triggers ORG-C-001)" -Action {
        $rawOutput = & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $PolicyCheckScript -PlanFile $PlanT3Instance -OrganizationId "organization-c" -RegistryPath $CustomAllowlistRegistry 2>&1
        $scriptExitCode = $LASTEXITCODE
        $outputText = ($rawOutput | Out-String).Trim()

        if ($scriptExitCode -ne 1) {
            throw "Expected exit code 1 for blocked instance type, but got $scriptExitCode. Output:`n$outputText"
        }

        # Verify specifically that ORG-C-001 caused the failure
        if ($outputText -notmatch "ORG-C-001") {
            throw "Expected ORG-C-001 violation in output, but policy ID was not found. Output:`n$outputText"
        }
        if ($outputText -notmatch "Approved instance families: r6i") {
            throw "Expected allowlist 'r6i' in ORG-C-001 message, but not found. Output:`n$outputText"
        }

        # Verify no unrelated core policy failures caused the failure
        if ($outputText -match "COMP-001|COMP-002|SEC-001|SEC-002|SEC-003|GOV-001") {
            throw "Unexpected core policy violation detected in Organization C test: Output:`n$outputText"
        }
    }

    # --- Section F: generate-and-check-plans.ps1 Directory Containment & Validation ---

    $GenerateScript = Join-Path $RepoRoot "scripts\generate-and-check-plans.ps1"

    Assert-Test -TestName "19. generate-and-check-plans.ps1 rejects sibling directory matching prefix (organizations-sibling-<guid>)" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $GenerateScript -OrganizationId "sibling-org" -RegistryPath $SiblingDirRegistry 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Security violation: Policy directory") { throw $_ }
        }
    } -ExpectedErrorPattern "Security violation: Policy directory"

    Assert-Test -TestName "20. generate-and-check-plans.ps1 rejects path outside authorized custom-policies directory" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $GenerateScript -OrganizationId "outside-org" -RegistryPath $OutsideDirRegistry 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Security violation: Policy directory") { throw $_ }
        }
    } -ExpectedErrorPattern "Security violation: Policy directory"

    Assert-Test -TestName "21. generate-and-check-plans.ps1 rejects relative ../ path traversal in policy_directory" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $GenerateScript -OrganizationId "traversal-org" -RegistryPath $TraversalDirRegistry 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Security violation: Policy directory") { throw $_ }
        }
    } -ExpectedErrorPattern "Security violation: Policy directory"

    Assert-Test -TestName "22. generate-and-check-plans.ps1 rejects path traversal in OrganizationId parameter" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $GenerateScript -OrganizationId "../../etc/passwd" 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Invalid organization ID format") { throw $_ }
        }
    } -ExpectedErrorPattern "Invalid organization ID format"

    Assert-Test -TestName "23. generate-and-check-plans.ps1 rejects unknown organization ID" -Action {
        & $PowerShellExecutable -NoProfile @PowerShellExecutionPolicyArguments -File $GenerateScript -OrganizationId "unknown-org" 2>&1 | Out-String | ForEach-Object {
            if ($_ -match "Unknown organization ID") { throw $_ }
        }
    } -ExpectedErrorPattern "Unknown organization ID"
}
finally {
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    # Only remove the temporary sibling directory if created during this run
    if ($CreatedSiblingTestDir -and (Test-Path -LiteralPath $SiblingTestDir)) {
        Remove-Item -LiteralPath $SiblingTestDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Organization Selection Verification Summary" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Passed : $PassedTests" -ForegroundColor Green
Write-Host "Failed : $FailedTests" -ForegroundColor $(if ($FailedTests -eq 0) { "Green" } else { "Red" })
Write-Host "Total  : $($PassedTests + $FailedTests)"
Write-Host ""

if ($FailedTests -eq 0) {
    Write-Host "RESULT: ALL TESTS PASSED" -ForegroundColor Green
    exit 0
} else {
    Write-Host "RESULT: VERIFICATION FAILED" -ForegroundColor Red
    exit 1
}

# Secure IaC Policy Regression Test Runner
# Hardened in Phase 2.1 Finalization

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$PolicyDirectory = Join-Path $RepoRoot "policies"
$FixtureDirectory = Join-Path $RepoRoot "tests\fixtures"

# Load shared reporting and Conftest execution helpers.
. (Join-Path $RepoRoot.Path "scripts\common-reporting.ps1")

# 1. Verify a usable Conftest runtime exists.
try {
    $ConftestRuntime = Get-ConftestRuntime
    Write-Host "Conftest runtime: $ConftestRuntime" -ForegroundColor Cyan
}
catch {
    Write-Host "FATAL: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

# 2. Verify Policy Directory exists
if (-not (Test-Path $PolicyDirectory)) {
    Write-Host "FATAL: Policy directory not found: $PolicyDirectory" -ForegroundColor Red
    exit 1
}

$NonCompliantTests = @(
    @{
        Name     = "SEC-001 Unrestricted SSH"
        File     = "non-compliant/plan.json"
        PolicyId = "SEC-001"
    },
    @{
        Name     = "SEC-001 Unrestricted SSH IPv6"
        File     = "non-compliant/open-ssh-ipv6-plan.json"
        PolicyId = "SEC-001"
    },
    @{
        Name     = "SEC-002 Public S3"
        File     = "non-compliant/public-s3-plan.json"
        PolicyId = "SEC-002"
    },
    @{
        Name     = "SEC-002 Partial Public S3"
        File     = "non-compliant/partial-s3-plan.json"
        PolicyId = "SEC-002"
    },
    @{
        Name     = "SEC-002 Missing S3 Public Access Block"
        File     = "non-compliant/missing-s3-block-plan.json"
        PolicyId = "SEC-002"
    },
    @{
        Name     = "SEC-002 S3 Mismatched Public Access Block"
        File     = "non-compliant/s3-mismatched-block-plan.json"
        PolicyId = "SEC-002"
    },
    @{
        Name     = "SEC-002 Multiple S3 Buckets Partial Protection"
        File     = "non-compliant/s3-two-buckets-partial-block-plan.json"
        PolicyId = "SEC-002"
    },
    @{
        Name     = "SEC-003 Unencrypted Storage"
        File     = "non-compliant/unencrypted-storage-plan.json"
        PolicyId = "SEC-003"
    },
    @{
        Name     = "SEC-003 Storage Encryption Key Missing"
        File     = "non-compliant/missing-encryption-plan.json"
        PolicyId = "SEC-003"
    },
    @{
        Name     = "COMP-001 Missing Mandatory Tags"
        File     = "non-compliant/missing-tags-plan.json"
        PolicyId = "COMP-001"
    },
    @{
        Name     = "COMP-001 Tags Null"
        File     = "non-compliant/tags-null-plan.json"
        PolicyId = "COMP-001"
    },
    @{
        Name     = "COMP-001 Tags Empty Object"
        File     = "non-compliant/tags-empty-plan.json"
        PolicyId = "COMP-001"
    },
    @{
        Name     = "COMP-002 Unauthorized Region"
        File     = "non-compliant/unauthorized-region-plan.json"
        PolicyId = "COMP-002"
    },
    @{
        Name     = "COMP-002 Variable Region Reference"
        File     = "non-compliant/variable-region-plan.json"
        PolicyId = "COMP-002"
    },
    @{
        Name     = "GOV-001 Restricted Instance"
        File     = "non-compliant/restricted-instance-plan.json"
        PolicyId = "GOV-001"
    }
)

$CompliantTests = @(
    @{
        Name = "SEC-001 Restricted SSH"
        File = "compliant/plan.json"
    },
    @{
        Name = "SEC-002 Private S3"
        File = "compliant/private-s3-plan.json"
    },
    @{
        Name = "SEC-002 Multiple S3 Buckets Separate Blocks"
        File = "compliant/s3-two-buckets-compliant-plan.json"
    },
    @{
        Name = "SEC-003 Encrypted Storage"
        File = "compliant/encrypted-storage-plan.json"
    },
    @{
        Name = "COMP-001 Required Tags"
        File = "compliant/required-tags-plan.json"
    },
    @{
        Name = "COMP-001 Destroy Operation (no tags check)"
        File = "compliant/tags-destroy-plan.json"
    },
    @{
        Name = "COMP-001 Resource Without Tags Support"
        File = "compliant/tags-no-support-plan.json"
    },
    @{
        Name = "COMP-002 Approved Region"
        File = "compliant/approved-region-plan.json"
    },
    @{
        Name = "GOV-001 Approved Instance"
        File = "compliant/approved-instance-plan.json"
    }
)

$Passed = 0
$Failed = 0

Write-Host "=========================================" -ForegroundColor Cyan
Write-Host " Secure IaC Policy Regression Test"
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "NON-COMPLIANT SCENARIOS (Expect: Policy Violation)" -ForegroundColor Yellow
Write-Host "---------------------------------------------------"

foreach ($Test in $NonCompliantTests) {
    $PlanFile = Join-Path $FixtureDirectory $Test.File

    Write-Host ""
    Write-Host "Testing: $($Test.Name)" -ForegroundColor White

    if (-not (Test-Path $PlanFile)) {
        Write-Host "FAIL: Fixture not found: $PlanFile" -ForegroundColor Red
        $Failed++
        continue
    }

    # Execute Conftest with JSON output
    $ConftestInvocation = Invoke-ProjectConftest `
        -RepoRoot $RepoRoot.Path `
        -Arguments @(
        "test",
        $PlanFile,
        "--policy",
        $PolicyDirectory,
        "--output",
        "json"
    )

    $Output = @($ConftestInvocation.Output)
    $ExitCode = $ConftestInvocation.ExitCode
    $OutputText = ($Output | Out-String).Trim()

    # Rule: Conftest must return non-zero exit code for violations
    if ($ExitCode -eq 0) {
        Write-Host "FAIL: Expected policy violation, but Conftest exited with code 0 (passed)." -ForegroundColor Red
        $Failed++
        continue
    }

    # Parse and validate JSON structure
    $ParsedJson = $null
    try {
        $ParsedJson = $OutputText | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        Write-Host "FAIL: Tool error or non-JSON output (Exit code: $ExitCode)." -ForegroundColor Red
        Write-Host "Diagnostic Output:" -ForegroundColor DarkGray
        Write-Host $OutputText
        $Failed++
        continue
    }

    # Check for evaluation exceptions/errors
    $Exceptions = @($ParsedJson | ForEach-Object { $_.exceptions } | Where-Object { $null -ne $_ -and $_ -ne "" })
    if ($Exceptions.Count -gt 0) {
        Write-Host "FAIL: Conftest reported evaluation exceptions/errors instead of clean violations:" -ForegroundColor Red
        $Exceptions | ForEach-Object { Write-Host " - $_" -ForegroundColor DarkYellow }
        $Failed++
        continue
    }

    # Extract failures
    $Failures = @($ParsedJson | ForEach-Object { $_.failures } | Where-Object { $null -ne $_ })
    if ($Failures.Count -eq 0) {
        Write-Host "FAIL: Conftest exited non-zero ($ExitCode) but reported 0 policy failures." -ForegroundColor Red
        Write-Host "Diagnostic Output:" -ForegroundColor DarkGray
        Write-Host $OutputText
        $Failed++
        continue
    }

    # Verify that the expected policy ID was reported
    $MatchingViolations = @($Failures | Where-Object {
            $_.metadata.policy_id -eq $Test.PolicyId -or
            $_.msg -match "(^|[^a-zA-Z0-9-])$([regex]::Escape($Test.PolicyId))([^a-zA-Z0-9-]|$)"
        })

    if ($MatchingViolations.Count -eq 0) {
        Write-Host "FAIL: Expected policy ID $($Test.PolicyId) was not found among reported failures." -ForegroundColor Red
        Write-Host "Reported failures were:" -ForegroundColor DarkYellow
        foreach ($f in $Failures) {
            $foundId = if ($f.metadata.policy_id) { $f.metadata.policy_id } else { "UNKNOWN" }
            Write-Host " - [$foundId] $($f.msg)" -ForegroundColor DarkYellow
        }
        $Failed++
        continue
    }

    Write-Host "PASS: $($Test.PolicyId) correctly blocked ($($MatchingViolations.Count) matching violation(s))." -ForegroundColor Green
    $Passed++
}

Write-Host ""
Write-Host "COMPLIANT SCENARIOS (Expect: Clean Pass, 0 Violations)" -ForegroundColor Yellow
Write-Host "------------------------------------------------------"

foreach ($Test in $CompliantTests) {
    $PlanFile = Join-Path $FixtureDirectory $Test.File

    Write-Host ""
    Write-Host "Testing: $($Test.Name)" -ForegroundColor White

    if (-not (Test-Path $PlanFile)) {
        Write-Host "FAIL: Fixture not found: $PlanFile" -ForegroundColor Red
        $Failed++
        continue
    }

    # Execute Conftest with JSON output
    $ConftestInvocation = Invoke-ProjectConftest `
        -RepoRoot $RepoRoot.Path `
        -Arguments @(
        "test",
        $PlanFile,
        "--policy",
        $PolicyDirectory,
        "--output",
        "json"
    )

    $Output = @($ConftestInvocation.Output)
    $ExitCode = $ConftestInvocation.ExitCode
    $OutputText = ($Output | Out-String).Trim()

    # Parse JSON safely
    $ParsedJson = $null
    try {
        $ParsedJson = $OutputText | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        Write-Host "FAIL: Tool error or non-JSON output (Exit code: $ExitCode)." -ForegroundColor Red
        Write-Host "Diagnostic Output:" -ForegroundColor DarkGray
        Write-Host $OutputText
        $Failed++
        continue
    }

    # Check for evaluation exceptions/errors
    $Exceptions = @($ParsedJson | ForEach-Object { $_.exceptions } | Where-Object { $null -ne $_ -and $_ -ne "" })
    if ($Exceptions.Count -gt 0) {
        Write-Host "FAIL: Conftest reported evaluation exceptions/errors in compliant scenario:" -ForegroundColor Red
        $Exceptions | ForEach-Object { Write-Host " - $_" -ForegroundColor DarkYellow }
        $Failed++
        continue
    }

    # Extract failures
    $Failures = @($ParsedJson | ForEach-Object { $_.failures } | Where-Object { $null -ne $_ })

    # Compliant scenarios must have exit code 0 and zero failures
    if ($ExitCode -ne 0 -or $Failures.Count -gt 0) {
        Write-Host "FAIL: Expected clean pass (Exit code: 0, 0 violations), but got Exit code: $ExitCode with $($Failures.Count) violation(s):" -ForegroundColor Red
        foreach ($f in $Failures) {
            $foundId = if ($f.metadata.policy_id) { $f.metadata.policy_id } else { "UNKNOWN" }
            Write-Host " - [$foundId] $($f.msg) (Resource: $($f.metadata.resource))" -ForegroundColor DarkYellow
        }
        $Failed++
        continue
    }

    Write-Host "PASS: Compliant configuration accepted (0 violations)." -ForegroundColor Green
    $Passed++
}

Write-Host ""
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host " Regression Test Summary"
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "Passed : $Passed"
Write-Host "Failed : $Failed"
Write-Host "Total  : $($Passed + $Failed)"
Write-Host ""

if ($Failed -eq 0) {
    Write-Host "RESULT: ALL REGRESSION TESTS PASSED" -ForegroundColor Green
    exit 0
}
else {
    Write-Host "RESULT: REGRESSION TESTS FAILED" -ForegroundColor Red
    exit 1
}

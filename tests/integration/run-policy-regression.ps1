$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$PolicyDirectory = Join-Path $RepoRoot "policies"
$FixtureDirectory = Join-Path $RepoRoot "tests\fixtures"

$NonCompliantTests = @(
    @{
        Name = "SEC-001 Unrestricted SSH"
        File = "non-compliant\plan.json"
        PolicyId = "SEC-001"
    },
    @{
        Name = "SEC-002 Public S3"
        File = "non-compliant\public-s3-plan.json"
        PolicyId = "SEC-002"
    },
    @{
        Name = "SEC-003 Unencrypted Storage"
        File = "non-compliant\unencrypted-storage-plan.json"
        PolicyId = "SEC-003"
    },
    @{
        Name = "COMP-001 Missing Mandatory Tags"
        File = "non-compliant\missing-tags-plan.json"
        PolicyId = "COMP-001"
    },
    @{
        Name = "COMP-002 Unauthorized Region"
        File = "non-compliant\unauthorized-region-plan.json"
        PolicyId = "COMP-002"
    },
    @{
        Name = "GOV-001 Restricted Instance"
        File = "non-compliant\restricted-instance-plan.json"
        PolicyId = "GOV-001"
    }
)

$CompliantTests = @(
    @{
        Name = "SEC-001 Restricted SSH"
        File = "compliant\plan.json"
    },
    @{
        Name = "SEC-002 Private S3"
        File = "compliant\private-s3-plan.json"
    },
    @{
        Name = "SEC-003 Encrypted Storage"
        File = "compliant\encrypted-storage-plan.json"
    },
    @{
        Name = "COMP-001 Required Tags"
        File = "compliant\required-tags-plan.json"
    },
    @{
        Name = "COMP-002 Approved Region"
        File = "compliant\approved-region-plan.json"
    },
    @{
        Name = "GOV-001 Approved Instance"
        File = "compliant\approved-instance-plan.json"
    }
)

$Passed = 0
$Failed = 0

Write-Host "=========================================" -ForegroundColor Cyan
Write-Host " Secure IaC Policy Regression Test"
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "NON-COMPLIANT SCENARIOS" -ForegroundColor Yellow
Write-Host "-----------------------------------------"

foreach ($Test in $NonCompliantTests) {
    $PlanFile = Join-Path $FixtureDirectory $Test.File

    Write-Host ""
    Write-Host "Testing: $($Test.Name)" -ForegroundColor White

    if (-not (Test-Path $PlanFile)) {
        Write-Host "FAIL: Fixture not found: $PlanFile" -ForegroundColor Red
        $Failed++
        continue
    }

    $Output = & conftest test $PlanFile --policy $PolicyDirectory --output json 2>&1
    $ExitCode = $LASTEXITCODE
    $OutputText = $Output -join "`n"

    if ($ExitCode -eq 0) {
        Write-Host "FAIL: Expected policy violation, but Conftest passed." -ForegroundColor Red
        $Failed++
        continue
    }

    if ($OutputText -notmatch [regex]::Escape($Test.PolicyId)) {
        Write-Host "FAIL: Expected policy ID $($Test.PolicyId) was not found." -ForegroundColor Red
        $Failed++
        continue
    }

    Write-Host "PASS: $($Test.PolicyId) correctly blocked." -ForegroundColor Green
    $Passed++
}

Write-Host ""
Write-Host "COMPLIANT SCENARIOS" -ForegroundColor Yellow
Write-Host "-----------------------------------------"

foreach ($Test in $CompliantTests) {
    $PlanFile = Join-Path $FixtureDirectory $Test.File

    Write-Host ""
    Write-Host "Testing: $($Test.Name)" -ForegroundColor White

    if (-not (Test-Path $PlanFile)) {
        Write-Host "FAIL: Fixture not found: $PlanFile" -ForegroundColor Red
        $Failed++
        continue
    }

    $Output = & conftest test $PlanFile --policy $PolicyDirectory --output json 2>&1
    $ExitCode = $LASTEXITCODE

    if ($ExitCode -ne 0) {
        Write-Host "FAIL: Expected compliant scenario to pass." -ForegroundColor Red
        $Output | ForEach-Object { Write-Host $_ }
        $Failed++
        continue
    }

    Write-Host "PASS: Compliant configuration accepted." -ForegroundColor Green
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

Write-Host "RESULT: REGRESSION TESTS FAILED" -ForegroundColor Red
exit 1

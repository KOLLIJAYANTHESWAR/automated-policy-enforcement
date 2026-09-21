param(
    [Parameter(Mandatory = $true)]
    [string]$PlanFile
)

$PolicyDirectory = Join-Path $PSScriptRoot "..\policies"

if (-not (Test-Path $PlanFile)) {
    Write-Error "Plan file not found: $PlanFile"
    exit 2
}

Write-Host "========================================="
Write-Host " Secure IaC Policy Enforcement"
Write-Host "========================================="
Write-Host "Plan   : $PlanFile"
Write-Host "Policy : $PolicyDirectory"
Write-Host ""

conftest test $PlanFile --policy $PolicyDirectory --output json

$exitCode = $LASTEXITCODE

Write-Host ""
if ($exitCode -eq 0) {
    Write-Host "POLICY RESULT: PASS"
} else {
    Write-Host "POLICY RESULT: FAIL"
}

exit $exitCode


# =============================================================================
# Organization-Aware Structured Reporting Test Suite (Phase 3.9)
# =============================================================================

$ErrorActionPreference = "Stop"
$PowerShellExecutable = (Get-Process -Id $PID).Path
$PowerShellExecutionPolicyArguments = if ($env:OS -eq "Windows_NT") { @("-ExecutionPolicy", "Bypass") } else { @() }

$ScriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { "." }
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$PolicyCheckScript = Join-Path $RepoRoot "scripts\policy-check.ps1"
$CommonReportingScript = Join-Path $RepoRoot "scripts\common-reporting.ps1"

. $CommonReportingScript

$PassedTests = 0
$FailedTests = 0

function Assert-Test {
    param(
        [string]$TestName,
        [scriptblock]$Action
    )

    Write-Host "Running: $TestName..." -NoNewline

    try {
        & $Action
        Write-Host " PASSED" -ForegroundColor Green
        $script:PassedTests++
    }
    catch {
        Write-Host " FAILED" -ForegroundColor Red
        Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
        $script:FailedTests++
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Phase 3.9: Organization-Aware Reporting Verification Suite " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

$TempFiles = @()

try {
    # -------------------------------------------------------------------------
    # Scenario 1: Core-Only Report Generation
    # -------------------------------------------------------------------------
    Assert-Test "1. Core-only report generation has null organizationId and core-only evaluationMode" {
        $ReportFile = Join-Path ([System.IO.Path]::GetTempPath()) ("report-core-" + [System.Guid]::NewGuid().ToString("N") + ".json")
        $TempFiles += $ReportFile

        $PlanFile = Join-Path $RepoRoot "tests\fixtures\non-compliant\open-ssh-ipv6-plan.json"
        $null = & $PowerShellExecutable @PowerShellExecutionPolicyArguments -File $PolicyCheckScript $PlanFile -ReportPath $ReportFile

        if (-not (Test-Path -LiteralPath $ReportFile)) { throw "Report was not generated at $ReportFile" }
        $Report = Get-Content -LiteralPath $ReportFile -Raw | ConvertFrom-Json

        if ($Report.schemaVersion -ne "1.1") { throw "Expected schemaVersion '1.1', got '$($Report.schemaVersion)'" }
        if ($Report.evaluationMode -ne "core-only") { throw "Expected evaluationMode 'core-only', got '$($Report.evaluationMode)'" }
        if ($null -ne $Report.organizationId) { throw "Expected organizationId to be null, got '$($Report.organizationId)'" }
        if ($Report.summary.customViolations -ne 0) { throw "Expected 0 customViolations, got $($Report.summary.customViolations)" }
        if ($Report.summary.coreViolations -ne $Report.summary.totalViolations) { throw "Expected coreViolations == totalViolations" }

        $v = $Report.scenarios[0].Violations[0]
        if ($v.PolicyScope -ne "core") { throw "Expected PolicyScope 'core', got '$($v.PolicyScope)'" }
        if ($v.OrganizationId -ne "core") { throw "Expected OrganizationId 'core', got '$($v.OrganizationId)'" }
    }

    # -------------------------------------------------------------------------
    # Scenario 2: Organization A Reporting
    # -------------------------------------------------------------------------
    Assert-Test "2. Organization A reporting includes organizationId and all 7 metadata fields on ORG-A-001" {
        $ReportFile = Join-Path ([System.IO.Path]::GetTempPath()) ("report-orga-" + [System.Guid]::NewGuid().ToString("N") + ".json")
        $TempFiles += $ReportFile

        $PlanFile = Join-Path $RepoRoot "tests\custom-policies\organization-a\fixtures\non-compliant\s3-missing-versioning-plan.json"
        $null = & $PowerShellExecutable @PowerShellExecutionPolicyArguments -File $PolicyCheckScript $PlanFile -Organization organization-a -ReportPath $ReportFile

        if (-not (Test-Path -LiteralPath $ReportFile)) { throw "Report was not generated at $ReportFile" }
        $Report = Get-Content -LiteralPath $ReportFile -Raw | ConvertFrom-Json

        if ($Report.evaluationMode -ne "core+organization") { throw "Expected evaluationMode 'core+organization', got '$($Report.evaluationMode)'" }
        if ($Report.organizationId -ne "organization-a") { throw "Expected organizationId 'organization-a', got '$($Report.organizationId)'" }
        if ($Report.summary.customViolations -lt 1) { throw "Expected customViolations >= 1, got $($Report.summary.customViolations)" }

        $v = @($Report.scenarios[0].Violations | Where-Object { $_.PolicyId -eq "ORG-A-001" })[0]
        if ($null -eq $v) { throw "ORG-A-001 violation not found in report" }
        if ($v.OrganizationId -ne "organization-a") { throw "Expected OrganizationId 'organization-a', got '$($v.OrganizationId)'" }
        if ($v.PolicyScope -ne "custom") { throw "Expected PolicyScope 'custom', got '$($v.PolicyScope)'" }
        if ($v.Policy -ne "S3 Bucket Versioning") { throw "Expected Policy 'S3 Bucket Versioning', got '$($v.Policy)'" }
        if ($v.Severity -ne "HIGH") { throw "Expected Severity 'HIGH', got '$($v.Severity)'" }
        if ([string]::IsNullOrWhiteSpace($v.Resource)) { throw "Expected non-empty Resource" }
        if ([string]::IsNullOrWhiteSpace($v.Message)) { throw "Expected non-empty Message" }
        if ([string]::IsNullOrWhiteSpace($v.Remediation)) { throw "Expected non-empty Remediation" }
    }

    # -------------------------------------------------------------------------
    # Scenario 3: Organization B Reporting
    # -------------------------------------------------------------------------
    Assert-Test "3. Organization B reporting captures ORG-B-001 with custom scope" {
        $ReportFile = Join-Path ([System.IO.Path]::GetTempPath()) ("report-orgb-" + [System.Guid]::NewGuid().ToString("N") + ".json")
        $TempFiles += $ReportFile

        $PlanFile = Join-Path $RepoRoot "tests\custom-policies\organization-b\fixtures\non-compliant\kms-default-aws-alias-plan.json"
        $null = & $PowerShellExecutable @PowerShellExecutionPolicyArguments -File $PolicyCheckScript $PlanFile -Organization organization-b -ReportPath $ReportFile

        if (-not (Test-Path -LiteralPath $ReportFile)) { throw "Report was not generated at $ReportFile" }
        $Report = Get-Content -LiteralPath $ReportFile -Raw | ConvertFrom-Json

        if ($Report.organizationId -ne "organization-b") { throw "Expected organizationId 'organization-b', got '$($Report.organizationId)'" }
        $v = @($Report.scenarios[0].Violations | Where-Object { $_.PolicyId -eq "ORG-B-001" })[0]
        if ($null -eq $v) { throw "ORG-B-001 violation not found" }
        if ($v.OrganizationId -ne "organization-b") { throw "Expected OrganizationId 'organization-b', got '$($v.OrganizationId)'" }
        if ($v.PolicyScope -ne "custom") { throw "Expected PolicyScope 'custom', got '$($v.PolicyScope)'" }
    }

    # -------------------------------------------------------------------------
    # Scenario 4: Organization C Reporting
    # -------------------------------------------------------------------------
    Assert-Test "4. Organization C reporting captures ORG-C-001 with custom scope" {
        $ReportFile = Join-Path ([System.IO.Path]::GetTempPath()) ("report-orgc-" + [System.Guid]::NewGuid().ToString("N") + ".json")
        $TempFiles += $ReportFile

        $PlanFile = Join-Path $RepoRoot "tests\custom-policies\organization-c\fixtures\non-compliant\instance-unapproved-m4-plan.json"
        $null = & $PowerShellExecutable @PowerShellExecutionPolicyArguments -File $PolicyCheckScript $PlanFile -Organization organization-c -ReportPath $ReportFile

        if (-not (Test-Path -LiteralPath $ReportFile)) { throw "Report was not generated at $ReportFile" }
        $Report = Get-Content -LiteralPath $ReportFile -Raw | ConvertFrom-Json

        if ($Report.organizationId -ne "organization-c") { throw "Expected organizationId 'organization-c', got '$($Report.organizationId)'" }
        $v = @($Report.scenarios[0].Violations | Where-Object { $_.PolicyId -eq "ORG-C-001" })[0]
        if ($null -eq $v) { throw "ORG-C-001 violation not found" }
        if ($v.OrganizationId -ne "organization-c") { throw "Expected OrganizationId 'organization-c', got '$($v.OrganizationId)'" }
        if ($v.PolicyScope -ne "custom") { throw "Expected PolicyScope 'custom', got '$($v.PolicyScope)'" }
    }

    # -------------------------------------------------------------------------
    # Scenario 5: Simultaneous Core + Custom Violations in Single Plan
    # -------------------------------------------------------------------------
    Assert-Test "5. Combined plan correctly reports coreViolations and customViolations" {
        $ReportFile = Join-Path ([System.IO.Path]::GetTempPath()) ("report-combined-" + [System.Guid]::NewGuid().ToString("N") + ".json")
        $TempFiles += $ReportFile

        $PlanFile = Join-Path $RepoRoot "tests\custom-policies\organization-b\fixtures\non-compliant\unencrypted-volume-plan.json"
        # unencrypted-volume-plan triggers SEC-003 (Core) AND ORG-B-001 (Org B)
        $null = & $PowerShellExecutable @PowerShellExecutionPolicyArguments -File $PolicyCheckScript $PlanFile -Organization organization-b -ReportPath $ReportFile

        if (-not (Test-Path -LiteralPath $ReportFile)) { throw "Report was not generated at $ReportFile" }
        $Report = Get-Content -LiteralPath $ReportFile -Raw | ConvertFrom-Json

        if ($Report.summary.coreViolations -lt 1) { throw "Expected coreViolations >= 1, got $($Report.summary.coreViolations)" }
        if ($Report.summary.customViolations -lt 1) { throw "Expected customViolations >= 1, got $($Report.summary.customViolations)" }

        $Sum = $Report.summary.coreViolations + $Report.summary.customViolations + $Report.summary.unknownViolations
        if ($Sum -ne $Report.summary.totalViolations) {
            throw "Accounting mismatch: core ($($Report.summary.coreViolations)) + custom ($($Report.summary.customViolations)) + unknown ($($Report.summary.unknownViolations)) != total ($($Report.summary.totalViolations))"
        }
    }

    # -------------------------------------------------------------------------
    # Scenario 6: Clean Zero-Violation Compliant Plan
    # -------------------------------------------------------------------------
    Assert-Test "6. Compliant plan report yields zero violations, ALLOWED evaluation, and SUCCESS status" {
        $ReportFile = Join-Path ([System.IO.Path]::GetTempPath()) ("report-clean-" + [System.Guid]::NewGuid().ToString("N") + ".json")
        $TempFiles += $ReportFile

        $PlanFile = Join-Path $RepoRoot "tests\custom-policies\organization-a\fixtures\compliant\s3-versioning-resource-plan.json"
        $null = & $PowerShellExecutable @PowerShellExecutionPolicyArguments -File $PolicyCheckScript $PlanFile -Organization organization-a -ReportPath $ReportFile

        if (-not (Test-Path -LiteralPath $ReportFile)) { throw "Report was not generated at $ReportFile" }
        $Report = Get-Content -LiteralPath $ReportFile -Raw | ConvertFrom-Json

        if ($Report.overallStatus -ne "PASS") { throw "Expected overallStatus 'PASS', got '$($Report.overallStatus)'" }
        if ($Report.summary.totalViolations -ne 0) { throw "Expected totalViolations 0, got $($Report.summary.totalViolations)" }
        if ($Report.summary.coreViolations -ne 0) { throw "Expected coreViolations 0" }
        if ($Report.summary.customViolations -ne 0) { throw "Expected customViolations 0" }

        $s = $Report.scenarios[0]
        if ($s.Status -ne "SUCCESS") { throw "Expected Status 'SUCCESS', got '$($s.Status)'" }
        if ($s.PolicyEvaluation -ne "ALLOWED") { throw "Expected PolicyEvaluation 'ALLOWED', got '$($s.PolicyEvaluation)'" }
        if ($s.ViolationCount -ne 0) { throw "Expected ViolationCount 0" }
        if (@($s.Violations).Count -ne 0) { throw "Expected empty Violations array" }
    }

    # -------------------------------------------------------------------------
    # Scenario 7: Schema 1.0 Backward Compatibility
    # -------------------------------------------------------------------------
    Assert-Test "7. Schema 1.0 backward compatibility preserves all original keys, casing, and types" {
        $ReportFile = Join-Path ([System.IO.Path]::GetTempPath()) ("report-compat-" + [System.Guid]::NewGuid().ToString("N") + ".json")
        $TempFiles += $ReportFile

        $PlanFile = Join-Path $RepoRoot "tests\fixtures\non-compliant\open-ssh-ipv6-plan.json"
        $null = & $PowerShellExecutable @PowerShellExecutionPolicyArguments -File $PolicyCheckScript $PlanFile -ReportPath $ReportFile

        $Report = Get-Content -LiteralPath $ReportFile -Raw | ConvertFrom-Json

        # Verify root properties
        $RequiredRootKeys = @("schemaVersion", "generatedAtUtc", "project", "overallStatus", "summary", "scenarios")
        foreach ($k in $RequiredRootKeys) {
            if (-not $Report.PSObject.Properties[$k]) { throw "Missing required Schema 1.0 root key: $k" }
        }

        # Verify summary properties
        $RequiredSummaryKeys = @("totalScenarios", "passedScenarios", "failedScenarios", "compliantScenarios", "nonCompliantScenarios", "totalViolations", "severityCounts")
        foreach ($k in $RequiredSummaryKeys) {
            if (-not $Report.summary.PSObject.Properties[$k]) { throw "Missing required Schema 1.0 summary key: $k" }
        }

        # Verify severityCounts properties
        $RequiredSeverityKeys = @("high", "medium", "low", "unspecified")
        foreach ($k in $RequiredSeverityKeys) {
            if (-not $Report.summary.severityCounts.PSObject.Properties[$k]) { throw "Missing required Schema 1.0 severityCounts key: $k" }
        }

        # Verify scenario item properties
        $s = $Report.scenarios[0]
        $RequiredScenarioKeys = @("Scenario", "Category", "Status", "PolicyEvaluation", "ViolationCount", "Violations", "Detail")
        foreach ($k in $RequiredScenarioKeys) {
            if (-not $s.PSObject.Properties[$k]) { throw "Missing required Schema 1.0 scenario key: $k" }
        }

        # Verify violation item properties
        $v = $s.Violations[0]
        $RequiredViolationKeys = @("PolicyId", "Policy", "Severity", "Resource", "Message", "Remediation")
        foreach ($k in $RequiredViolationKeys) {
            if (-not $v.PSObject.Properties[$k]) { throw "Missing required Schema 1.0 violation key: $k" }
        }
    }

    # -------------------------------------------------------------------------
    # Scenario 8: Organization Metadata Scope Validation Unit Tests
    # -------------------------------------------------------------------------
    Assert-Test "8. ConvertTo-StructuredViolation safely classifies mismatched and unexpected metadata as unknown" {
        # 1. Numeric organization_id -> unknown
        $FailuresNumeric = @([PSCustomObject]@{
                msg      = "Numeric org"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = 12345; severity = "HIGH"; resource = "res-num" }
            })
        $vNumeric = ConvertTo-StructuredViolation -Failures $FailuresNumeric -SelectedOrganizationId "organization-a"
        if ($vNumeric[0].PolicyScope -ne "unknown" -or $vNumeric[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for numeric organization_id"
        }

        # 2. Boolean organization_id -> unknown
        $FailuresBool = @([PSCustomObject]@{
                msg      = "Boolean org"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = $true; severity = "HIGH"; resource = "res-bool" }
            })
        $vBool = ConvertTo-StructuredViolation -Failures $FailuresBool -SelectedOrganizationId "organization-a"
        if ($vBool[0].PolicyScope -ne "unknown" -or $vBool[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for Boolean organization_id"
        }

        # 3. Array organization_id -> unknown
        $FailuresArray = @([PSCustomObject]@{
                msg      = "Array org"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = @("organization-a", "extra"); severity = "HIGH"; resource = "res-arr" }
            })
        $vArray = ConvertTo-StructuredViolation -Failures $FailuresArray -SelectedOrganizationId "organization-a"
        if ($vArray[0].PolicyScope -ne "unknown" -or $vArray[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for array organization_id"
        }

        # 4. Object organization_id -> unknown
        $FailuresObject = @([PSCustomObject]@{
                msg      = "Object org"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = [PSCustomObject]@{ id = "organization-a" }; severity = "HIGH"; resource = "res-obj" }
            })
        $vObject = ConvertTo-StructuredViolation -Failures $FailuresObject -SelectedOrganizationId "organization-a"
        if ($vObject[0].PolicyScope -ne "unknown" -or $vObject[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for object organization_id"
        }

        # 5. Empty string -> unknown
        $FailuresEmpty = @([PSCustomObject]@{
                msg      = "Empty org"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = ""; severity = "HIGH"; resource = "res-empty" }
            })
        $vEmpty = ConvertTo-StructuredViolation -Failures $FailuresEmpty -SelectedOrganizationId "organization-a"
        if ($vEmpty[0].PolicyScope -ne "unknown" -or $vEmpty[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for empty string organization_id"
        }

        # 6. Whitespace-only string -> unknown
        $FailuresWhitespace = @([PSCustomObject]@{
                msg      = "Whitespace org"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = "   `t`n"; severity = "HIGH"; resource = "res-ws" }
            })
        $vWhitespace = ConvertTo-StructuredViolation -Failures $FailuresWhitespace -SelectedOrganizationId "organization-a"
        if ($vWhitespace[0].PolicyScope -ne "unknown" -or $vWhitespace[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for whitespace-only organization_id"
        }

        # 7. Missing organization_id for a recognized core policy still classified as core
        $FailuresCoreMissing = @([PSCustomObject]@{
                msg      = "Core missing org"
                metadata = [PSCustomObject]@{ policy_id = "SEC-001"; policy = "SSH"; severity = "HIGH"; resource = "res-core" }
            })
        $vCoreMissing = ConvertTo-StructuredViolation -Failures $FailuresCoreMissing -SelectedOrganizationId ""
        if ($vCoreMissing[0].PolicyScope -ne "core" -or $vCoreMissing[0].OrganizationId -ne "core") {
            throw "Expected core scope for missing organization_id with recognized core policy SEC-001 under core evaluation"
        }
        $vCoreWithOrg = ConvertTo-StructuredViolation -Failures $FailuresCoreMissing -SelectedOrganizationId "organization-a"
        if ($vCoreWithOrg[0].PolicyScope -ne "core" -or $vCoreWithOrg[0].OrganizationId -ne "core") {
            throw "Expected core scope for missing organization_id with recognized core policy SEC-001 under organization-a evaluation"
        }

        # 8. Matching valid organization ID still classified as custom
        $FailuresMatch = @([PSCustomObject]@{
                msg      = "Custom violation"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = "organization-a"; severity = "HIGH"; resource = "res-valid" }
            })
        $vMatch = ConvertTo-StructuredViolation -Failures $FailuresMatch -SelectedOrganizationId "organization-a"
        if ($vMatch[0].PolicyScope -ne "custom" -or $vMatch[0].OrganizationId -ne "organization-a") {
            throw "Expected custom scope for matching valid organization ID"
        }

        # Additional safeguards:
        # Null organization_id when property exists -> unknown
        $FailuresNull = @([PSCustomObject]@{
                msg      = "Null org"
                metadata = [PSCustomObject]@{ policy_id = "ORG-A-001"; policy = "S3"; organization_id = $null; severity = "HIGH"; resource = "res-null" }
            })
        $vNull = ConvertTo-StructuredViolation -Failures $FailuresNull -SelectedOrganizationId "organization-a"
        if ($vNull[0].PolicyScope -ne "unknown" -or $vNull[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for null organization_id"
        }

        # Mismatched valid organization ID -> unknown
        $FailuresMismatch = @([PSCustomObject]@{
                msg      = "Mismatched violation"
                metadata = [PSCustomObject]@{ policy_id = "ORG-B-001"; policy = "KMS"; organization_id = "organization-b"; severity = "HIGH"; resource = "res-mismatch" }
            })
        $vMismatch = ConvertTo-StructuredViolation -Failures $FailuresMismatch -SelectedOrganizationId "organization-a"
        if ($vMismatch[0].PolicyScope -ne "unknown" -or $vMismatch[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for mismatched organization"
        }

        # Custom metadata during core-only evaluation -> unknown
        $vCoreUnexpected = ConvertTo-StructuredViolation -Failures $FailuresMatch -SelectedOrganizationId ""
        if ($vCoreUnexpected[0].PolicyScope -ne "unknown" -or $vCoreUnexpected[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for unexpected custom metadata in core-only evaluation"
        }

        # Uncataloged policy ID without org metadata -> unknown
        $FailuresUnknown = @([PSCustomObject]@{
                msg      = "Unknown rule"
                metadata = [PSCustomObject]@{ policy_id = "CUSTOM-999"; policy = "Unknown"; severity = "LOW"; resource = "res-unk" }
            })
        $vUnknown = ConvertTo-StructuredViolation -Failures $FailuresUnknown -SelectedOrganizationId ""
        if ($vUnknown[0].PolicyScope -ne "unknown" -or $vUnknown[0].OrganizationId -ne "unknown") {
            throw "Expected unknown scope for uncataloged policy ID"
        }
    }

}
finally {
    foreach ($File in $TempFiles) {
        if (Test-Path -LiteralPath $File) {
            Remove-Item -LiteralPath $File -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Policy Reporting Verification Summary" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Passed : $PassedTests" -ForegroundColor Green
Write-Host "Failed : $FailedTests" -ForegroundColor $(if ($FailedTests -eq 0) { "Green" } else { "Red" })
Write-Host "Total  : $($PassedTests + $FailedTests)"
Write-Host ""

if ($FailedTests -eq 0 -and $PassedTests -gt 0) {
    Write-Host "RESULT: ALL REPORTING TESTS PASSED" -ForegroundColor Green
    exit 0
}
else {
    Write-Host "RESULT: REPORTING TESTS FAILED" -ForegroundColor Red
    exit 1
}

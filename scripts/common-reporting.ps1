# =============================================================================
# Automated Policy Enforcement Framework
# Phase 3.9 — Common Reporting Helper Module
# =============================================================================
# Provides standardized violation parsing and Schema 1.1 report generation
# shared between scripts/generate-and-check-plans.ps1 and scripts/policy-check.ps1.
# =============================================================================

$Script:KnownCorePolicyIds = @(
    "SEC-001", "SEC-002", "SEC-003",
    "COMP-001", "COMP-002",
    "GOV-001"
)

function ConvertTo-StructuredViolation {
    [CmdletBinding()]
    param(
        [object[]]$Failures = @(),

        [string]$SelectedOrganizationId = ""
    )

    $Violations = @()
    foreach ($Failure in $Failures) {
        if ($null -eq $Failure) { continue }
        $Metadata = $Failure.metadata
        $RawPolicyId = if ($Metadata -and $Metadata.policy_id) { [string]$Metadata.policy_id } else { "UNKNOWN" }

        # Check property existence and inspect the original metadata value before converting
        $HasOrgProp = $false
        $RawOrgValue = $null

        if ($null -ne $Metadata) {
            if ($Metadata -is [System.Management.Automation.PSCustomObject] -or $Metadata -is [System.Management.Automation.PSObject]) {
                $Prop = $Metadata.PSObject.Properties["organization_id"]
                if ($null -ne $Prop) {
                    $HasOrgProp = $true
                    $RawOrgValue = $Prop.Value
                }
            } elseif ($Metadata -is [System.Collections.IDictionary]) {
                if ($Metadata.Contains("organization_id")) {
                    $HasOrgProp = $true
                    $RawOrgValue = $Metadata["organization_id"]
                }
            }
        }

        # Scope and organization classification
        $PolicyScope = "unknown"
        $AssignedOrgId = "unknown"

        if ($HasOrgProp) {
            # Property exists: only a non-empty string that exactly matches the selected organization ID can be classified as custom.
            # If the property exists but is null, empty, whitespace-only, numeric, Boolean, an array, or an object, classify it as unknown.
            # Mismatched organization IDs and custom metadata during core-only evaluation remain unknown.
            if ($RawOrgValue -is [string] -and
                (-not [string]::IsNullOrWhiteSpace($RawOrgValue)) -and
                (-not [string]::IsNullOrWhiteSpace($SelectedOrganizationId)) -and
                ($RawOrgValue -eq $SelectedOrganizationId)) {
                $PolicyScope = "custom"
                $AssignedOrgId = $SelectedOrganizationId
            } else {
                $PolicyScope = "unknown"
                $AssignedOrgId = "unknown"
            }
        } else {
            # organization_id property is absent: recognized core policy IDs are classified as core.
            if ($Script:KnownCorePolicyIds -contains $RawPolicyId) {
                $PolicyScope = "core"
                $AssignedOrgId = "core"
            } else {
                # Uncataloged policy without organization metadata is classified as unknown
                $PolicyScope = "unknown"
                $AssignedOrgId = "unknown"
            }
        }

        $Violations += [PSCustomObject]@{
            PolicyId       = $RawPolicyId
            Policy         = if ($Metadata -and $Metadata.policy) { [string]$Metadata.policy } else { "Unknown Policy" }
            OrganizationId = $AssignedOrgId
            PolicyScope    = $PolicyScope
            Severity       = if ($Metadata -and $Metadata.severity) { [string]$Metadata.severity } else { "UNSPECIFIED" }
            Resource       = if ($Metadata -and $Metadata.resource) { [string]$Metadata.resource } else { "UNKNOWN" }
            Message        = [string]$Failure.msg
            Remediation    = if ($Metadata -and $Metadata.remediation) { [string]$Metadata.remediation } else { "No remediation guidance provided." }
        }
    }

    return @($Violations)
}

function New-PolicyEvaluationReport {
    [CmdletBinding()]
    param(
        [object[]]$ScenarioResults = @(),

        [string]$SelectedOrganizationId = "",
        [string]$OverallStatus = "",
        [int]$PassedCount = -1,
        [int]$FailedCount = -1,
        [int]$CompliantCount = -1,
        [int]$NonCompliantCount = -1,
        [string]$Project = "Automated Policy Enforcement Framework"
    )

    $AllViolations = @(
        foreach ($Result in $ScenarioResults) {
            if ($Result.Violations) {
                @($Result.Violations)
            }
        }
    )

    $CoreCount = @($AllViolations | Where-Object { $_.PolicyScope -eq "core" }).Count
    $CustomCount = @($AllViolations | Where-Object { $_.PolicyScope -eq "custom" }).Count
    $UnknownCount = @($AllViolations | Where-Object { $_.PolicyScope -eq "unknown" }).Count
    $TotalViolations = $AllViolations.Count

    $EvaluationMode = if ([string]::IsNullOrWhiteSpace($SelectedOrganizationId)) {
        "core-only"
    } else {
        "core+organization"
    }

    $ResolvedOverallStatus = if (-not [string]::IsNullOrWhiteSpace($OverallStatus)) {
        $OverallStatus
    } else {
        $HasFail = @($ScenarioResults | Where-Object { $_.Status -notin @("PASS", "SUCCESS") }).Count -gt 0
        if ($HasFail) { "FAIL" } else { "PASS" }
    }

    $SummaryPassed = if ($PassedCount -ge 0) { $PassedCount } else { @($ScenarioResults | Where-Object { $_.Status -in @("PASS", "SUCCESS") }).Count }
    $SummaryFailed = if ($FailedCount -ge 0) { $FailedCount } else { @($ScenarioResults | Where-Object { $_.Status -notin @("PASS", "SUCCESS") }).Count }
    $SummaryCompliant = if ($CompliantCount -ge 0) { $CompliantCount } else { @($ScenarioResults | Where-Object { $_.Category -eq "compliant" }).Count }
    $SummaryNonCompliant = if ($NonCompliantCount -ge 0) { $NonCompliantCount } else { @($ScenarioResults | Where-Object { $_.Category -eq "non-compliant" }).Count }

    $Report = [ordered]@{
        schemaVersion  = "1.1"
        generatedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
        project        = $Project
        evaluationMode = $EvaluationMode
        organizationId = if ([string]::IsNullOrWhiteSpace($SelectedOrganizationId)) { $null } else { $SelectedOrganizationId }
        overallStatus  = $ResolvedOverallStatus
        summary        = [ordered]@{
            totalScenarios        = $ScenarioResults.Count
            passedScenarios       = $SummaryPassed
            failedScenarios       = $SummaryFailed
            compliantScenarios    = $SummaryCompliant
            nonCompliantScenarios = $SummaryNonCompliant
            totalViolations       = $TotalViolations
            coreViolations        = $CoreCount
            customViolations      = $CustomCount
            unknownViolations     = $UnknownCount
            severityCounts        = [ordered]@{
                high        = @($AllViolations | Where-Object { $_.Severity -eq "HIGH" }).Count
                medium      = @($AllViolations | Where-Object { $_.Severity -eq "MEDIUM" }).Count
                low         = @($AllViolations | Where-Object { $_.Severity -eq "LOW" }).Count
                unspecified = @($AllViolations | Where-Object { $_.Severity -notin @("HIGH", "MEDIUM", "LOW") }).Count
            }
        }
        scenarios      = @($ScenarioResults)
    }

    return $Report
}

function Export-PolicyEvaluationReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Report,

        [Parameter(Mandatory = $true)]
        [string]$ReportPath
    )

    $ReportDir = Split-Path -Parent $ReportPath
    if (-not [string]::IsNullOrWhiteSpace($ReportDir) -and -not (Test-Path -LiteralPath $ReportDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $ReportDir -Force
    }

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $ReportJson = $Report | ConvertTo-Json -Depth 20
    [System.IO.File]::WriteAllText($ReportPath, $ReportJson, $Utf8NoBom)
}

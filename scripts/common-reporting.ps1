
# =============================================================================
# Automated Policy Enforcement Framework
# Phase 3.9 - Common Reporting Helper Module
# =============================================================================
# Provides:
# 1. Standardized violation parsing
# 2. Schema 1.1 report generation
# 3. Shared Docker/native Conftest execution
# =============================================================================

$Script:KnownCorePolicyIds = @(
    "SEC-001", "SEC-002", "SEC-003",
    "COMP-001", "COMP-002",
    "GOV-001"
)

# =============================================================================
# Conftest Runtime Selection
# =============================================================================

function Get-ConftestRuntime {
    [CmdletBinding()]
    param()

    # Windows: prefer Docker because local Conftest may be blocked
    # by Windows Application Control.
    if (
        [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT -and
        (Get-Command docker -ErrorAction SilentlyContinue)
    ) {
        $null = & docker version 2>&1
        if ($LASTEXITCODE -eq 0) {
            return "docker"
        }
    }

    # Linux/GitHub Actions: use installed native Conftest.
    if (Get-Command conftest -ErrorAction SilentlyContinue) {
        return "native"
    }

    # Docker fallback for other environments.
    if (Get-Command docker -ErrorAction SilentlyContinue) {
        return "docker"
    }

    throw "Neither Docker nor a native Conftest executable was found."
}


# =============================================================================
# Shared Conftest Execution
# =============================================================================

function Invoke-ProjectConftest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,

        [Parameter(Mandatory = $true)]
        [string[]]$Arguments,

        [string]$DockerImage = "openpolicyagent/conftest:latest"
    )

    $Runtime = Get-ConftestRuntime

    $Output = @()
    $ExitCode = 2

    if ($Arguments.Count -lt 2 -or $Arguments[0] -ne "test") {
        throw "Invalid Conftest arguments. Expected: test <plan-file>."
    }

    if ($Runtime -eq "docker") {

        $Root = [System.IO.Path]::GetFullPath($RepoRoot)

        $RootPrefix = $Root.TrimEnd(
            [System.IO.Path]::DirectorySeparatorChar,
            [System.IO.Path]::AltDirectorySeparatorChar
        ) + [System.IO.Path]::DirectorySeparatorChar

        $DockerArguments = @($Arguments)

        # Plan file, policy directories, and data paths.
        $PathIndexes = @(1)

        for ($i = 0; $i -lt ($DockerArguments.Count - 1); $i++) {
            if ($DockerArguments[$i] -in @("--policy", "--data")) {
                $PathIndexes += ($i + 1)
            }
        }

        $ExternalMounts = @()
        $ExternalMountIndex = 0

        foreach ($Index in $PathIndexes) {

            $Value = [string]$DockerArguments[$Index]

            if ([string]::IsNullOrWhiteSpace($Value)) {
                throw "A Conftest path argument is empty."
            }

            if ([System.IO.Path]::IsPathRooted($Value)) {
                $FullPath = [System.IO.Path]::GetFullPath($Value)
            }
            else {
                $FullPath = [System.IO.Path]::GetFullPath(
                    (Join-Path $Root $Value)
                )
            }

            $PathComparison = if (
                [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
            ) {
                [System.StringComparison]::OrdinalIgnoreCase
            }
            else {
                [System.StringComparison]::Ordinal
            }

            $FullPathWithSeparator = if (
                $FullPath.EndsWith(
                    [System.IO.Path]::DirectorySeparatorChar.ToString()
                )
            ) {
                $FullPath
            }
            else {
                $FullPath + [System.IO.Path]::DirectorySeparatorChar
            }

            $IsInsideRepository = $FullPathWithSeparator.StartsWith(
                $RootPrefix,
                $PathComparison
            )

            if ($IsInsideRepository) {
                $RelativePath = $FullPath.Substring($RootPrefix.Length)

                $DockerArguments[$Index] = (
                    "/workspace/" + $RelativePath.Replace("\", "/")
                )

                continue
            }

            # Policy directories must always remain inside the repository.
            $PreviousArgument = ""
            if ($Index -gt 1) {
                $PreviousArgument = [string]$DockerArguments[$Index - 1]
            }

            if ($PreviousArgument -eq "--policy") {
                throw "Security violation: Policy path is outside the repository: $FullPath"
            }

            # External plan and data inputs are accepted only as existing files
            # and are mounted read-only into the Conftest container.
            if (-not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
                throw "External Conftest input must be an existing file: $FullPath"
            }

            # Preserve the file extension so Conftest can select the
            # correct parser for JSON/YAML plan and data inputs.
            $InputExtension = [System.IO.Path]::GetExtension($FullPath)
            $ContainerPath = "/inputs/external-$ExternalMountIndex$InputExtension"

            $ExternalMounts += @(
                "--mount",
                "type=bind,source=$FullPath,target=$ContainerPath,readonly"
            )

            $DockerArguments[$Index] = $ContainerPath
            $ExternalMountIndex++
        }

        # Mount the repository and external input files.
        $Volume = "${Root}:/workspace"

        $DockerCommandArguments = @(
            "run",
            "--rm",
            "-v",
            $Volume
        ) + $ExternalMounts + @(
            "-w",
            "/workspace",
            $DockerImage
        ) + $DockerArguments

        $Output = @(
            & docker @DockerCommandArguments 2>&1
        )

        $ExitCode = $LASTEXITCODE
    }
    else {

        $Output = @(
            & conftest @Arguments 2>&1
        )

        $ExitCode = $LASTEXITCODE
    }

    return [PSCustomObject]@{
        Output   = @($Output)
        ExitCode = [int]$ExitCode
        Runtime  = $Runtime
    }
}


# =============================================================================
# Structured Violation Conversion
# =============================================================================

function ConvertTo-StructuredViolation {
    [CmdletBinding()]
    param(
        [object[]]$Failures = @(),

        [string]$SelectedOrganizationId = ""
    )

    $Violations = @()

    foreach ($Failure in $Failures) {

        if ($null -eq $Failure) {
            continue
        }

        $Metadata = $Failure.metadata

        $RawPolicyId = if (
            $Metadata -and $Metadata.policy_id
        ) {
            [string]$Metadata.policy_id
        }
        else {
            "UNKNOWN"
        }

        # Inspect original organization metadata.
        $HasOrgProp = $false
        $RawOrgValue = $null

        if ($null -ne $Metadata) {

            if (
                $Metadata -is [System.Management.Automation.PSCustomObject] -or
                $Metadata -is [System.Management.Automation.PSObject]
            ) {

                $Prop = $Metadata.PSObject.Properties["organization_id"]

                if ($null -ne $Prop) {
                    $HasOrgProp = $true
                    $RawOrgValue = $Prop.Value
                }

            }
            elseif ($Metadata -is [System.Collections.IDictionary]) {

                if ($Metadata.Contains("organization_id")) {
                    $HasOrgProp = $true
                    $RawOrgValue = $Metadata["organization_id"]
                }
            }
        }

        # Policy scope classification.
        $PolicyScope = "unknown"
        $AssignedOrgId = "unknown"

        if ($HasOrgProp) {

            if (
                $RawOrgValue -is [string] -and
                (-not [string]::IsNullOrWhiteSpace($RawOrgValue)) -and
                (-not [string]::IsNullOrWhiteSpace($SelectedOrganizationId)) -and
                ($RawOrgValue -ceq $SelectedOrganizationId)
            ) {

                $PolicyScope = "custom"
                $AssignedOrgId = $SelectedOrganizationId

            }
            else {

                $PolicyScope = "unknown"
                $AssignedOrgId = "unknown"
            }

        }
        else {

            if ($Script:KnownCorePolicyIds -contains $RawPolicyId) {

                $PolicyScope = "core"
                $AssignedOrgId = "core"

            }
            else {

                $PolicyScope = "unknown"
                $AssignedOrgId = "unknown"
            }
        }

        $Violations += [PSCustomObject]@{
            PolicyId       = $RawPolicyId

            Policy         = if (
                $Metadata -and $Metadata.policy
            ) {
                [string]$Metadata.policy
            }
            else {
                "Unknown Policy"
            }

            OrganizationId = $AssignedOrgId
            PolicyScope    = $PolicyScope

            Severity       = if (
                $Metadata -and $Metadata.severity
            ) {
                [string]$Metadata.severity
            }
            else {
                "UNSPECIFIED"
            }

            Resource       = if (
                $Metadata -and $Metadata.resource
            ) {
                [string]$Metadata.resource
            }
            else {
                "UNKNOWN"
            }

            Message        = [string]$Failure.msg

            Remediation    = if (
                $Metadata -and $Metadata.remediation
            ) {
                [string]$Metadata.remediation
            }
            else {
                "No remediation guidance provided."
            }
        }
    }

    return @($Violations)
}


# =============================================================================
# Policy Evaluation Report Generation
# =============================================================================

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

        [string]$Project = "Automated Policy Enforcement Framework",

        # Phase 1: Flexible Policy Selection parameters (optional, backward-compatible).
        [string]$ResolvedEvaluationMode = "",
        [string[]]$SelectedPredefinedIds = @(),
        [bool]$CustomPoliciesEnabled = $false
    )

    $AllViolations = @(
        foreach ($Result in $ScenarioResults) {
            if ($Result.Violations) {
                @($Result.Violations)
            }
        }
    )

    $CoreCount = @(
        $AllViolations |
        Where-Object { $_.PolicyScope -eq "core" }
    ).Count

    $CustomCount = @(
        $AllViolations |
        Where-Object { $_.PolicyScope -eq "custom" }
    ).Count

    $UnknownCount = @(
        $AllViolations |
        Where-Object { $_.PolicyScope -eq "unknown" }
    ).Count

    $TotalViolations = $AllViolations.Count

    # Preserve existing reporting compatibility.
    # Phase 1: Use ResolvedEvaluationMode if provided; otherwise fall back to legacy logic.
    $EvaluationMode = if (
        -not [string]::IsNullOrWhiteSpace($ResolvedEvaluationMode)
    ) {
        switch ($ResolvedEvaluationMode) {
            "CoreOnly"   { "core-only" }
            "Combined"   { "core+organization" }
            "CustomOnly" { "custom-only" }
            default      { $ResolvedEvaluationMode }
        }
    }
    elseif (
        [string]::IsNullOrWhiteSpace($SelectedOrganizationId)
    ) {
        "core-only"
    }
    else {
        "core+organization"
    }

    $ResolvedOverallStatus = if (
        -not [string]::IsNullOrWhiteSpace($OverallStatus)
    ) {

        $OverallStatus

    }
    else {

        $HasFail = @(
            $ScenarioResults |
            Where-Object {
                $_.Status -notin @("PASS", "SUCCESS")
            }
        ).Count -gt 0

        if ($HasFail) {
            "FAIL"
        }
        else {
            "PASS"
        }
    }

    $SummaryPassed = if ($PassedCount -ge 0) {
        $PassedCount
    }
    else {
        @(
            $ScenarioResults |
            Where-Object {
                $_.Status -in @("PASS", "SUCCESS")
            }
        ).Count
    }

    $SummaryFailed = if ($FailedCount -ge 0) {
        $FailedCount
    }
    else {
        @(
            $ScenarioResults |
            Where-Object {
                $_.Status -notin @("PASS", "SUCCESS")
            }
        ).Count
    }

    $SummaryCompliant = if ($CompliantCount -ge 0) {
        $CompliantCount
    }
    else {
        @(
            $ScenarioResults |
            Where-Object {
                $_.Category -eq "compliant"
            }
        ).Count
    }

    $SummaryNonCompliant = if ($NonCompliantCount -ge 0) {
        $NonCompliantCount
    }
    else {
        @(
            $ScenarioResults |
            Where-Object {
                $_.Category -eq "non-compliant"
            }
        ).Count
    }

    $Report = [ordered]@{

        schemaVersion  = "1.1"

        generatedAtUtc = (
            Get-Date
        ).ToUniversalTime().ToString("o")

        project        = $Project

        evaluationMode = $EvaluationMode

        organizationId = if (
            [string]::IsNullOrWhiteSpace($SelectedOrganizationId)
        ) {
            $null
        }
        else {
            $SelectedOrganizationId
        }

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

                high        = @(
                    $AllViolations |
                    Where-Object { $_.Severity -eq "HIGH" }
                ).Count

                medium      = @(
                    $AllViolations |
                    Where-Object { $_.Severity -eq "MEDIUM" }
                ).Count

                low         = @(
                    $AllViolations |
                    Where-Object { $_.Severity -eq "LOW" }
                ).Count

                unspecified = @(
                    $AllViolations |
                    Where-Object {
                        $_.Severity -notin @("HIGH", "MEDIUM", "LOW")
                    }
                ).Count
            }
        }

        scenarios      = @($ScenarioResults)
    }

    # Phase 1: Add activePolicySummary when flexible policy selection is active.
    # This is purely additive and does not modify any existing Schema 1.0/1.1 keys.
    if ($SelectedPredefinedIds.Count -gt 0 -or $CustomPoliciesEnabled) {
        $Report["selectedCorePolicies"] = @($SelectedPredefinedIds)
        $Report["selectedCustomPolicies"] = if ($CustomPoliciesEnabled) { $true } else { $false }
    }

    return $Report
}


# =============================================================================
# Report Export
# =============================================================================

function Export-PolicyEvaluationReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Report,

        [Parameter(Mandatory = $true)]
        [string]$ReportPath
    )

    $ReportDir = Split-Path -Parent $ReportPath

    if (
        -not [string]::IsNullOrWhiteSpace($ReportDir) -and
        -not (Test-Path -LiteralPath $ReportDir -PathType Container)
    ) {

        $null = New-Item `
            -ItemType Directory `
            -Path $ReportDir `
            -Force
    }

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    $ReportJson = $Report | ConvertTo-Json -Depth 20

    [System.IO.File]::WriteAllText(
        $ReportPath,
        $ReportJson,
        $Utf8NoBom
    )
}

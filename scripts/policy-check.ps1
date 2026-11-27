
# Secure IaC Single-Plan Policy Check Wrapper
# Supports CoreOnly, Combined, and CustomOnly evaluation modes.
# Phase 1: Flexible Policy Selection.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$PlanFile,

    [Alias("Organization")]
    [string]$OrganizationId = "",

    [string]$RegistryPath = "",

    [string]$ReportPath = "",

    [ValidateSet("CoreOnly", "Combined", "CustomOnly", "")]
    [string]$EvaluationMode = "",

    [string]$ConfigurationPath = ""
)

$OriginalErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = "Stop"

$ScriptDirectory = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $PSScriptRoot
}
else {
    Split-Path -Parent $MyInvocation.MyCommand.Definition
}

$RepoRoot = (Resolve-Path (Join-Path $ScriptDirectory "..")).Path
$PolicyDirectory = (Resolve-Path (Join-Path $RepoRoot "policies")).Path

. (Join-Path $ScriptDirectory "common-reporting.ps1")
. (Join-Path $ScriptDirectory "policy-selection.ps1")


# ---------------------------------------------------------------------------
# Organization selection and validation
# ---------------------------------------------------------------------------

function Resolve-OrganizationSelection {
    param(
        [string]$OrganizationId,
        [string]$RegistryPath,
        [string]$RepoRoot
    )

    if ([string]::IsNullOrWhiteSpace($OrganizationId)) {
        return $null
    }

    # Prevent unsafe identifiers and path traversal.
    if ($OrganizationId -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$') {
        throw "Invalid organization ID format: '$OrganizationId'."
    }

    if ([string]::IsNullOrWhiteSpace($RegistryPath)) {
        $RegistryPath = Join-Path $RepoRoot "custom-policies\organizations.json"
    }
    elseif (-not [System.IO.Path]::IsPathRooted($RegistryPath)) {
        $RegistryPath = Join-Path $RepoRoot $RegistryPath
    }

    if (-not (Test-Path -LiteralPath $RegistryPath -PathType Leaf)) {
        throw "Organization registry file not found: '$RegistryPath'"
    }

    $RegistryRaw = Get-Content -LiteralPath $RegistryPath -Raw -ErrorAction Stop

    try {
        $Registry = $RegistryRaw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Organization registry contains invalid JSON: $($_.Exception.Message)"
    }

    if ($null -eq $Registry.organizations) {
        throw "Organization registry is missing the required 'organizations' property."
    }

    $OrgProperty = $Registry.organizations.PSObject.Properties[$OrganizationId]

    if ($null -eq $OrgProperty -or $null -eq $OrgProperty.Value) {
        $Available = ($Registry.organizations.PSObject.Properties.Name | Sort-Object) -join ', '
        throw "Unknown organization ID: '$OrganizationId'. Available organizations: $Available"
    }

    $OrgConfig = $OrgProperty.Value

    if ($OrgConfig.enabled -ne $true) {
        throw "Organization '$OrganizationId' is disabled and cannot be evaluated."
    }

    if ([string]::IsNullOrWhiteSpace($OrgConfig.policy_directory)) {
        throw "Organization '$OrganizationId' is missing required property 'policy_directory'."
    }

    $OrgPolicyDir = if ([System.IO.Path]::IsPathRooted($OrgConfig.policy_directory)) {
        $OrgConfig.policy_directory
    }
    else {
        Join-Path $RepoRoot $OrgConfig.policy_directory
    }

    if (-not (Test-Path -LiteralPath $OrgPolicyDir -PathType Container)) {
        throw "Policy directory for organization '$OrganizationId' not found."
    }

    $ResolvedPolicyPath = (Resolve-Path -LiteralPath $OrgPolicyDir).Path
    $CustomPoliciesBase = (Resolve-Path -LiteralPath (
            Join-Path $RepoRoot "custom-policies\organizations"
        )).Path

    # Enforce that custom policies remain inside the authorized directory.
    $DirSeparator = [System.IO.Path]::DirectorySeparatorChar.ToString()

    $CanonicalBase = [System.IO.Path]::GetFullPath($CustomPoliciesBase)

    if (-not $CanonicalBase.EndsWith($DirSeparator)) {
        $CanonicalBase += $DirSeparator
    }

    $CanonicalCandidate = [System.IO.Path]::GetFullPath($ResolvedPolicyPath)

    $CanonicalCandidateWithSep = if ($CanonicalCandidate.EndsWith($DirSeparator)) {
        $CanonicalCandidate
    }
    else {
        $CanonicalCandidate + $DirSeparator
    }

    $PathComparison = if (
        [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
    ) {
        [System.StringComparison]::OrdinalIgnoreCase
    }
    else {
        [System.StringComparison]::Ordinal
    }

    if (-not $CanonicalCandidateWithSep.StartsWith($CanonicalBase, $PathComparison)) {
        throw "Security violation: Policy directory '$ResolvedPolicyPath' is outside the authorized custom-policies path '$CanonicalBase'."
    }

    return [PSCustomObject]@{
        OrganizationId   = if ($OrgConfig.organization_id) {
            [string]$OrgConfig.organization_id
        }
        else {
            $OrganizationId
        }

        OrganizationName = if ($OrgConfig.organization_name) {
            [string]$OrgConfig.organization_name
        }
        else {
            $OrganizationId
        }

        PolicyDirectory  = $ResolvedPolicyPath
        RegistryPath     = (Resolve-Path -LiteralPath $RegistryPath).Path
    }
}


# ---------------------------------------------------------------------------
# Validate Conftest JSON output
# ---------------------------------------------------------------------------



function Test-ConftestJsonStructure {
    param(
        [AllowNull()]
        [object]$ParsedOutput
    )

    # ConvertFrom-Json can return $null for an empty JSON array ([])
    # and can unwrap one-element arrays into a single object.
    if ($null -eq $ParsedOutput) {
        return [PSCustomObject]@{
            IsValid = $true
            Error   = ""
        }
    }

    $Results = @($ParsedOutput)

    foreach ($Result in $Results) {
        if (
            $null -eq $Result -or
            (
                $Result -isnot [System.Management.Automation.PSCustomObject] -and
                $Result -isnot [System.Collections.IDictionary]
            )
        ) {
            return [PSCustomObject]@{
                IsValid = $false
                Error   = "A Conftest result entry is not a JSON object."
            }
        }

        if ($Result -is [System.Collections.IDictionary]) {
            $HasFilename = $Result.Contains("filename")
            $HasFailures = $Result.Contains("failures")
            $HasExceptions = $Result.Contains("exceptions")

            $FilenameValue = $Result["filename"]
            $FailuresValue = $Result["failures"]
            $ExceptionsValue = $Result["exceptions"]
        }
        else {
            $Properties = $Result.PSObject.Properties

            $HasFilename = $null -ne $Properties["filename"]
            $HasFailures = $null -ne $Properties["failures"]
            $HasExceptions = $null -ne $Properties["exceptions"]

            $FilenameValue = $Result.filename
            $FailuresValue = $Result.failures
            $ExceptionsValue = $Result.exceptions
        }

        if (
            -not $HasFilename -or
            [string]::IsNullOrWhiteSpace([string]$FilenameValue)
        ) {
            return [PSCustomObject]@{
                IsValid = $false
                Error   = "A Conftest result entry is missing a valid filename."
            }
        }

        # Conftest omits the failures property when a result has no policy
        # violations. Treat that valid success response as zero failures.
        if (-not $HasFailures) {
            $FailuresValue = @()
        }

        # failures can be missing, null, an empty array, an array, or one unwrapped object.
        if ($null -ne $FailuresValue) {
            foreach ($Failure in @($FailuresValue)) {
                if (
                    $null -eq $Failure -or
                    (
                        $Failure -isnot [System.Management.Automation.PSCustomObject] -and
                        $Failure -isnot [System.Collections.IDictionary]
                    )
                ) {
                    return [PSCustomObject]@{
                        IsValid = $false
                        Error   = "A Conftest failure entry is not a JSON object."
                    }
                }

                $FailureMessage = if ($Failure -is [System.Collections.IDictionary]) {
                    $Failure["msg"]
                }
                else {
                    $Failure.msg
                }

                if (
                    $null -eq $FailureMessage -or
                    [string]::IsNullOrWhiteSpace([string]$FailureMessage)
                ) {
                    return [PSCustomObject]@{
                        IsValid = $false
                        Error   = "A Conftest failure entry is missing its message."
                    }
                }
            }
        }

        # exceptions may also be unwrapped when there is exactly one entry.
        if ($HasExceptions -and $null -ne $ExceptionsValue) {
            foreach ($Exception in @($ExceptionsValue)) {
                if ([string]::IsNullOrWhiteSpace([string]$Exception)) {
                    return [PSCustomObject]@{
                        IsValid = $false
                        Error   = "A Conftest exception entry is empty."
                    }
                }
            }
        }
    }

    return [PSCustomObject]@{
        IsValid = $true
        Error   = ""
    }
}

# ---------------------------------------------------------------------------
# Plan file validation
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $PlanFile -PathType Leaf)) {

    Write-Warning "Plan file not found: $PlanFile"

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {

        $SelectedOrgId = if ($OrganizationId) {
            [string]$OrganizationId
        }
        else {
            ""
        }

        $ScenarioResult = [PSCustomObject]@{
            Scenario         = if ($PlanFile) {
                Split-Path -Leaf $PlanFile
            }
            else {
                "unknown-plan"
            }

            Category         = "single-plan"
            Status           = "ERROR"
            PolicyEvaluation = "ERROR"
            ViolationCount   = 0
            Violations       = @()
            Detail           = "Plan file not found: $PlanFile"
        }

        $Report = New-PolicyEvaluationReport `
            -ScenarioResults @($ScenarioResult) `
            -SelectedOrganizationId $SelectedOrgId `
            -OverallStatus "ERROR"

        Export-PolicyEvaluationReport -Report $Report -ReportPath $ReportPath
    }

    $ErrorActionPreference = $OriginalErrorActionPreference
    exit 2
}


# ---------------------------------------------------------------------------
# Resolve selected organization
# ---------------------------------------------------------------------------

$OrgInfo = Resolve-OrganizationSelection `
    -OrganizationId $OrganizationId `
    -RegistryPath $RegistryPath `
    -RepoRoot $RepoRoot


# ---------------------------------------------------------------------------
# Resolve policy selection (Phase 1: Flexible Policy Selection)
# ---------------------------------------------------------------------------

$PolicySelection = Resolve-PolicySelection `
    -EvaluationMode $EvaluationMode `
    -OrganizationId $OrganizationId `
    -RepoRoot $RepoRoot `
    -RegistryPath $RegistryPath `
    -ConfigurationPath $ConfigurationPath `
    -OrgInfo $OrgInfo

$ResolvedEvaluationMode = $PolicySelection.EvaluationMode


# ---------------------------------------------------------------------------
# Display evaluation details
# ---------------------------------------------------------------------------

Write-Host "========================================="
Write-Host " Secure IaC Policy Enforcement"
Write-Host "========================================="
Write-Host "Plan        : $PlanFile"
Write-Host "Core Policy : $PolicyDirectory"

if ($OrgInfo) {
    Write-Host "Organization: $($OrgInfo.OrganizationId) ($($OrgInfo.OrganizationName))"
    Write-Host "Org Policy  : $($OrgInfo.PolicyDirectory)"
    Write-Host "Registry    : $($OrgInfo.RegistryPath)"
}
else {
    Write-Host "Organization: (Core policies only)"
}

Write-Host ""


# ---------------------------------------------------------------------------
# Construct Conftest arguments
# ---------------------------------------------------------------------------

$ConftestArgs = Build-ConftestArguments `
    -PlanFile $PlanFile `
    -ActivePolicyPaths $PolicySelection.ActivePolicyPaths `
    -OrgInfo $OrgInfo `
    -EvaluationMode $ResolvedEvaluationMode


# ---------------------------------------------------------------------------
# Core-only / no-report mode
# Preserve original direct stdout, stderr, and exit-code behavior.
# ---------------------------------------------------------------------------

if ([string]::IsNullOrWhiteSpace($ReportPath)) {

    try {
        $ErrorActionPreference = $OriginalErrorActionPreference

        $Invocation = Invoke-ProjectConftest `
            -RepoRoot $RepoRoot `
            -Arguments $ConftestArgs

        $Invocation.Output | ForEach-Object {
            Write-Output $_
        }

        $ExitCode = $Invocation.ExitCode
    }
    catch {
        Write-Error "Conftest invocation failed: $_"
        $ExitCode = 2
    }
    finally {
        $ErrorActionPreference = $OriginalErrorActionPreference
    }

    Write-Host ""

    if ($ExitCode -eq 0) {
        Write-Host "POLICY RESULT: PASS"
    }
    else {
        Write-Host "POLICY RESULT: FAIL"
    }

    exit $ExitCode
}


# ---------------------------------------------------------------------------
# Reporting mode
# Capture output, validate it, and create the structured report.
# ---------------------------------------------------------------------------

$Output = @()
$ExitCode = 2
$InvocationError = ""
$PreviousErrorActionPreference = $ErrorActionPreference

try {
    $ErrorActionPreference = "Continue"

    $Invocation = Invoke-ProjectConftest `
        -RepoRoot $RepoRoot `
        -Arguments $ConftestArgs

    $Output = @($Invocation.Output)
    $ExitCode = $Invocation.ExitCode
}
catch {
    $InvocationError = $_.ToString()
}
finally {
    $ErrorActionPreference = $PreviousErrorActionPreference
}

$OutputText = ($Output | Out-String).Trim()

# Keep captured Conftest output visible to the caller.
Write-Output $Output


# ---------------------------------------------------------------------------
# Initialize report result
# ---------------------------------------------------------------------------

$SelectedOrgId = if ($OrgInfo) {
    [string]$OrgInfo.OrganizationId
}
else {
    ""
}

$ScenarioViolations = @()
$PlanStatus = "ERROR"
$PolicyEvaluation = "ERROR"
$OverallStatus = "ERROR"
$Detail = ""
$FinalExitCode = 2


# ---------------------------------------------------------------------------
# Handle invocation and execution errors
# ---------------------------------------------------------------------------

if (-not [string]::IsNullOrWhiteSpace($InvocationError)) {

    $Detail = "Conftest invocation failed: $InvocationError"
}
elseif ($ExitCode -notin @(0, 1)) {

    $Detail = "Conftest execution failed (exit code $ExitCode): $OutputText"
}
elseif ([string]::IsNullOrWhiteSpace($OutputText)) {

    $Detail = "Conftest returned empty output (exit code $ExitCode)."
}
else {

    # Parse JSON.
    $ParsedConftest = $null
    $JsonParseFailed = $false

    try {
        $ParsedConftest = $OutputText | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        $JsonParseFailed = $true
        $Detail = "Conftest output could not be parsed as JSON: $($_.Exception.Message)"
    }

    if (-not $JsonParseFailed) {

        # Normalize the top-level result without losing the empty-array case.
        if ($null -eq $ParsedConftest) {
            $ConftestResults = @()
        }
        else {
            $ConftestResults = @($ParsedConftest)
        }

        $StructureCheck = Test-ConftestJsonStructure -ParsedOutput $ParsedConftest

        if (-not $StructureCheck.IsValid) {
            $Detail = "Invalid Conftest JSON structure: $($StructureCheck.Error)"
        }
        else {
            # Collect policy evaluation exceptions.
            $Exceptions = @(
                foreach ($Result in $ConftestResults) {

                    $ResultExceptions = if ($Result -is [System.Collections.IDictionary]) {
                        if ($Result.Contains("exceptions")) {
                            $Result["exceptions"]
                        }
                        else {
                            @()
                        }
                    }
                    else {
                        if ($null -ne $Result.PSObject.Properties["exceptions"]) {
                            $Result.exceptions
                        }
                        else {
                            @()
                        }
                    }

                    if ($null -ne $ResultExceptions) {
                        @(
                            $ResultExceptions | Where-Object {
                                $null -ne $_ -and
                                -not [string]::IsNullOrWhiteSpace([string]$_)
                            }
                        )
                    }
                }
            )

            if ($Exceptions.Count -gt 0) {

                $Detail = "Conftest policy evaluation exception(s): $($Exceptions -join '; ')"
            }
            else {

                # Collect policy failures.
                $Failures = @(
                    foreach ($Result in $ConftestResults) {
                        $ResultFailures = if ($Result -is [System.Collections.IDictionary]) {
                            $Result["failures"]
                        }
                        else {
                            $Result.failures
                        }

                        if ($null -ne $ResultFailures) {
                            foreach ($Failure in @($ResultFailures)) {
                                if ($null -ne $Failure) {
                                    $Failure
                                }
                            }
                        }
                    }
                )

                $ScenarioViolations = @(
                    ConvertTo-StructuredViolation `
                        -Failures $Failures `
                        -SelectedOrganizationId $SelectedOrgId
                )

                # Interpret Conftest exit codes.
                if ($ExitCode -eq 0 -and $Failures.Count -eq 0) {

                    $PlanStatus = "SUCCESS"
                    $PolicyEvaluation = "ALLOWED"
                    $OverallStatus = "PASS"
                    $FinalExitCode = 0
                }
                elseif ($ExitCode -eq 1 -and $Failures.Count -gt 0) {

                    $PlanStatus = "SUCCESS"
                    $PolicyEvaluation = "BLOCKED"
                    $OverallStatus = "FAIL"
                    $FinalExitCode = 1
                }
                else {

                    $Detail = "Unexpected Conftest state (exit code $ExitCode with $($Failures.Count) failure(s))."
                }
            }
        }
    }
}


# ---------------------------------------------------------------------------
# Generate structured report
# ---------------------------------------------------------------------------

$PlanName = Split-Path -Leaf $PlanFile

$ScenarioResult = [PSCustomObject]@{
    Scenario         = $PlanName
    Category         = "single-plan"
    Status           = $PlanStatus
    PolicyEvaluation = $PolicyEvaluation
    ViolationCount   = @($ScenarioViolations).Count
    Violations       = @($ScenarioViolations)
    Detail           = $Detail
}

$Report = New-PolicyEvaluationReport `
    -ScenarioResults @($ScenarioResult) `
    -SelectedOrganizationId $SelectedOrgId `
    -OverallStatus $OverallStatus `
    -ResolvedEvaluationMode $ResolvedEvaluationMode `
    -SelectedPredefinedIds $PolicySelection.SelectedPredefinedIds `
    -CustomPoliciesEnabled $PolicySelection.CustomPoliciesEnabled

Export-PolicyEvaluationReport -Report $Report -ReportPath $ReportPath


# ---------------------------------------------------------------------------
# Final result
# ---------------------------------------------------------------------------

Write-Host ""

if ($FinalExitCode -eq 0) {
    Write-Host "POLICY RESULT: PASS"
}
elseif ($FinalExitCode -eq 1) {
    Write-Host "POLICY RESULT: FAIL"
}
else {
    Write-Host "POLICY RESULT: ERROR"
}

$ErrorActionPreference = $OriginalErrorActionPreference

exit $FinalExitCode

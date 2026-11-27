
# =============================================================================
# Automated Policy Enforcement Framework
# Phase 1 — Flexible Policy Selection Engine
# =============================================================================
# Provides:
# 1. Policy catalogue loading and validation
# 2. Organization configuration loading and validation
# 3. Evaluation mode resolution (CoreOnly, Combined, CustomOnly)
# 4. Individual predefined policy selection
# 5. Conftest argument construction based on active policy set
# =============================================================================

$Script:ValidEvaluationModes = @("CoreOnly", "Combined", "CustomOnly")

$Script:ValidPredefinedPolicyIds = @(
    "SEC-001", "SEC-002", "SEC-003",
    "COMP-001", "COMP-002",
    "GOV-001"
)


# =============================================================================
# Policy Catalogue Loading
# =============================================================================

function Get-PolicyCatalogue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot
    )

    $CataloguePath = Join-Path $RepoRoot "policies\catalogue.json"

    if (-not (Test-Path -LiteralPath $CataloguePath -PathType Leaf)) {
        throw "Policy catalogue not found: '$CataloguePath'"
    }

    $Raw = Get-Content -LiteralPath $CataloguePath -Raw -ErrorAction Stop

    try {
        $Catalogue = $Raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Policy catalogue contains invalid JSON: $($_.Exception.Message)"
    }

    if ($null -eq $Catalogue.policies) {
        throw "Policy catalogue is missing the required 'policies' property."
    }

    return $Catalogue
}


# =============================================================================
# Organization Configuration Loading
# =============================================================================

function Get-OrganizationPolicyConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OrganizationId,

        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,

        [string]$ConfigurationPath = ""
    )

    if ([string]::IsNullOrWhiteSpace($ConfigurationPath)) {
        $ConfigurationPath = Join-Path $RepoRoot "custom-policies\configurations\$OrganizationId.json"
    }
    elseif (-not [System.IO.Path]::IsPathRooted($ConfigurationPath)) {
        $ConfigurationPath = Join-Path $RepoRoot $ConfigurationPath
    }

    if (-not (Test-Path -LiteralPath $ConfigurationPath -PathType Leaf)) {
        # Return $null to signal no configuration; caller decides default behavior.
        return $null
    }

    $Raw = Get-Content -LiteralPath $ConfigurationPath -Raw -ErrorAction Stop

    try {
        $Config = $Raw | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "Organization policy configuration contains invalid JSON at '$ConfigurationPath': $($_.Exception.Message)"
    }

    # Validate organization_id matches the requested organization.
    if (
        $null -ne $Config.organization_id -and
        -not [string]::IsNullOrWhiteSpace([string]$Config.organization_id) -and
        ([string]$Config.organization_id -ne $OrganizationId)
    ) {
        throw "Configuration file '$ConfigurationPath' belongs to organization '$($Config.organization_id)', not '$OrganizationId'."
    }

    return $Config
}


# =============================================================================
# Evaluation Mode Validation
# =============================================================================

function Resolve-EvaluationMode {
    [CmdletBinding()]
    param(
        [string]$EvaluationMode = "",
        [string]$OrganizationId = "",
        [object]$OrgConfig = $null
    )

    # If EvaluationMode is explicitly specified on CLI, validate and use it.
    if (-not [string]::IsNullOrWhiteSpace($EvaluationMode)) {

        if ($EvaluationMode -notin $Script:ValidEvaluationModes) {
            $Supported = ($Script:ValidEvaluationModes | Sort-Object) -join ", "
            throw "Unsupported evaluation mode: '$EvaluationMode'. Supported modes: $Supported"
        }

        # CustomOnly requires an organization.
        if ($EvaluationMode -eq "CustomOnly" -and [string]::IsNullOrWhiteSpace($OrganizationId)) {
            throw "CustomOnly evaluation mode requires a valid -OrganizationId parameter."
        }

        return $EvaluationMode
    }

    # If not specified on CLI but present in org config, use that.
    if (
        $null -ne $OrgConfig -and
        $null -ne $OrgConfig.evaluation_mode -and
        -not [string]::IsNullOrWhiteSpace([string]$OrgConfig.evaluation_mode)
    ) {
        $ConfigMode = [string]$OrgConfig.evaluation_mode

        if ($ConfigMode -notin $Script:ValidEvaluationModes) {
            $Supported = ($Script:ValidEvaluationModes | Sort-Object) -join ", "
            throw "Invalid evaluation mode in configuration: '$ConfigMode'. Supported modes: $Supported"
        }

        if ($ConfigMode -eq "CustomOnly" -and [string]::IsNullOrWhiteSpace($OrganizationId)) {
            throw "CustomOnly evaluation mode requires a valid -OrganizationId parameter."
        }

        return $ConfigMode
    }

    # Default: Preserve existing behavior.
    # - No organization => CoreOnly
    # - Organization specified => Combined
    if ([string]::IsNullOrWhiteSpace($OrganizationId)) {
        return "CoreOnly"
    }
    else {
        return "Combined"
    }
}


# =============================================================================
# Predefined Policy Selection Resolution
# =============================================================================

function Resolve-PredefinedPolicySelection {
    [CmdletBinding()]
    param(
        [object]$OrgConfig = $null,
        [string]$EvaluationMode = "CoreOnly",
        [string]$RepoRoot
    )

    # CustomOnly mode: no predefined policies.
    if ($EvaluationMode -eq "CustomOnly") {
        return @()
    }

    # Load catalogue.
    $Catalogue = Get-PolicyCatalogue -RepoRoot $RepoRoot
    $AllPolicyIds = @($Catalogue.policies.PSObject.Properties.Name | Sort-Object)

    # If no org config or no predefined_policies block, return all defaults.
    if (
        $null -eq $OrgConfig -or
        $null -eq $OrgConfig.predefined_policies -or
        $null -eq $OrgConfig.predefined_policies.enabled
    ) {
        return $AllPolicyIds
    }

    $EnabledList = @($OrgConfig.predefined_policies.enabled)

    # Validate each selected policy ID.
    foreach ($PolicyId in $EnabledList) {

        $IdStr = [string]$PolicyId

        if ([string]::IsNullOrWhiteSpace($IdStr)) {
            throw "Empty policy ID in predefined_policies.enabled list."
        }

        # Reject path-like or malformed IDs.
        if ($IdStr -notmatch '^[A-Z0-9]+(-[A-Z0-9]+)+$') {
            throw "Invalid predefined policy ID format: '$IdStr'. Expected format: SEC-001, COMP-001, GOV-001, etc."
        }

        if ($IdStr -notin $AllPolicyIds) {
            throw "Unknown predefined policy ID: '$IdStr'. Available policies: $($AllPolicyIds -join ', ')"
        }
    }

    if ($EnabledList.Count -eq 0) {
        throw "Empty predefined policy selection. At least one predefined policy must be enabled when evaluation mode is '$EvaluationMode'."
    }

    return @($EnabledList)
}


# =============================================================================
# Resolve Active Policy File Paths
# =============================================================================

function Resolve-ActivePolicyPaths {
    [CmdletBinding()]
    param(
        [string[]]$SelectedPredefinedPolicyIds = @(),
        [string]$RepoRoot,
        [string]$EvaluationMode = "CoreOnly",
        [object]$OrgInfo = $null,
        [object]$OrgConfig = $null
    )

    $ActivePaths = @()

    # Resolve predefined policy paths from catalogue.
    if ($SelectedPredefinedPolicyIds.Count -gt 0) {

        $Catalogue = Get-PolicyCatalogue -RepoRoot $RepoRoot

        foreach ($PolicyId in $SelectedPredefinedPolicyIds) {

            $PolicyEntry = $Catalogue.policies.PSObject.Properties[$PolicyId]

            if ($null -eq $PolicyEntry -or $null -eq $PolicyEntry.Value) {
                throw "Policy '$PolicyId' not found in catalogue."
            }

            $RelPath = [string]$PolicyEntry.Value.file_path

            if ([string]::IsNullOrWhiteSpace($RelPath)) {
                throw "Policy '$PolicyId' has no file_path in catalogue."
            }

            $FullPath = Join-Path $RepoRoot $RelPath

            if (-not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
                throw "Policy file for '$PolicyId' not found: '$FullPath'"
            }

            $ActivePaths += (Resolve-Path -LiteralPath $FullPath).Path
        }
    }

    # Resolve custom policy paths.
    if ($EvaluationMode -in @("Combined", "CustomOnly") -and $null -ne $OrgInfo) {

        # Custom policies enabled by default unless explicitly disabled.
        $CustomEnabled = $true

        if (
            $null -ne $OrgConfig -and
            $null -ne $OrgConfig.PSObject.Properties["custom_policies_enabled"]
        ) {
            $CustomEnabled = $OrgConfig.custom_policies_enabled -eq $true
        }

        if ($CustomEnabled) {
            $ActivePaths += $OrgInfo.PolicyDirectory
        }
    }

    return @($ActivePaths)
}


# =============================================================================
# Construct Conftest Arguments from Active Policies
# =============================================================================

function Build-ConftestArguments {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PlanFile,

        [Parameter(Mandatory = $true)]
        [string[]]$ActivePolicyPaths,

        [object]$OrgInfo = $null,
        [string]$EvaluationMode = "CoreOnly"
    )

    if ($ActivePolicyPaths.Count -eq 0) {
        throw "No active policies for evaluation. Cannot construct Conftest arguments."
    }

    $Args = @("test", $PlanFile)

    foreach ($PolicyPath in $ActivePolicyPaths) {
        $Args += @("--policy", $PolicyPath)
    }

    # Include organization registry data when custom policies are active.
    if (
        $EvaluationMode -in @("Combined", "CustomOnly") -and
        $null -ne $OrgInfo -and
        -not [string]::IsNullOrWhiteSpace($OrgInfo.RegistryPath)
    ) {
        $Args += @("--data", $OrgInfo.RegistryPath)
    }

    $Args += @("--output", "json")

    return @($Args)
}


# =============================================================================
# Save Organization Policy Configuration
# =============================================================================

function Save-OrganizationPolicyConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OrganizationId,

        [Parameter(Mandatory = $true)]
        [string]$EvaluationMode,

        [Parameter(Mandatory = $true)]
        [string[]]$EnabledPredefinedPolicies,

        [bool]$CustomPoliciesEnabled = $true,

        [string]$RepoRoot
    )

    # Validate organization ID format.
    if ($OrganizationId -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$') {
        throw "Invalid organization ID format: '$OrganizationId'."
    }

    if ($EvaluationMode -notin $Script:ValidEvaluationModes) {
        throw "Invalid evaluation mode: '$EvaluationMode'."
    }

    $ConfigDir = Join-Path $RepoRoot "custom-policies\configurations"

    if (-not (Test-Path -LiteralPath $ConfigDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $ConfigDir -Force
    }

    $ConfigPath = Join-Path $ConfigDir "$OrganizationId.json"

    $ConfigObject = [ordered]@{
        configVersion        = "1.0"
        organization_id      = $OrganizationId
        evaluation_mode      = $EvaluationMode
        predefined_policies  = [ordered]@{
            enabled = @($EnabledPredefinedPolicies)
        }
        custom_policies_enabled = $CustomPoliciesEnabled
    }

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $Json = $ConfigObject | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($ConfigPath, $Json, $Utf8NoBom)

    return $ConfigPath
}


# =============================================================================
# Full Policy Selection Resolution
# =============================================================================

function Resolve-PolicySelection {
    [CmdletBinding()]
    param(
        [string]$EvaluationMode = "",
        [string]$OrganizationId = "",
        [string]$RepoRoot,
        [string]$RegistryPath = "",
        [string]$ConfigurationPath = "",
        [object]$OrgInfo = $null
    )

    # Load org configuration if an organization is specified.
    $OrgConfig = $null

    if (-not [string]::IsNullOrWhiteSpace($OrganizationId)) {
        $OrgConfig = Get-OrganizationPolicyConfiguration `
            -OrganizationId $OrganizationId `
            -RepoRoot $RepoRoot `
            -ConfigurationPath $ConfigurationPath
    }

    # Resolve evaluation mode.
    $ResolvedMode = Resolve-EvaluationMode `
        -EvaluationMode $EvaluationMode `
        -OrganizationId $OrganizationId `
        -OrgConfig $OrgConfig

    # Resolve predefined policy selection.
    $SelectedPredefined = @(
        Resolve-PredefinedPolicySelection `
            -OrgConfig $OrgConfig `
            -EvaluationMode $ResolvedMode `
            -RepoRoot $RepoRoot
    )

    # Resolve active policy paths.
    $ActivePaths = @(
        Resolve-ActivePolicyPaths `
            -SelectedPredefinedPolicyIds $SelectedPredefined `
            -RepoRoot $RepoRoot `
            -EvaluationMode $ResolvedMode `
            -OrgInfo $OrgInfo `
            -OrgConfig $OrgConfig
    )

    # Safety: reject zero active policies.
    if ($ActivePaths.Count -eq 0) {
        throw "Policy selection error: No valid policies are active for evaluation. Execution halted."
    }

    return [PSCustomObject]@{
        EvaluationMode         = $ResolvedMode
        SelectedPredefinedIds  = @($SelectedPredefined)
        ActivePolicyPaths      = @($ActivePaths)
        OrgConfig              = $OrgConfig
        CustomPoliciesEnabled  = if (
            $ResolvedMode -in @("Combined", "CustomOnly") -and
            $null -ne $OrgInfo
        ) {
            $CustomEnabled = $true
            if (
                $null -ne $OrgConfig -and
                $null -ne $OrgConfig.PSObject.Properties["custom_policies_enabled"]
            ) {
                $CustomEnabled = $OrgConfig.custom_policies_enabled -eq $true
            }
            $CustomEnabled
        }
        else {
            $false
        }
    }
}

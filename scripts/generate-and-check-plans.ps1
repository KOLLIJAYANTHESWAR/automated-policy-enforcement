# Automated Policy Enforcement Framework
# Phase 2.4 - Isolated Terraform plan generation and Conftest policy evaluation.
# This script never runs terraform apply or terraform destroy.

[CmdletBinding()]
param(
    [string]$ScenariosRoot = "",
    [string]$PolicyDirectory = "",
    [string]$ProviderPluginDir = "",
    [string]$ReportPath = "",
    [switch]$KeepArtifacts
)

$ErrorActionPreference = "Stop"

$ScriptDirectory = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $PSScriptRoot
} else {
    Split-Path -Parent $MyInvocation.MyCommand.Definition
}
$RepoRoot = (Resolve-Path (Join-Path $ScriptDirectory "..")).Path

if ([string]::IsNullOrWhiteSpace($ScenariosRoot)) {
    $ScenariosRoot = Join-Path $RepoRoot "terraform\scenarios"
}
if ([string]::IsNullOrWhiteSpace($PolicyDirectory)) {
    $PolicyDirectory = Join-Path $RepoRoot "policies"
}
if (-not (Test-Path -LiteralPath $ScenariosRoot -PathType Container)) {
    throw "Scenario directory not found: $ScenariosRoot"
}
if (-not (Test-Path -LiteralPath $PolicyDirectory -PathType Container)) {
    throw "Policy directory not found: $PolicyDirectory"
}
$ScenariosRoot = (Resolve-Path $ScenariosRoot).Path
$PolicyDirectory = (Resolve-Path $PolicyDirectory).Path

# Configure the persistent structured report location.
if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $RepoRoot "reports\policy-evaluation-report.json"
}
elseif (-not [System.IO.Path]::IsPathRooted($ReportPath)) {
    $ReportPath = Join-Path $RepoRoot $ReportPath
}

$ReportDirectory = Split-Path -Parent $ReportPath

if (-not (Test-Path -LiteralPath $ReportDirectory -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $ReportDirectory -Force
}

$ReportPath = [System.IO.Path]::GetFullPath($ReportPath)

if (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
    throw "'terraform' executable was not found in PATH."
}
if (-not (Get-Command conftest -ErrorAction SilentlyContinue)) {
    throw "'conftest' executable was not found in PATH."
}

$ResolvedProviderPluginDir = $null
if (-not [string]::IsNullOrWhiteSpace($ProviderPluginDir)) {
    if (-not (Test-Path -LiteralPath $ProviderPluginDir -PathType Container)) {
        throw "ProviderPluginDir does not exist or is not a directory: $ProviderPluginDir"
    }
    $ResolvedProviderPluginDir = (Resolve-Path $ProviderPluginDir).Path
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Secure IaC Real Terraform Plan Generation & Policy Check   " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "Repository : $RepoRoot"
Write-Host "Scenarios  : $ScenariosRoot"
Write-Host "Policies   : $PolicyDirectory"
if ($ResolvedProviderPluginDir) {
    Write-Host "Plugin Dir : $ResolvedProviderPluginDir"
}
Write-Host ""

# Discover scenario folders.
$Scenarios = @()
foreach ($Category in @(
    @{ Name = "compliant"; Path = (Join-Path $ScenariosRoot "compliant"); IsCompliant = $true },
    @{ Name = "non-compliant"; Path = (Join-Path $ScenariosRoot "non-compliant"); IsCompliant = $false }
)) {
    if (Test-Path -LiteralPath $Category.Path -PathType Container) {
        foreach ($Directory in (Get-ChildItem -LiteralPath $Category.Path -Directory)) {
            if (Test-Path -LiteralPath (Join-Path $Directory.FullName "main.tf") -PathType Leaf) {
                $Scenarios += [PSCustomObject]@{
                    Name = $Directory.Name
                    Category = $Category.Name
                    Path = $Directory.FullName
                    IsCompliant = $Category.IsCompliant
                }
            }
        }
    }
}

$CompliantCount = @($Scenarios | Where-Object { $_.IsCompliant }).Count
$NonCompliantCount = @($Scenarios | Where-Object { -not $_.IsCompliant }).Count
Write-Host "Discovered $($Scenarios.Count) scenario(s) ($CompliantCount compliant, $NonCompliantCount non-compliant)." -ForegroundColor Yellow
Write-Host ""

if ($Scenarios.Count -eq 0) {
    throw "No Terraform scenarios containing main.tf were found."
}

# Preserve process environment values exactly, including originally unset values.
$EnvironmentNames = @(
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_DEFAULT_REGION",
    "AWS_EC2_METADATA_DISABLED",
    "TF_DATA_DIR"
)
$OriginalEnvironment = @{}
foreach ($Name in $EnvironmentNames) {
    $OriginalEnvironment[$Name] = [System.Environment]::GetEnvironmentVariable(
        $Name, [System.EnvironmentVariableTarget]::Process
    )
}

$PassedCount = 0
$FailedCount = 0
$Results = @()
$ScriptExitCode = 1
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

try {
    # Dummy local credentials only; no real credentials or deployment are used.
    [System.Environment]::SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "mock_access_key", "Process")
    [System.Environment]::SetEnvironmentVariable("AWS_SECRET_ACCESS_KEY", "mock_secret_key", "Process")
    [System.Environment]::SetEnvironmentVariable("AWS_DEFAULT_REGION", "ap-south-1", "Process")
    [System.Environment]::SetEnvironmentVariable("AWS_EC2_METADATA_DISABLED", "true", "Process")

    foreach ($Scenario in $Scenarios) {
        $ScenarioName = "$($Scenario.Category)/$($Scenario.Name)"
        Write-Host "------------------------------------------------------------" -ForegroundColor Gray
        Write-Host "Processing: $ScenarioName" -ForegroundColor White

        $ScenarioStatus = "PASS"
	$FailureReason = ""
	$PolicyEvaluationResult = "NOT_RUN"
	$ScenarioViolations = @()
	$TempDir = $null
        $OriginalLocation = Get-Location
        $PreviousTfDataDir = [System.Environment]::GetEnvironmentVariable("TF_DATA_DIR", "Process")

        try {
            # Run from a temporary copy: source .terraform and lock files remain untouched.
            $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) (
                "iac-plan-" + [System.Guid]::NewGuid().ToString("N")
            )
            $WorkspaceDir = Join-Path $TempDir "workspace"
            $TerraformDataDir = Join-Path $TempDir "terraform-data"
            $null = New-Item -ItemType Directory -Path $WorkspaceDir -Force
            $null = New-Item -ItemType Directory -Path $TerraformDataDir -Force

            Get-ChildItem -LiteralPath $Scenario.Path -Force |
                Where-Object {
                    $_.Name -ne ".terraform" -and
                    $_.Name -ne "tfplan" -and
                    $_.Name -ne "plan.json"
                } |
                ForEach-Object {
                    Copy-Item -LiteralPath $_.FullName -Destination $WorkspaceDir -Recurse -Force
                }

            if (-not (Test-Path -LiteralPath (Join-Path $WorkspaceDir "main.tf") -PathType Leaf)) {
                throw "Temporary scenario copy does not contain main.tf."
            }

            $PlanFile = Join-Path $TempDir "tfplan"
            $JsonPlanFile = Join-Path $TempDir "plan.json"
            [System.Environment]::SetEnvironmentVariable("TF_DATA_DIR", $TerraformDataDir, "Process")
            Set-Location -LiteralPath $WorkspaceDir

            # init runs in the copy. Any newly generated lock file is temporary.
            $InitArgs = @("init", "-backend=false", "-input=false", "-no-color")
            if ($ResolvedProviderPluginDir) {
                $InitArgs += "-plugin-dir=$ResolvedProviderPluginDir"
            }
            $InitOutput = & terraform @InitArgs 2>&1
            $InitExitCode = $LASTEXITCODE
            if ($InitExitCode -ne 0) {
                throw "terraform init failed (exit code $InitExitCode):`n$($InitOutput | Out-String)"
            }

            $ValidateOutput = & terraform validate -no-color 2>&1
            $ValidateExitCode = $LASTEXITCODE
            if ($ValidateExitCode -ne 0) {
                throw "terraform validate failed (exit code $ValidateExitCode):`n$($ValidateOutput | Out-String)"
            }

            # Plan only; this script never applies or destroys infrastructure.
            $PlanOutput = & terraform plan -input=false -refresh=false -no-color "-out=$PlanFile" 2>&1
            $PlanExitCode = $LASTEXITCODE
            if ($PlanExitCode -ne 0) {
                throw "terraform plan failed (exit code $PlanExitCode):`n$($PlanOutput | Out-String)"
            }

            $ShowOutput = & terraform show -json $PlanFile 2>&1
            $ShowExitCode = $LASTEXITCODE
            if ($ShowExitCode -ne 0) {
                throw "terraform show failed (exit code $ShowExitCode):`n$($ShowOutput | Out-String)"
            }
            $ShowOutputText = ($ShowOutput | Out-String).Trim()
            if ([string]::IsNullOrWhiteSpace($ShowOutputText)) {
                throw "terraform show returned an empty JSON plan."
            }
            try {
                $null = $ShowOutputText | ConvertFrom-Json -ErrorAction Stop
            } catch {
                throw "Exported Terraform plan is not valid JSON: $_"
            }
            [System.IO.File]::WriteAllText($JsonPlanFile, $ShowOutputText, $Utf8NoBom)

            $ConftestOutput = & conftest test $JsonPlanFile --policy $PolicyDirectory --output json 2>&1
            $ConftestExitCode = $LASTEXITCODE
            $ConftestText = ($ConftestOutput | Out-String).Trim()

            # Conftest 0 = no failures; 1 = policy failures. Other codes are tool errors.
            if ($ConftestExitCode -notin @(0, 1)) {
                throw "Conftest execution failed (exit code $ConftestExitCode):`n$ConftestText"
            }
            if ([string]::IsNullOrWhiteSpace($ConftestText)) {
                throw "Conftest returned no JSON output (exit code $ConftestExitCode)."
            }
            try {
                $ParsedConftest = $ConftestText | ConvertFrom-Json -ErrorAction Stop
            } catch {
                throw "Conftest returned invalid JSON (exit code $ConftestExitCode):`n$ConftestText"
            }

            $ConftestResults = @($ParsedConftest)
            $Exceptions = @(
                foreach ($Result in $ConftestResults) {
                    if ($null -ne $Result.exceptions) {
                        @($Result.exceptions | Where-Object {
                            $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_)
                        })
                    }
                }
            )
            if ($Exceptions.Count -gt 0) {
                throw "Conftest policy evaluation exception(s): $($Exceptions -join '; ')"
            }

            $Failures = @(
                foreach ($Result in $ConftestResults) {
                    if ($null -ne $Result.failures) {
                        @($Result.failures | Where-Object { $null -ne $_ })
                    }
                }
            )

            # Convert Conftest failures into structured resource-level violations.
            $ScenarioViolations = @(
                foreach ($Failure in $Failures) {
                    $Metadata = $Failure.metadata
                    [PSCustomObject]@{
                        PolicyId = if ($Metadata.policy_id) { [string]$Metadata.policy_id } else { "UNKNOWN" }
                        Policy = if ($Metadata.policy) { [string]$Metadata.policy } else { "Unknown Policy" }
                        Severity = if ($Metadata.severity) { [string]$Metadata.severity } else { "UNSPECIFIED" }
                        Resource = if ($Metadata.resource) { [string]$Metadata.resource } else { "UNKNOWN" }
                        Message = [string]$Failure.msg
                        Remediation = if ($Metadata.remediation) { [string]$Metadata.remediation } else { "No remediation guidance provided." }
                    }
                }
            )

            $PolicyEvaluationResult = if ($ConftestExitCode -eq 0 -and $Failures.Count -eq 0) {
                "ALLOWED"
            } elseif ($ConftestExitCode -eq 1 -and $Failures.Count -gt 0) {
                "BLOCKED"
            } else {
                "ERROR"
            }

            if ($Scenario.IsCompliant) {
                if ($ConftestExitCode -eq 0 -and $Failures.Count -eq 0) {
                    Write-Host "  -> Result: PASS (Compliant configuration accepted, 0 violations)." -ForegroundColor Green
                    $PassedCount++
                } else {
                    $ScenarioStatus = "FAIL"
                    $FailureReason = "Compliant scenario not cleanly accepted (exit code $ConftestExitCode, $($Failures.Count) violation(s))."
                    Write-Host "  -> Result: FAIL ($FailureReason)" -ForegroundColor Red
                    foreach ($Failure in $Failures) {
                        $PolicyId = if ($Failure.metadata.policy_id) { $Failure.metadata.policy_id } else { "UNKNOWN" }
                        Write-Host "     - [$PolicyId] $($Failure.msg)" -ForegroundColor DarkYellow
                    }
                    $FailedCount++
                }
            } else {
                # A policy block is expected only with exit code 1 and real failures.
                if ($ConftestExitCode -eq 1 -and $Failures.Count -gt 0) {
                    Write-Host "  -> Result: PASS (Non-compliant configuration correctly blocked: $($Failures.Count) violation(s))." -ForegroundColor Green
                    foreach ($Failure in $Failures) {
                        $PolicyId = if ($Failure.metadata.policy_id) { $Failure.metadata.policy_id } else { "UNKNOWN" }
                        Write-Host "     - [$PolicyId] $($Failure.msg)" -ForegroundColor DarkGray
                    }
                    $PassedCount++
                } else {
                    $ScenarioStatus = "FAIL"
                    $FailureReason = "Non-compliant scenario not blocked as expected (exit code $ConftestExitCode, $($Failures.Count) violation(s))."
                    Write-Host "  -> Result: FAIL ($FailureReason)" -ForegroundColor Red
                    $FailedCount++
                }
            }
        } catch {
            $ScenarioStatus = "ERROR"
            $PolicyEvaluationResult = "ERROR"
            $FailureReason = $_.ToString()
            Write-Host "  -> Tool Execution Error: $FailureReason" -ForegroundColor Red
            $FailedCount++
        } finally {
            # Restore per-scenario TF_DATA_DIR and current directory on every path.
            [System.Environment]::SetEnvironmentVariable("TF_DATA_DIR", $PreviousTfDataDir, "Process")
            Set-Location -LiteralPath $OriginalLocation

            if ($TempDir -and (Test-Path -LiteralPath $TempDir)) {
                if ($KeepArtifacts) {
                    Write-Host "  Artifacts retained at: $TempDir" -ForegroundColor Yellow
                } else {
                    Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }

        $Results += [PSCustomObject]@{
            Scenario = $ScenarioName
            Category = $Scenario.Category
            Status = $ScenarioStatus
            PolicyEvaluation = $PolicyEvaluationResult
            ViolationCount = @($ScenarioViolations).Count
            Violations = @($ScenarioViolations)
            Detail = $FailureReason
        }
    }

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " Plan Generation & Policy Enforcement Summary" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "Passed : $PassedCount" -ForegroundColor Green
    Write-Host "Failed : $FailedCount" -ForegroundColor $(if ($FailedCount -eq 0) { "Green" } else { "Red" })
    Write-Host "Total  : $($PassedCount + $FailedCount)"
    Write-Host ""

    if ($FailedCount -eq 0 -and $PassedCount -eq $Scenarios.Count) {
        Write-Host "OVERALL RESULT: ALL SCENARIOS PASSED" -ForegroundColor Green
        $ScriptExitCode = 0
    } else {
        Write-Host "OVERALL RESULT: SCENARIO VERIFICATION FAILED" -ForegroundColor Red
        $ScriptExitCode = 1
    }

    # Build and save the consolidated structured policy evaluation report.
    $AllViolations = @(
        foreach ($Result in $Results) { @($Result.Violations) }
    )

    $Report = [ordered]@{
        schemaVersion = "1.0"
        generatedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
        project = "Automated Policy Enforcement Framework"
        overallStatus = if ($ScriptExitCode -eq 0) { "PASS" } else { "FAIL" }
        summary = [ordered]@{
            totalScenarios = $Scenarios.Count
            passedScenarios = $PassedCount
            failedScenarios = $FailedCount
            compliantScenarios = $CompliantCount
            nonCompliantScenarios = $NonCompliantCount
            totalViolations = $AllViolations.Count
            severityCounts = [ordered]@{
                high = @($AllViolations | Where-Object { $_.Severity -eq "HIGH" }).Count
                medium = @($AllViolations | Where-Object { $_.Severity -eq "MEDIUM" }).Count
                low = @($AllViolations | Where-Object { $_.Severity -eq "LOW" }).Count
                unspecified = @($AllViolations | Where-Object { $_.Severity -eq "UNSPECIFIED" }).Count
            }
        }
        scenarios = @($Results)
    }

    $ReportJson = $Report | ConvertTo-Json -Depth 20
    [System.IO.File]::WriteAllText($ReportPath, $ReportJson, $Utf8NoBom)

    Write-Host ""
    Write-Host "Structured policy report generated:" -ForegroundColor Green
    Write-Host "  $ReportPath" -ForegroundColor Cyan
    Write-Host "Total violations recorded: $($AllViolations.Count)"
    Write-Host ""

    $Results |
        Select-Object Scenario, Category, Status, PolicyEvaluation, ViolationCount |
        Format-Table -AutoSize
} finally {
    # Restore all original process environment values, including unset values.
    foreach ($Name in $EnvironmentNames) {
        [System.Environment]::SetEnvironmentVariable(
            $Name,
            $OriginalEnvironment[$Name],
            [System.EnvironmentVariableTarget]::Process
        )
    }
}

exit $ScriptExitCode

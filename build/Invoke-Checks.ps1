#Requires -Version 7.4
#Requires -Modules @{ModuleName='Pester';ModuleVersion='5.6'}, PSScriptAnalyzer

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$settings = Join-Path $root 'PSScriptAnalyzerSettings.psd1'
$findings = @(
    foreach ($directory in 'src', 'build', 'tests') {
        Invoke-ScriptAnalyzer -Path (Join-Path $root $directory) -Recurse -Settings $settings
    }
)
if ($findings.Count) {
    $findings | Format-Table RuleName, Severity, ScriptName, Line, Message -Wrap
    throw "PSScriptAnalyzer reported $($findings.Count) finding(s)."
}
Write-Output 'PSScriptAnalyzer passed.'

$pwshPath = (Get-Process -Id $PID).Path
& $pwshPath -NoLogo -NoProfile -File (Join-Path $PSScriptRoot 'Test-CommandUsage.ps1') -Path (Join-Path $root 'src')
if ($LASTEXITCODE -ne 0) { throw 'Command usage check failed.' }

$configuration = New-PesterConfiguration
$configuration.Run.Path = Join-Path $root 'tests'
$configuration.Run.Exit = $true
$configuration.Output.Verbosity = 'Detailed'
$configuration.TestRegistry.Enabled = $false
Invoke-Pester -Configuration $configuration

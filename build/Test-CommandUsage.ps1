#Requires -Version 7.4
<#
.SYNOPSIS
    Checks that every command and named parameter used in PowerShell files exists.
    Parameter names must match a real name or alias exactly; abbreviations are rejected.
.DESCRIPTION
    Parses each .ps1/.psm1 file, collects command invocations, and resolves each one with
    Get-Command. Commands defined in the scanned files are checked against their own
    parameter blocks. Exits 1 when a command or parameter cannot be resolved.
.PARAMETER Path
    Folder to scan.
.PARAMETER Exclude
    Command names to skip (for example Pester keywords handled elsewhere).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [string[]]$Exclude = @()
)

$files = Get-ChildItem -Path $Path -Recurse -Include *.ps1, *.psm1 -File |
    Where-Object { $_.FullName -notmatch '[\\/](\.git|_tools)[\\/]' }

$local = @{}
$asts = foreach ($f in $files) {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
    foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
        $params = @()
        if ($fn.Body.ParamBlock) { $params = $fn.Body.ParamBlock.Parameters.Name.VariablePath.UserPath }
        elseif ($fn.Parameters) { $params = $fn.Parameters.Name.VariablePath.UserPath }
        $local[$fn.Name] = @($params) + @('Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'WhatIf', 'Confirm', 'ProgressAction')
    }
    [pscustomobject]@{ File = $f; Ast = $ast }
}

$problems = [System.Collections.Generic.List[string]]::new()
foreach ($item in $asts) {
    $cmds = $item.Ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($c in $cmds) {
        $name = $c.GetCommandName()
        if (-not $name -or $name -in $Exclude) { continue }
        $where = '{0}:{1}' -f $item.File.Name, $c.Extent.StartLineNumber
        $paramNames = $c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object ParameterName
        if ($local.ContainsKey($name)) {
            $known = $local[$name]
            foreach ($p in $paramNames) {
                if ($p -notin $known) { $problems.Add("$where  $name -$p (local function) not found") }
            }
            continue
        }
        $cmd = Get-Command -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $cmd) {
            if ($name -match '^[\w-]+$' -and $name -match '-') { $problems.Add("$where  command $name not found") }
            continue
        }
        if ($cmd.CommandType -eq 'Application') { continue }
        if ($cmd.CommandType -eq 'Alias') { $cmd = $cmd.ResolvedCommand }
        $all = @($cmd.Parameters.Keys) + @($cmd.Parameters.Values.Aliases)
        foreach ($p in $paramNames) {
            $match = @($all | Where-Object { $_ -eq $p })
            if ($match.Count -eq 0) { $problems.Add("$where  $name -$p not a parameter") }
        }
    }
}

if ($problems.Count) {
    $problems | Sort-Object -Unique | ForEach-Object { Write-Output $_ }
    exit 1
}
Write-Output "Command check passed: $($files.Count) files."

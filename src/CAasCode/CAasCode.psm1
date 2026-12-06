function Resolve-CAPlaceholder {
    param(
        [string]$Json,
        [System.Collections.IDictionary]$Config = @{},
        [string]$Source
    )

    if ($null -eq $Config) { $Config = @{} }
    $pattern = '\{\{\s*([^{}]+?)\s*\}\}'
    $resolved = [regex]::Replace($Json, $pattern, {
        param($Match)

        $name = $Match.Groups[1].Value
        if (-not $Config.Contains($name) -or $Config[$name] -isnot [string] -or
            [string]::IsNullOrWhiteSpace($Config[$name])) {
            throw "Missing a nonempty string value for $($Match.Value) in '$Source'."
        }
        $guid = [guid]::Empty
        if (-not [guid]::TryParseExact($Config[$name], 'D', [ref]$guid)) {
            throw "The value for $($Match.Value) in '$Source' must be a GUID in the form 00000000-0000-0000-0000-000000000000."
        }
        if ($guid -eq [guid]::Empty) {
            throw "The value for $($Match.Value) in '$Source' is the all-zero placeholder GUID. Replace it with a real object ID."
        }

        # The replacement goes inside a JSON string and may itself contain quotes or backslashes.
        $quoted = ConvertTo-Json -InputObject $Config[$name] -Compress
        $quoted.Substring(1, $quoted.Length - 2)
    })

    if ($resolved -match '\{\{[^{}]*\}\}') {
        throw "Unresolved placeholder $($Matches[0]) in '$Source'."
    }
    $resolved
}

function ConvertTo-CACanonicalValue {
    param(
        $Value,
        [string]$Path = '',
        [switch]$IgnoreEmpty
    )

    if ($null -eq $Value) { return $null }

    if ($Value -is [string]) {
        if ($IgnoreEmpty -and $Value.Length -eq 0) { return $null }
        return $Value
    }
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { return $Value.ToString('o') }
    if ($Value -is [guid] -or $Value -is [enum]) { return $Value.ToString() }
    if ($Value -is [ValueType]) { return $Value }

    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [System.Collections.IDictionary]) {
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            $entry = ConvertTo-CACanonicalValue -Value $item -Path $Path -IgnoreEmpty:$IgnoreEmpty
            if ($null -ne $entry) { $items.Add($entry) }
        }
        if ($IgnoreEmpty -and $items.Count -eq 0) { return $null }
        if ($items.Count -gt 0 -and -not ($items | Where-Object { $_ -isnot [string] })) {
            $strings = [string[]]$items.ToArray()
            [Array]::Sort($strings, [StringComparer]::Ordinal)
            return ,$strings
        }
        return ,$items.ToArray()
    }

    # The SDK exposes unset child objects even when their JSON representation omits them.
    if ($Value.PSObject.Methods['ToJsonString']) {
        $Value = ConvertFrom-Json -InputObject ($Value.ToJsonString()) -AsHashtable -NoEnumerate -ErrorAction Stop
    }

    $fields = @{}
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) { $fields[$key] = $Value[$key] }
    }
    else {
        # Also accept PowerShell objects from callers and mocks.
        foreach ($property in $Value.PSObject.Properties) {
            $key = $property.Name.Substring(0, 1).ToLowerInvariant() + $property.Name.Substring(1)
            if ($key -eq 'odataType') { $key = '@odata.type' }
            $fields[$key] = $property.Value
        }
    }
    if ($fields['additionalProperties'] -is [System.Collections.IDictionary]) {
        foreach ($key in $fields['additionalProperties'].Keys) {
            if ($null -eq $fields[$key]) { $fields[$key] = $fields['additionalProperties'][$key] }
        }
    }

    $keys = [string[]]@($fields.Keys)
    [Array]::Sort($keys, [StringComparer]::Ordinal)
    $map = [ordered]@{}
    foreach ($key in $keys) {
        if ($key -eq 'additionalProperties' -or ($key -match '@odata\.' -and $key -ne '@odata.type')) {
            continue
        }
        if (!$Path -and $key -in 'id', 'createdDateTime', 'modifiedDateTime', 'deletedDateTime', 'templateId', '@odata.type') {
            continue
        }
        # The expanded strength is a separate resource. The policy body carries its ID.
        if ($Path -eq 'grantControls.authenticationStrength' -and $key -ne 'id') { continue }

        $childPath = if ($Path) { "$Path.$key" } else { $key }
        $entry = ConvertTo-CACanonicalValue -Value $fields[$key] -Path $childPath -IgnoreEmpty:$IgnoreEmpty
        if ($null -ne $entry) { $map[$key] = $entry }
    }

    if ($IgnoreEmpty -and $map.Count -eq 0) { return $null }
    return $map
}

function ConvertTo-CAWorkloadPolicy {
    param([System.Collections.IDictionary]$Policy)

    # A workload policy has no user assignment. Graph may return an includeUsers: ["None"] stub.
    # Keep the emergency group in source JSON and omit the user stub in the workload request.
    $conditions = $Policy['conditions']
    if ($null -ne $conditions -and $null -ne $conditions['clientApplications']) {
        $users = ConvertTo-CACanonicalValue -Value $conditions['users'] -Path 'conditions.users' -IgnoreEmpty
        if ($null -ne $users -and @($users['includeUsers']).Count -eq 1 -and
            $users['includeUsers'][0] -eq 'None' -and
            -not ($users.Keys | Where-Object { $_ -notin 'includeUsers', 'excludeGroups' })) {
            $conditions.Remove('users')
        }
    }

    return $Policy
}

function Get-CAPropertyDifference {
    param($Desired, $Actual, [string]$Path = '')

    if ($Desired -is [System.Collections.IDictionary] -and $Actual -is [System.Collections.IDictionary]) {
        $keys = @($Desired.Keys) + @($Actual.Keys) | Sort-Object -Unique -CaseSensitive
        foreach ($key in $keys) {
            $childPath = if ($Path) { "$Path.$key" } else { $key }
            Get-CAPropertyDifference -Desired $Desired[$key] -Actual $Actual[$key] -Path $childPath
        }
        return
    }

    if ($Desired -is [array] -and $Actual -is [array] -and $Desired.Count -eq $Actual.Count) {
        for ($index = 0; $index -lt $Desired.Count; $index++) {
            Get-CAPropertyDifference -Desired $Desired[$index] -Actual $Actual[$index] -Path "$Path[$index]"
        }
        return
    }

    if ((ConvertTo-Json -InputObject $Desired -Compress -Depth 100) -cne
        (ConvertTo-Json -InputObject $Actual -Compress -Depth 100)) {
        $Path
    }
}

function Compare-CAValue {
    param($Desired, $Actual)

    $left = ConvertTo-CACanonicalValue -Value $Desired -IgnoreEmpty
    $right = ConvertTo-CACanonicalValue -Value $Actual -IgnoreEmpty
    Get-CAPropertyDifference -Desired $left -Actual $right
}

function Assert-CAPolicyBody {
    param($Policy, [string]$Source)

    if ($Policy -isnot [System.Collections.IDictionary]) {
        throw "Expected a JSON policy object in '$Source'."
    }
    if ($Policy['displayName'] -isnot [string] -or [string]::IsNullOrWhiteSpace($Policy['displayName'])) {
        throw "Missing or invalid displayName in '$Source'."
    }
    if ($Policy['state'] -isnot [string] -or
        $Policy['state'] -cnotin 'enabled', 'disabled', 'enabledForReportingButNotEnforced') {
        throw "Missing or invalid state in '$Source'."
    }
    if ($Policy['conditions'] -isnot [System.Collections.IDictionary] -or $Policy['conditions'].Count -eq 0) {
        throw "Missing or invalid conditions in '$Source'."
    }
    foreach ($key in 'grantControls', 'sessionControls') {
        if ($null -ne $Policy[$key] -and $Policy[$key] -isnot [System.Collections.IDictionary]) {
            throw "Expected an object or null for '$key' in '$Source'."
        }
    }
    if ($Policy['grantControls'].Count -eq 0 -and $Policy['sessionControls'].Count -eq 0) {
        throw "Expected grantControls or sessionControls in '$Source'."
    }
}

function Get-CAPolicyPlan {
    param([System.Collections.IDictionary[]]$Baseline)

    $desiredByName = @{}
    foreach ($policy in $Baseline) {
        Assert-CAPolicyBody -Policy $policy -Source 'baseline'
        $name = $policy['displayName']
        if ($desiredByName.ContainsKey($name)) { throw "Duplicate baseline displayName '$name'." }
        $desiredByName[$name] = ConvertTo-CAWorkloadPolicy -Policy (ConvertTo-CACanonicalValue -Value $policy)
    }

    $tenantByName = @{}
    foreach ($policy in (Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop)) {
        $name = $policy.DisplayName
        if ($tenantByName.ContainsKey($name)) { throw "Duplicate tenant displayName '$name'." }
        $tenantByName[$name] = @{
            Id = $policy.Id
            Body = ConvertTo-CAWorkloadPolicy -Policy (ConvertTo-CACanonicalValue -Value $policy)
        }
    }

    $names = @($desiredByName.Keys) + @($tenantByName.Keys) | Sort-Object -Unique
    foreach ($name in $names) {
        $desired = $desiredByName[$name]
        $tenant = $tenantByName[$name]
        $differences = @()
        $action = if ($null -eq $desired) { 'TenantOnly' }
        elseif ($null -eq $tenant) { 'Create' }
        else {
            $differences = @(Compare-CAValue -Desired $desired -Actual $tenant.Body)
            if ($differences.Count) { 'Update' } else { 'NoChange' }
        }

        [pscustomobject]@{
            DisplayName = $name
            Action = $action
            DifferingPaths = [string[]]$differences
            Desired = $desired
            Tenant = $tenant
        }
    }
}

function Get-CAPolicyPatch {
    param(
        [System.Collections.IDictionary]$Desired,
        [System.Collections.IDictionary]$Actual,
        [string]$Path = ''
    )

    $patch = @{}
    $keys = @($Desired.Keys) + @($Actual.Keys) | Sort-Object -Unique
    foreach ($key in $keys) {
        $childPath = if ($Path) { "$Path.$key" } else { $key }
        $left = ConvertTo-CACanonicalValue -Value $Desired[$key] -Path $childPath -IgnoreEmpty
        $right = ConvertTo-CACanonicalValue -Value $Actual[$key] -Path $childPath -IgnoreEmpty
        if (@(Get-CAPropertyDifference -Desired $left -Actual $right -Path $childPath).Count -eq 0) { continue }

        if ($Desired[$key] -is [System.Collections.IDictionary] -and
            $Actual[$key] -is [System.Collections.IDictionary]) {
            $patch[$key] = Get-CAPolicyPatch -Desired $Desired[$key] -Actual $Actual[$key] -Path $childPath
        }
        elseif ($null -eq $Desired[$key] -and $Actual[$key] -is [array]) {
            $patch[$key] = @()
        }
        else {
            $patch[$key] = $Desired[$key]
        }
    }
    return $patch
}

function Connect-CABaseline {
    <#
    .SYNOPSIS
        Opens a delegated Microsoft Graph connection for Conditional Access.
    .PARAMETER ReadOnly
        Requests Policy.Read.All for export, compare, and drift checks.
    .PARAMETER TenantId
        Identifies the tenant to connect to.
    #>
    [CmdletBinding()]
    param(
        [switch]$ReadOnly,
        [string]$TenantId
    )

    $scopes = @('Policy.Read.All')
    if (!$ReadOnly) { $scopes += 'Policy.ReadWrite.ConditionalAccess' }

    $connection = @{ Scopes = $scopes; ContextScope = 'Process'; NoWelcome = $true; ErrorAction = 'Stop' }
    if ($TenantId) { $connection.TenantId = $TenantId }
    Connect-MgGraph @connection
}

function Export-CAPolicy {
    <#
    .SYNOPSIS
        Exports all tenant Conditional Access policies as editable JSON files.
    .PARAMETER Path
        Directory to write the snapshot to.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Path)

    $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    foreach ($policy in (Get-MgIdentityConditionalAccessPolicy -All -ErrorAction Stop)) {
        $body = ConvertTo-CACanonicalValue -Value $policy
        $name = $body['displayName'] -replace '[^a-zA-Z0-9_-]', '_'
        $name = $name.Substring(0, [Math]::Min($name.Length, 100))
        $id = $policy.Id
        if ($id -notmatch '^[a-zA-Z0-9-]+$') { throw "Invalid policy ID '$id' on '$($body['displayName'])'." }
        $file = Join-Path $destination "policy-$name-$id.json"

        if ($PSCmdlet.ShouldProcess($file, 'Export Conditional Access policy')) {
            $null = [System.IO.Directory]::CreateDirectory($destination)
            $json = ConvertTo-Json -InputObject $body -Depth 100
            Set-Content -LiteralPath $file -Value $json -Encoding utf8 -ErrorAction Stop
            Get-Item -LiteralPath $file -ErrorAction Stop
        }
    }
}

function Import-CABaseline {
    <#
    .SYNOPSIS
        Loads and validates Conditional Access policy JSON with tenant values substituted.
    .PARAMETER Path
        A JSON file or a directory of JSON policy files.
    .PARAMETER ConfigPath
        A JSON object mapping placeholder names to string values.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$ConfigPath
    )

    $config = @{}
    if ($ConfigPath) {
        $config = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop |
            ConvertFrom-Json -AsHashtable -NoEnumerate -ErrorAction Stop
        if ($config -isnot [System.Collections.IDictionary]) { throw "Expected a JSON object in '$ConfigPath'." }
    }

    $source = Get-Item -LiteralPath $Path -ErrorAction Stop
    $files = if ($source.PSIsContainer) {
        Get-ChildItem -LiteralPath $source.FullName -Filter '*.json' -File | Sort-Object Name
    }
    elseif ($source.Extension -ieq '.json') { $source }
    if (!$files) { throw "No policy JSON files found at '$Path'." }

    $policies = [System.Collections.Generic.List[System.Collections.IDictionary]]::new()
    $names = @{}
    foreach ($file in $files) {
        $json = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
        $resolved = Resolve-CAPlaceholder -Json $json -Config $config -Source $file.FullName
        try {
            $policy = ConvertFrom-Json -InputObject $resolved -AsHashtable -NoEnumerate -ErrorAction Stop
        }
        catch {
            throw "Invalid policy JSON in '$($file.FullName)'. $($_.Exception.Message)"
        }
        if ((ConvertTo-Json -InputObject $policy -Compress -Depth 100) -match '\{\{[^{}]*\}\}') {
            throw "Unresolved placeholder $($Matches[0]) in '$($file.FullName)'."
        }
        Assert-CAPolicyBody -Policy $policy -Source $file.FullName
        $name = $policy['displayName']
        if ($names.ContainsKey($name)) { throw "Duplicate baseline displayName '$name' in '$($file.FullName)'." }
        $names[$name] = $true
        $policies.Add($policy)
    }
    $policies.ToArray()
}

function Compare-CAPolicy {
    <#
    .SYNOPSIS
        Compares desired policies to tenant policies by display name.
    .PARAMETER Baseline
        The desired policies returned by Import-CABaseline.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Collections.IDictionary[]]$Baseline)

    Get-CAPolicyPlan -Baseline $Baseline | Select-Object DisplayName, Action, DifferingPaths
}

function Publish-CABaseline {
    <#
    .SYNOPSIS
        Creates or updates tenant Conditional Access policies with ShouldProcess support.
    .PARAMETER Baseline
        The policies to publish, returned by Import-CABaseline.
    .PARAMETER AllowEnable
        Permits a create or update to write the enabled state.
    .PARAMETER AllowDowngrade
        Permits an update that moves an enforced tenant policy to report-only or disabled.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary[]]$Baseline,
        [switch]$AllowEnable,
        [switch]$AllowDowngrade
    )

    $changes = @(Get-CAPolicyPlan -Baseline $Baseline | Where-Object { $_.Action -in 'Create', 'Update' })
    foreach ($change in $changes) {
        if ($change.Action -eq 'Create' -and !$AllowEnable) {
            $change.Desired['state'] = 'enabledForReportingButNotEnforced'
        }
        if ($change.Desired['state'] -eq 'enabled' -and !$AllowEnable) {
            throw "Publishing '$($change.DisplayName)' in the enabled state requires -AllowEnable."
        }
        if ($change.Action -eq 'Update' -and $change.Tenant.Body['state'] -eq 'enabled' -and
            $change.Desired['state'] -ne 'enabled' -and !$AllowDowngrade) {
            throw "Policy '$($change.DisplayName)' is enforced in the tenant. Set its baseline state to 'enabled' or pass -AllowDowngrade."
        }
        if ($change.Action -eq 'Update' -and [string]::IsNullOrWhiteSpace($change.Tenant.Id)) {
            throw "Missing tenant ID for policy '$($change.DisplayName)'."
        }
    }

    foreach ($change in $changes) {
        if ($PSCmdlet.ShouldProcess($change.DisplayName, "$($change.Action) policy with state '$($change.Desired['state'])'")) {
            if ($change.Action -eq 'Create') {
                New-MgIdentityConditionalAccessPolicy -BodyParameter $change.Desired -Confirm:$false -ErrorAction Stop | Out-Null
            }
            else {
                $patch = Get-CAPolicyPatch -Desired $change.Desired -Actual $change.Tenant.Body
                # Invoke-MgGraphRequest sends the JSON as written, so explicit nulls that clear a
                # setting reach Graph. The typed Update cmdlet drops them.
                $patchJson = ConvertTo-Json -InputObject $patch -Compress -Depth 100
                $uri = 'v1.0/identity/conditionalAccess/policies/{0}' -f $change.Tenant.Id
                Invoke-MgGraphRequest -Method PATCH -Uri $uri -Body $patchJson -ContentType 'application/json' -ErrorAction Stop | Out-Null
            }
            $change | Select-Object DisplayName, Action, DifferingPaths
        }
    }
}

function Test-CADrift {
    <#
    .SYNOPSIS
        Reports differences between desired and tenant Conditional Access policies.
    .PARAMETER Baseline
        The desired policies returned by Import-CABaseline.
    .PARAMETER FailOnDrift
        Raises a terminating error if the comparison contains any differences.
    .PARAMETER IgnoreTenantOnly
        Leaves policies that exist only in the tenant out of the drift result and the failure count.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary[]]$Baseline,
        [switch]$FailOnDrift,
        [switch]$IgnoreTenantOnly
    )

    $ignored = @('NoChange')
    if ($IgnoreTenantOnly) { $ignored += 'TenantOnly' }
    $drift = @(Compare-CAPolicy -Baseline $Baseline | Where-Object { $_.Action -notin $ignored })
    foreach ($difference in $drift) { $difference }
    if ($FailOnDrift -and $drift.Count) {
        throw "Conditional Access drift detected for $($drift.Count) policies."
    }
}

Export-ModuleMember -Function Connect-CABaseline, Export-CAPolicy, Import-CABaseline, Compare-CAPolicy, Publish-CABaseline, Test-CADrift

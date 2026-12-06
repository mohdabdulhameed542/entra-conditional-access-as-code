#Requires -Version 7.2
#Requires -Modules @{ModuleName='Pester';ModuleVersion='5.0'}

BeforeDiscovery {
    $script:policyFiles = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '../policies') -Filter '*.json' -File |
        ForEach-Object { @{ PolicyPath = $_.FullName; FileName = $_.BaseName } }
}

BeforeAll {
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    Import-Module Microsoft.Graph.Identity.SignIns -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot '../src/CAasCode/CAasCode.psd1') -Force -ErrorAction Stop

    $script:baselinePath = Join-Path $PSScriptRoot '../policies'
    $script:configPath = Join-Path $PSScriptRoot '../config/tenant.example.json'
    $script:reportOnly = 'enabledForReportingButNotEnforced'
    $script:emergencyGroup = '00000000-0000-0000-0000-000000000000'
}

Describe 'Baseline policies' {
    It '<FileName> has the required keys and ships in report-only mode' -ForEach $script:policyFiles {
        $policy = Get-Content -LiteralPath $PolicyPath -Raw | ConvertFrom-Json -AsHashtable
        foreach ($key in 'displayName', 'state', 'conditions', 'grantControls', 'sessionControls') {
            $policy.Contains($key) | Should -BeTrue
        }
        $policy.displayName | Should -BeExactly $FileName
        $policy.state | Should -BeExactly $script:reportOnly
        $policy.conditions.users.excludeGroups | Should -Contain '{{BreakGlassGroupId}}'
    }

    It 'loads all policies and resolves both tenant placeholders' {
        $loaded = @(Import-CABaseline -Path $script:baselinePath -ConfigPath $script:configPath)
        $loaded.Count | Should -Be 12
        $workload = $loaded | Where-Object { $_.displayName -like 'CA011-*' }
        $workload.conditions.locations.excludeLocations | Should -Contain $script:emergencyGroup
        foreach ($policy in $loaded) {
            $policy.conditions.users.excludeGroups | Should -Contain $script:emergencyGroup
        }
        ConvertTo-Json -InputObject $loaded -Depth 20 | Should -Not -Match '\{\{'
    }

    It 'reports a missing placeholder value' {
        { Import-CABaseline -Path $script:baselinePath } | Should -Throw '*{{BreakGlassGroupId}}*'
    }

    It 'rejects placeholders introduced by a config value' {
        $config = Join-Path $TestDrive 'unresolved.json'
        '{"BreakGlassGroupId":"{{AnotherGroup}}"}' | Set-Content -LiteralPath $config
        { Import-CABaseline -Path $script:baselinePath -ConfigPath $config } | Should -Throw '*{{AnotherGroup}}*'
    }

    It 'rejects an invalid state' {
        $file = Join-Path $TestDrive 'invalid.json'
        '{"displayName":"Test","state":"reportOnly","conditions":{"users":{}},"grantControls":{"operator":"OR"}}' |
            Set-Content -LiteralPath $file
        { Import-CABaseline -Path $file } | Should -Throw '*invalid state*'
    }

    It 'escapes config values when substituting JSON strings' {
        InModuleScope CAasCode {
            $value = 'C:\folder\"quoted"'
            $body = Resolve-CAPlaceholder -Json '{"test":"{{Value}}"}' -Config @{ Value = $value } -Source 'test'
            ($body | ConvertFrom-Json).test | Should -BeExactly $value
        }
    }
}

Describe 'Policy normalization and deep diff' {
    It 'ignores string array order, empty containers, null fields, and Graph metadata' {
        InModuleScope CAasCode {
            $desired = @{ conditions = @{ users = @{ includeUsers = @('A', 'B') }; empty = @{ x = '' } } }
            $actual = [pscustomobject]@{
                Id = 'ignored'
                Conditions = [pscustomobject]@{ Users = @{ includeUsers = @('B', 'A'); excludeGroups = @() }; empty = $null }
            }
            @(Compare-CAValue -Desired $desired -Actual $actual).Count | Should -Be 0
        }
    }

    It 'compares booleans, reports nested paths, and preserves order in object arrays' {
        InModuleScope CAasCode {
            $desired = @{ a = @{ enabled = $false; rules = @(@{ name = 'A' }, @{ name = 'B' }) } }
            $actual = @{ a = @{ enabled = $true; rules = @(@{ name = 'B' }, @{ name = 'A' }) } }
            (Compare-CAValue -Desired $desired -Actual $actual) -join ',' |
                Should -BeExactly 'a.enabled,a.rules[0].name,a.rules[1].name'
        }
    }

    It 'retains the strength ID and drops data from the expanded resource' {
        InModuleScope CAasCode {
            $desired = @{ grantControls = @{ authenticationStrength = @{ id = 'strength-id' } } }
            $actual = @{ grantControls = @{ authenticationStrength = @{ id = 'strength-id'; displayName = 'Strength' } } }
            @(Compare-CAValue -Desired $desired -Actual $actual).Count | Should -Be 0
        }
    }

    It 'generates changes to strength IDs and clears removed values' {
        InModuleScope CAasCode {
            $desired = @{ conditions = @{ users = @{ includeUsers = @('All') } }
                grantControls = @{ authenticationStrength = @{ id = 'new' } } }
            $actual = @{ conditions = @{ users = @{ includeUsers = @('All'); excludeGroups = @('old') } }
                grantControls = @{ authenticationStrength = @{ id = 'old' } }; sessionControls = @{ x = $true } }
            $patch = Get-CAPolicyPatch -Desired $desired -Actual $actual
            $patch.grantControls.authenticationStrength.id | Should -BeExactly 'new'
            $patch.conditions.users.excludeGroups.Count | Should -Be 0
            $patch.ContainsKey('sessionControls') | Should -BeTrue
            $patch.sessionControls | Should -BeNullOrEmpty
        }
    }
}

Describe 'Connect-CABaseline' {
    BeforeEach { Mock Connect-MgGraph -ModuleName CAasCode {} }

    It 'requests only the read scope in delegated read-only mode' {
        Connect-CABaseline -ReadOnly -TenantId 'tenant'
        Should -Invoke Connect-MgGraph -ModuleName CAasCode -Times 1 -Exactly -ParameterFilter {
            $Scopes.Count -eq 1 -and $Scopes[0] -eq 'Policy.Read.All' -and $TenantId -eq 'tenant'
        }
    }

    It 'requests the two delegated write-operation scopes' {
        Connect-CABaseline
        Should -Invoke Connect-MgGraph -ModuleName CAasCode -Times 1 -Exactly -ParameterFilter {
            $Scopes.Count -eq 2 -and $Scopes -contains 'Policy.Read.All' -and
            $Scopes -contains 'Policy.ReadWrite.ConditionalAccess'
        }
    }
}

Describe 'Tenant export and comparison' {
    BeforeEach {
        $script:desired = @{
            displayName = 'Require MFA'
            state = $script:reportOnly
            conditions = @{ users = @{ includeUsers = @('A', 'B') } }
            grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
        }
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            [Microsoft.Graph.PowerShell.Models.MicrosoftGraphConditionalAccessPolicy]@{
                Id = 'policy-1'
                DisplayName = 'Require MFA'
                CreatedDateTime = [datetimeoffset]'2026-01-01T00:00:00Z'
                ModifiedDateTime = [datetimeoffset]'2026-01-02T00:00:00Z'
                TemplateId = 'template'
                State = 'enabledForReportingButNotEnforced'
                Conditions = @{ Users = @{ IncludeUsers = @('B', 'A'); ExcludeGroups = @() } }
                GrantControls = @{ Operator = 'OR'; BuiltInControls = @('mfa') }
            }
        }
    }

    It 'exports stable JSON from Graph SDK models and drops read-only properties and nulls' {
        $file = Export-CAPolicy -Path (Join-Path $TestDrive 'export')
        $json = Get-Content -LiteralPath $file.FullName -Raw
        $body = $json | ConvertFrom-Json -AsHashtable
        @($body.Keys) -join ',' | Should -BeExactly 'conditions,displayName,grantControls,state'
        @($body.conditions.users.includeUsers) -join ',' | Should -BeExactly 'A,B'
        $body.conditions.users.excludeGroups.Count | Should -Be 0
        Compare-CAPolicy -Baseline (Import-CABaseline -Path $file.FullName) |
            Select-Object -ExpandProperty Action | Should -BeExactly 'NoChange'
    }

    It 'ignores equivalent normalized values when comparing against the tenant' {
        $comparison = Compare-CAPolicy -Baseline $script:desired
        $comparison.Action | Should -BeExactly 'NoChange'
        $comparison.DifferingPaths.Count | Should -Be 0
        Should -Invoke Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode -Times 1 -Exactly -ParameterFilter { $All }
    }

    It 'returns update, create, and tenant-only actions and their differing paths' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{ displayName = 'Require MFA'; id = 'policy-1'; state = 'disabled'
                conditions = @{ users = @{ includeUsers = @('B', 'A') } }
                grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }
            @{ displayName = 'Tenant policy'; id = 'policy-2' }
        }
        $new = $script:desired.Clone()
        $new.displayName = 'New baseline policy'
        $plan = @(Compare-CAPolicy -Baseline @($script:desired, $new))
        $plan.Count | Should -Be 3
        ($plan | Where-Object DisplayName -eq 'New baseline policy').Action | Should -BeExactly 'Create'
        ($plan | Where-Object DisplayName -eq 'Tenant policy').Action | Should -BeExactly 'TenantOnly'
        $change = $plan | Where-Object DisplayName -eq 'Require MFA'
        $change.Action | Should -BeExactly 'Update'
        ($change.DifferingPaths -join ',') | Should -BeExactly 'state'
    }

    It 'returns drift and throws for CI when requested' {
        $script:desired.state = 'disabled'
        (Test-CADrift -Baseline $script:desired).Action | Should -BeExactly 'Update'
        { Test-CADrift -Baseline $script:desired -FailOnDrift } | Should -Throw '*drift detected*'
    }

    It 'ignores the user-assignment stub returned for a workload policy' {
        $workload = Import-CABaseline -Path (Join-Path $script:baselinePath 'CA011-WorkloadIdentities-BlockOutsideTrustedLocation.json') `
            -ConfigPath $script:configPath
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{
                displayName = 'CA011-WorkloadIdentities-BlockOutsideTrustedLocation'
                state = 'enabledForReportingButNotEnforced'
                conditions = @{
                    applications = @{ includeApplications = @('All') }
                    clientAppTypes = @('all')
                    clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }
                    locations = @{ includeLocations = @('All'); excludeLocations = @('00000000-0000-0000-0000-000000000000') }
                    users = @{ includeUsers = @('None'); excludeGroups = @(); includeRoles = @() }
                }
                grantControls = @{ operator = 'OR'; builtInControls = @('block') }
            }
        }
        (Compare-CAPolicy -Baseline $workload).Action | Should -BeExactly 'NoChange'
    }
}

Describe 'Publish-CABaseline' {
    BeforeEach {
        $script:desired = @{
            displayName = 'Require MFA'
            state = 'enabled'
            conditions = @{ users = @{ includeUsers = @('All') } }
            grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
        }
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {}
        Mock New-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {}
        Mock Invoke-MgGraphRequest -ModuleName CAasCode {}
    }

    It 'forces a new policy into report-only state by default' {
        (Publish-CABaseline -Baseline $script:desired -Confirm:$false).Action | Should -BeExactly 'Create'
        Should -Invoke New-MgIdentityConditionalAccessPolicy -ModuleName CAasCode -Times 1 -Exactly -ParameterFilter {
            $BodyParameter.State -eq 'enabledForReportingButNotEnforced'
        }
        Should -Invoke Invoke-MgGraphRequest -ModuleName CAasCode -Times 0 -Exactly
        $script:desired.state | Should -BeExactly 'enabled'
    }

    It 'preflights enablement attempts before writing any changes' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{ id = 'existing-id'; displayName = 'Require MFA'; state = 'enabledForReportingButNotEnforced' }
        }
        $new = $script:desired.Clone()
        $new.displayName = 'A new policy'
        { Publish-CABaseline -Baseline @($new, $script:desired) -Confirm:$false } | Should -Throw '*-AllowEnable*'
        Should -Invoke New-MgIdentityConditionalAccessPolicy -ModuleName CAasCode -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -ModuleName CAasCode -Times 0 -Exactly
    }

    It 'updates the matching tenant ID when enablement is allowed' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{ id = 'existing-id'; displayName = 'Require MFA'; state = 'enabledForReportingButNotEnforced' }
        }
        (Publish-CABaseline -Baseline $script:desired -AllowEnable -Confirm:$false).Action | Should -BeExactly 'Update'
        Should -Invoke Invoke-MgGraphRequest -ModuleName CAasCode -Times 1 -Exactly -ParameterFilter {
            $Method -eq 'PATCH' -and $Uri -like '*/policies/existing-id' -and ($Body | ConvertFrom-Json).state -eq 'enabled'
        }
        Should -Invoke New-MgIdentityConditionalAccessPolicy -ModuleName CAasCode -Times 0 -Exactly
    }

    It 'makes no create or update calls in WhatIf mode' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{ id = 'existing-id'; displayName = 'Require MFA'; state = 'disabled' }
        }
        $script:desired.state = $script:reportOnly
        $new = $script:desired.Clone()
        $new.displayName = 'A new policy'
        Publish-CABaseline -Baseline @($new, $script:desired) -WhatIf
        Should -Invoke New-MgIdentityConditionalAccessPolicy -ModuleName CAasCode -Times 0 -Exactly
        Should -Invoke Invoke-MgGraphRequest -ModuleName CAasCode -Times 0 -Exactly
    }

    It 'preserves an explicit null when clearing an existing control' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{
                id = 'existing-id'; displayName = 'Require MFA'; state = 'enabledForReportingButNotEnforced'
                conditions = @{ users = @{ includeUsers = @('All') } }
                grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
                sessionControls = @{ persistentBrowser = @{ mode = 'never'; isEnabled = $true } }
            }
        }
        $script:desired.state = $script:reportOnly
        (Publish-CABaseline -Baseline $script:desired -Confirm:$false).Action | Should -BeExactly 'Update'
        Should -Invoke Invoke-MgGraphRequest -ModuleName CAasCode -Times 1 -Exactly -ParameterFilter {
            $Body -match '"sessionControls":null'
        }
    }

    It 'refuses to downgrade an enforced tenant policy unless allowed' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{ id = 'existing-id'; displayName = 'Require MFA'; state = 'enabled' }
        }
        $script:desired.state = $script:reportOnly
        { Publish-CABaseline -Baseline $script:desired -Confirm:$false } | Should -Throw '*-AllowDowngrade*'
        Should -Invoke Invoke-MgGraphRequest -ModuleName CAasCode -Times 0 -Exactly
        (Publish-CABaseline -Baseline $script:desired -AllowDowngrade -Confirm:$false).Action | Should -BeExactly 'Update'
        Should -Invoke Invoke-MgGraphRequest -ModuleName CAasCode -Times 1 -Exactly
    }
}

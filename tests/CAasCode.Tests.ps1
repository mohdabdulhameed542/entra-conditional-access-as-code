#Requires -Version 7.4
#Requires -Modules @{ModuleName='Pester';ModuleVersion='5.6'}

BeforeDiscovery {
    $script:policyFiles = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '../policies') -Filter '*.json' -File |
        ForEach-Object { @{ PolicyPath = $_.FullName; FileName = $_.BaseName } }
}

BeforeAll {
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    Import-Module Microsoft.Graph.Identity.SignIns -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot '../src/CAasCode/CAasCode.psd1') -Force -ErrorAction Stop

    $script:baselinePath = Join-Path $PSScriptRoot '../policies'
    $script:configPath = Join-Path $TestDrive 'tenant.json'
    '{"BreakGlassGroupId":"11111111-1111-1111-1111-111111111111","TrustedLocationId":"22222222-2222-2222-2222-222222222222"}' |
        Set-Content -LiteralPath $script:configPath
    $script:reportOnly = 'enabledForReportingButNotEnforced'
    $script:emergencyGroup = '11111111-1111-1111-1111-111111111111'
    $script:locationId = '22222222-2222-2222-2222-222222222222'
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
        $loaded.Count | Should -Be 11
        $workload = $loaded | Where-Object { $_.displayName -like 'CA010-*' }
        $workload.conditions.locations.excludeLocations | Should -Contain $script:locationId
        foreach ($policy in $loaded) {
            $policy.conditions.users.excludeGroups | Should -Contain $script:emergencyGroup
        }
        ConvertTo-Json -InputObject $loaded -Depth 20 | Should -Not -Match '\{\{'
    }

    It 'reports a missing placeholder value' {
        { Import-CABaseline -Path $script:baselinePath } | Should -Throw '*{{BreakGlassGroupId}}*'
    }

    It 'rejects the example config unchanged because it holds all-zero GUIDs' {
        $example = Join-Path $PSScriptRoot '../config/tenant.example.json'
        { Import-CABaseline -Path $script:baselinePath -ConfigPath $example } | Should -Throw '*all-zero*'
    }

    It 'rejects a placeholder value that is not a GUID' {
        $config = Join-Path $TestDrive 'notguid.json'
        '{"BreakGlassGroupId":"{{AnotherGroup}}","TrustedLocationId":"22222222-2222-2222-2222-222222222222"}' | Set-Content -LiteralPath $config
        { Import-CABaseline -Path $script:baselinePath -ConfigPath $config } | Should -Throw '*must be a GUID*'
    }

    It 'rejects an invalid state' {
        $file = Join-Path $TestDrive 'invalid.json'
        '{"displayName":"Test","state":"reportOnly","conditions":{"users":{}},"grantControls":{"operator":"OR"}}' |
            Set-Content -LiteralPath $file
        { Import-CABaseline -Path $file } | Should -Throw '*invalid state*'
    }

    It 'substitutes a GUID value into the JSON string' {
        InModuleScope CAasCode {
            $id = '11111111-1111-1111-1111-111111111111'
            $body = Resolve-CAPlaceholder -Json '{"test":"{{Value}}"}' -Config @{ Value = $id } -Source 'test'
            ($body | ConvertFrom-Json).test | Should -BeExactly $id
        }
    }

    It 'rejects the all-zero GUID and non-GUID values' {
        InModuleScope CAasCode {
            { Resolve-CAPlaceholder -Json '{"test":"{{Value}}"}' -Config @{ Value = '00000000-0000-0000-0000-000000000000' } -Source 'test' } |
                Should -Throw '*all-zero*'
            { Resolve-CAPlaceholder -Json '{"test":"{{Value}}"}' -Config @{ Value = 'C:older' } -Source 'test' } |
                Should -Throw '*must be a GUID*'
        }
    }
}

Describe 'Admin role template IDs' {
    BeforeAll {
        $script:roleRows = @(
            Get-Content -LiteralPath (Join-Path $PSScriptRoot '../docs/admin-roles.md') |
                Select-String -Pattern '^\|\s*([^|`]+?)\s*\|\s*`([0-9a-f-]{36})`\s*\|$' |
                ForEach-Object { [pscustomobject]@{ Role = $_.Matches[0].Groups[1].Value; Id = $_.Matches[0].Groups[2].Value } }
        )
        $script:adminFiles = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '../policies') -Filter '*.json' |
            Where-Object Name -Match '^CA00[1-4]-')
    }

    It 'lists 13 unique, well-formed role template IDs' {
        $script:roleRows.Count | Should -Be 13
        @($script:roleRows.Id | Sort-Object -Unique).Count | Should -Be 13
        foreach ($row in $script:roleRows) { [guid]::Parse($row.Id) | Should -Not -BeNullOrEmpty }
    }

    It 'matches the documented built-in role IDs' {
        $expected = @{
            'Global Administrator' = '62e90394-69f5-4237-9190-012177145e10'
            'Privileged Role Administrator' = 'e8611ab8-c189-46e8-94e1-60213ab1f814'
            'Security Administrator' = '194ae4cb-b126-40b2-bd5b-6091b380977d'
            'Conditional Access Administrator' = 'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9'
            'Exchange Administrator' = '29232cdf-9323-42fd-ade2-1d097af3e4de'
            'SharePoint Administrator' = 'f28a1f50-f6e7-4571-818b-6a12f2af6b6c'
            'User Administrator' = 'fe930be7-5e62-47db-91af-98c3a49a38b1'
            'Application Administrator' = '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'
            'Cloud Application Administrator' = '158c047a-c907-4556-b7ef-446551a6b5f7'
            'Helpdesk Administrator' = '729827e3-9c14-49f7-bb1b-9608f156bbb8'
            'Billing Administrator' = 'b0f54661-2d74-4c50-afa3-1ec803f12efe'
            'Authentication Administrator' = 'c4e39bd9-1100-46d3-8c65-fb160da0071f'
            'Privileged Authentication Administrator' = '7be44c8a-adaf-4e2a-84d6-ab2649e08a13'
        }
        $script:roleRows.Count | Should -Be $expected.Count
        foreach ($row in $script:roleRows) { $row.Id | Should -BeExactly $expected[$row.Role] -Because $row.Role }
    }

    It 'gives every admin policy exactly the listed IDs' {
        $script:adminFiles.Count | Should -Be 4
        $listed = @($script:roleRows.Id | Sort-Object)
        foreach ($file in $script:adminFiles) {
            $policy = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json -AsHashtable
            @($policy.conditions.users.includeRoles | Sort-Object) | Should -Be $listed -Because $file.Name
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

    It 'leaves tenant-only policies out of the result with -IgnoreTenantOnly' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{ displayName = 'Require MFA'; id = 'policy-1'; state = 'enabledForReportingButNotEnforced'
                conditions = @{ users = @{ includeUsers = @('A', 'B') } }
                grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }
            @{ displayName = 'Legacy tenant policy'; id = 'policy-2' }
        }
        $script:desired.state = $script:reportOnly
        (Test-CADrift -Baseline $script:desired).Action | Should -BeExactly 'TenantOnly'
        { Test-CADrift -Baseline $script:desired -FailOnDrift } | Should -Throw '*drift detected for 1 policies*'
        @(Test-CADrift -Baseline $script:desired -IgnoreTenantOnly).Count | Should -Be 0
        { Test-CADrift -Baseline $script:desired -FailOnDrift -IgnoreTenantOnly } | Should -Not -Throw
    }

    It 'still reports Update and Create with -IgnoreTenantOnly' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{ displayName = 'Require MFA'; id = 'policy-1'; state = 'disabled'
                conditions = @{ users = @{ includeUsers = @('A', 'B') } }
                grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }
            @{ displayName = 'Legacy tenant policy'; id = 'policy-2' }
        }
        $script:desired.state = $script:reportOnly
        $new = $script:desired.Clone()
        $new.displayName = 'New baseline policy'
        $result = @(Test-CADrift -Baseline @($script:desired, $new) -IgnoreTenantOnly)
        ($result.Action | Sort-Object) -join ',' | Should -BeExactly 'Create,Update'
        { Test-CADrift -Baseline @($script:desired, $new) -FailOnDrift -IgnoreTenantOnly } |
            Should -Throw '*drift detected for 2 policies*'
    }

    It 'round-trips an export through import to an identical normalized policy' {
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{
                id = 'policy-9'; displayName = 'Round trip'; state = 'enabledForReportingButNotEnforced'
                createdDateTime = '2026-01-01T00:00:00Z'
                conditions = @{
                    applications = @{ includeApplications = @('All') }
                    clientAppTypes = @('all')
                    users = @{ includeUsers = @('B', 'A'); excludeGroups = @('00000000-0000-0000-0000-000000000000'); includeRoles = @() }
                }
                grantControls = @{ operator = 'OR'; builtInControls = @('mfa', 'compliantDevice') }
                sessionControls = $null
            }
        }
        $file = Export-CAPolicy -Path (Join-Path $TestDrive 'roundtrip')
        $imported = @(Import-CABaseline -Path $file.FullName)
        InModuleScope CAasCode -Parameters @{ Imported = $imported[0] } {
            $Tenant = @(Get-MgIdentityConditionalAccessPolicy -All)[0]
            $left = ConvertTo-CACanonicalValue -Value $Imported -IgnoreEmpty
            $right = ConvertTo-CACanonicalValue -Value $Tenant -IgnoreEmpty
            ConvertTo-Json -InputObject $left -Depth 100 -Compress |
                Should -BeExactly (ConvertTo-Json -InputObject $right -Depth 100 -Compress)
        }
        (Compare-CAPolicy -Baseline $imported).Action | Should -BeExactly 'NoChange'
    }

    It 'ignores the user-assignment stub returned for a workload policy' {
        $workload = Import-CABaseline -Path (Join-Path $script:baselinePath 'CA010-WorkloadIdentities-BlockOutsideTrustedLocation.json') `
            -ConfigPath $script:configPath
        Mock Get-MgIdentityConditionalAccessPolicy -ModuleName CAasCode {
            @{
                displayName = 'CA010-WorkloadIdentities-BlockOutsideTrustedLocation'
                state = 'enabledForReportingButNotEnforced'
                conditions = @{
                    applications = @{ includeApplications = @('All') }
                    clientAppTypes = @('all')
                    clientApplications = @{ includeServicePrincipals = @('ServicePrincipalsInMyTenant') }
                    locations = @{ includeLocations = @('All'); excludeLocations = @('22222222-2222-2222-2222-222222222222') }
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

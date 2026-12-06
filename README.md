# Entra Conditional Access as Code

Manage a persona-based Microsoft Entra Conditional Access baseline as Microsoft Graph v1.0 policy JSON. Conditional Access drifts when people edit it by hand in the portal. Keeping it as reviewed JSON, with a report-only-first deploy path, makes every change auditable and reversible. The PowerShell module exports tenant policies, compares them with source, publishes changes, and detects drift. All 11 baseline policies ship in report-only mode.

## Quickstart

Run the offline checks (no tenant needed), then follow the runbook below for a read-only export and compare.

```powershell
Install-Module Pester -MinimumVersion 5.6 -Repository PSGallery -Scope CurrentUser -Force -AllowClobber
Install-Module PSScriptAnalyzer, Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns -Repository PSGallery -Scope CurrentUser
pwsh -NoProfile -File ./build/Invoke-Checks.ps1
```

## Requirements and permissions

- PowerShell 7.4 or later.
- Licenses: Entra ID P1 for Conditional Access, P2 for the risk-based policies, Workload Identities Premium for `CA010`. See [docs/baseline.md](docs/baseline.md).
- Read (export, compare, drift): `Policy.Read.All`. Write (publish): `Policy.Read.All` and `Policy.ReadWrite.ConditionalAccess`. Delegated writes need the Conditional Access Administrator or Security Administrator role. Details and sources in [docs/permissions.md](docs/permissions.md).
- Everything except the offline checks and local JSON loading needs a real Microsoft Entra tenant.
- Modules: `Microsoft.Graph.Authentication` and `Microsoft.Graph.Identity.SignIns`. Load the module with `Import-Module ./src/CAasCode/CAasCode.psd1`.

## Deployment runbook

### 1. Configure the tenant and export the current policies

Copy the example config and replace both zero GUIDs. Use the object ID of the security group containing your emergency access accounts for `BreakGlassGroupId`. Use the object ID of the trusted named location containing approved workload egress ranges for `TrustedLocationId`. Confirm the emergency accounts' group membership and access before rollout.

```powershell
$config = Join-Path $HOME 'entra-ca-tenant.json'
Copy-Item ./config/tenant.example.json $config
# Edit $config before continuing.

$tenantId = '<tenant ID>'
Connect-CABaseline -TenantId $tenantId -ReadOnly
$snapshot = Join-Path $HOME ('entra-ca-export-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
Export-CAPolicy -Path $snapshot
```

Keep the snapshot with your change records. Exported filenames include the policy ID for uniqueness, while the JSON omits read-only fields. Use a fresh path for each snapshot.

### 2. Compare the baseline to the tenant

```powershell
$baseline = @(Import-CABaseline -Path ./policies -ConfigPath $config)
Compare-CAPolicy -Baseline $baseline | Format-Table DisplayName, Action, DifferingPaths -Wrap
```

The comparison matches `displayName` case-insensitively. It returns `Create`, `Update`, `NoChange`, or `TenantOnly`. `DifferingPaths` identifies fields for updates, such as `conditions.signInRiskLevels[0]`. Array order is ignored for string collections and null, missing, and empty values compare equally. Resolve duplicate names before proceeding. Review updates carefully because putting an already enabled policy into report-only mode stops its enforcement.

### 3. Publish in report-only mode

```powershell
Publish-CABaseline -Baseline $baseline -WhatIf
Disconnect-MgGraph
Connect-CABaseline -TenantId $tenantId
Publish-CABaseline -Baseline $baseline
```

`-WhatIf` reads the tenant and skips all writes. By default, new policies are created in report-only mode. Updates that would write an enabled policy require `-AllowEnable`. Updates that would move a policy that is enforced in the tenant to report-only or disabled require `-AllowDowngrade`. The command requests confirmation before each write and leaves tenant-only policies in place.

### 4. Review report-only results

In the Entra admin center, open **Entra ID → Monitoring & health → Sign-in logs**. Open relevant events and review the **Report-only** results. Use service principal sign-ins for `CA010`. Review aggregate results with the Conditional Access insights and reporting workbook if you stream sign-in logs to Log Analytics. [Report-only evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only), [Insights and reporting workbook](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-insights-reporting)

For `CA011`, run a scoped enforcement pilot before broad rollout because report-only evaluation excludes user actions. Exercise enrollment with a first-time user, including the bootstrap MFA method, and test guest enrollment where applicable. [User-action targeting](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-cloud-apps#user-actions), [Security info registration](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration)

### 5. Enable one reviewed policy at a time

In your tenant's desired baseline, change `state` to `enabled` in the reviewed policy file. Load just that file for each enablement operation. Keep the desired state in source control so future drift checks reflect the rollout.

```powershell
$approved = Import-CABaseline -Path ./policies/CA001-Admins-RequirePhishingResistantMFA.json -ConfigPath $config
Publish-CABaseline -Baseline $approved -AllowEnable -WhatIf
Publish-CABaseline -Baseline $approved -AllowEnable
```

Verify the resulting state and representative sign-ins. To roll back enforcement, set the policy's state back to `enabledForReportingButNotEnforced` and publish that file again with `-AllowDowngrade`.

## Drift detection

After rollout, load the full desired baseline again. In CI, use a read-only Graph connection and let the terminating error from `-FailOnDrift` fail the job. `Create`, `Update`, and `TenantOnly` all count as drift unless you pass `-IgnoreTenantOnly`, which skips policies that exist only in the tenant (legacy or manually created policies) so they do not fail the job.

```powershell
$baseline = @(Import-CABaseline -Path ./policies -ConfigPath $config)
Test-CADrift -Baseline $baseline -FailOnDrift
Test-CADrift -Baseline $baseline -FailOnDrift -IgnoreTenantOnly
```

## Design

- `policies/`: one Graph v1.0 JSON body per policy. `config/tenant.example.json`: values for the `{{BreakGlassGroupId}}` and `{{TrustedLocationId}}` placeholders, substituted at load. Unresolved tokens fail the load.
- `src/CAasCode/`: the module. Policies are matched by `displayName` and compared with a normalized deep diff (string-array order, nulls and empty containers ignored).
- Creates use `New-MgIdentityConditionalAccessPolicy`. Updates are sent as a PATCH with `Invoke-MgGraphRequest` so that explicit nulls clear settings; the typed cmdlet drops them.
- `Publish-CABaseline` uses `ShouldProcess` with `ConfirmImpact = 'High'`, validates every change before the first write, and never deletes.
- `build/Invoke-Checks.ps1` runs PSScriptAnalyzer, a command-usage check that resolves every cmdlet with `Get-Command` and requires each named parameter to match a real parameter name or alias exactly, and Pester with Graph calls mocked. CI runs the same script on Ubuntu inside the PowerShell 7.4 container image and on Windows.

## Limitations

- Matching by `displayName` means a rename shows as `Create` plus `TenantOnly`.
- No delete. Remove retired policies in the portal.
- Named locations and authentication strengths are referenced, not managed.
- `CA011` targets a user action, which report-only mode does not evaluate.
- CI does not run against a live tenant. Graph behavior is covered by mocks only.

## Offline checks

```powershell
Install-Module Pester -MinimumVersion 5.6 -Repository PSGallery -Scope CurrentUser -Force -AllowClobber
Install-Module PSScriptAnalyzer -Repository PSGallery -Scope CurrentUser
pwsh -NoProfile -File ./build/Invoke-Checks.ps1
```

The checks run PSScriptAnalyzer, the command-usage checker, and Pester. Pester mocks Graph commands and requires only the two Graph modules listed above.

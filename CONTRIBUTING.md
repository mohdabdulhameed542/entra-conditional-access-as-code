# Contributing

## Run the checks

Required modules: Pester 5.6 or later, PSScriptAnalyzer, `Microsoft.Graph.Authentication` and `Microsoft.Graph.Identity.SignIns`. The checks need no tenant or Graph connection.

```powershell
Install-Module Pester -MinimumVersion 5.6 -Repository PSGallery -Scope CurrentUser -Force -AllowClobber
Install-Module PSScriptAnalyzer, Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns -Repository PSGallery -Scope CurrentUser
pwsh -NoProfile -File ./build/Invoke-Checks.ps1
```

The script runs PSScriptAnalyzer, the command-usage check and Pester. CI runs the same script.

## Adding a policy

- Set `state` to `enabledForReportingButNotEnforced`.
- Exclude `{{BreakGlassGroupId}}`.
- Use the `CAnnn-Persona-Description` pattern for the file name and `displayName`.
- Add a row to `docs/baseline.md` with persona, purpose and licence.
- Never commit real tenant, group or location IDs.

## Pull requests

- One change per PR, with Pester tests for behaviour changes.
- `./build/Invoke-Checks.ps1` passes.
- User-visible changes update README.md or `docs/` and add a line under Unreleased in CHANGELOG.md.
- Say whether you tested against a real tenant. CI does not.

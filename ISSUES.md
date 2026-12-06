# Good first issues

## 1. Export named locations to JSON

`good first issue`, `enhancement`

Policies reference named locations through `{{TrustedLocationId}}`, but the module cannot export them. Add `Export-CANamedLocation -Path <string>`. It reads locations with `Get-MgIdentityConditionalAccessNamedLocation` and writes one JSON file per location, dropping read-only fields the way `Export-CAPolicy` does. Read-only: no create or update.

Done when:
- The function is exported and documented in README.md.
- Pester tests mock the Graph call for zero, one and several locations.
- `./build/Invoke-Checks.ps1` passes.

## 2. Render a Markdown report of the baseline

`good first issue`, `enhancement`

Reviewers want a readable summary in pull requests. Write `Export-CAPolicyReport -Baseline <IDictionary[]> -Path <string>`, which turns `Import-CABaseline` output into one Markdown table: display name, state, included and excluded users, grant and session controls. No tenant is needed.

Rows are sorted by display name and the same input must give byte-identical output. A Pester test compares against a checked-in expected file.

## 3. Add a policy that blocks authentication transfer

`good first issue`, `enhancement`, `policy`

`CA007` blocks device code flow. Add a sibling that blocks authentication transfer through `conditions.authenticationFlows.transferMethods` with the value `authenticationTransfer`, following CONTRIBUTING.md.

- [ ] New JSON file in report-only state, excluding `{{BreakGlassGroupId}}`.
- [ ] Row in `docs/baseline.md` linking the Microsoft Learn page on authentication flows.
- [ ] Existing baseline tests pass unchanged.

## Move CA008 to risk remediation once reads round-trip

CA008 still pairs `passwordChange` with `mfa`. Microsoft now recommends the `riskRemediation` grant control for user risk, but Graph v1.0 returns it only when the request sends `Prefer: include-unknown-enum-members`, and `Get-MgIdentityConditionalAccessPolicy` does not.

Labels: `enhancement`, `help wanted`

Done when Export and Test-CADrift read a `riskRemediation` policy back without reporting drift, with a mocked Pester case, and `docs/baseline.md` describes the new CA008.

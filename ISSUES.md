# Good first issues

Drafts to open on GitHub.

## 1. Export named locations to JSON

Labels: `good first issue`, `enhancement`

Policies reference named locations (`{{TrustedLocationId}}`) but the module does not export them. Add `Export-CANamedLocation -Path <string>` that reads locations with `Get-MgIdentityConditionalAccessNamedLocation` and writes one JSON file per location, omitting read-only fields the same way `Export-CAPolicy` does. Read-only; no create or update in this issue.

Acceptance criteria:
- Exported from the module and documented in README.md.
- Pester tests mock the Graph call and cover zero, one and several locations.
- `./build/Invoke-Checks.ps1` passes.

## 2. Render a Markdown report of the baseline

Labels: `good first issue`, `enhancement`

Reviewers want a readable summary in pull requests. Add `Export-CAPolicyReport -Baseline <IDictionary[]> -Path <string>` that writes one Markdown table (display name, state, included and excluded users, grant and session controls) from `Import-CABaseline` output. No tenant needed.

Acceptance criteria:
- Output is deterministic: the same input gives byte-identical output.
- Rows sorted by display name.
- Pester test compares against a checked-in expected file.

## 3. Add a policy that blocks authentication transfer

Labels: `good first issue`, `enhancement`

`CA007` blocks device code flow. Add a sibling policy that blocks authentication transfer using `conditions.authenticationFlows.transferMethods` with the value `authenticationTransfer`, following the conventions in CONTRIBUTING.md.

Acceptance criteria:
- New JSON file in report-only state that excludes `{{BreakGlassGroupId}}`.
- Row added to `docs/baseline.md` with a link to the Microsoft Learn page for authentication flows.
- Existing baseline tests pass without changes.

## 4. Test that admin policies use known role template IDs

Labels: `good first issue`, `tests`

The admin policies list directory role template IDs in `conditions.users.includeRoles`. A typo would silently exclude a role. Add a documented list of the role template IDs in use (name and ID, linked to the Microsoft Learn built-in roles page) and a Pester test that fails if any policy references an ID not in that list.

Acceptance criteria:
- List lives in `docs/` or `tests/` with a source link.
- Test fails when an unknown ID is introduced.

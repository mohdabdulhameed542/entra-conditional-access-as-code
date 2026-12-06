# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Added

- Eleven persona-based Conditional Access policies (`CA001` to `CA011`) as Graph v1.0 JSON, all in report-only state.
- `Connect-CABaseline` for read-only or read-write Graph sessions.
- `Export-CAPolicy`, `Import-CABaseline` with placeholder substitution, and `Compare-CAPolicy`.
- `Publish-CABaseline` with `-WhatIf`, `-AllowEnable` and `-AllowDowngrade` gates. It never deletes.
- `Test-CADrift` with `-FailOnDrift` for CI and `-IgnoreTenantOnly` for tenants that hold policies outside the baseline.
- Offline checks: PSScriptAnalyzer, command-usage check, Pester with mocked Graph calls.
- Role template ID list in `docs/admin-roles.md`, checked by a test against the admin policies.
- Placeholder values must be non-zero GUIDs; the example config has to be edited before use.
- `CA009` uses the built-in Multifactor authentication strength with sign-in frequency set to every time.

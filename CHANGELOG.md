# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-05

### Added

- Twelve persona-based Conditional Access policies (`CA001` to `CA012`) as Graph v1.0 JSON, all in report-only state.
- `Connect-CABaseline` for read-only or read-write Graph sessions.
- `Export-CAPolicy`, `Import-CABaseline` with placeholder substitution, and `Compare-CAPolicy`.
- `Publish-CABaseline` with `-WhatIf`, `-AllowEnable` and `-AllowDowngrade` gates. It never deletes.
- `Test-CADrift -FailOnDrift` for CI.
- Offline checks: PSScriptAnalyzer, command-usage check, Pester with mocked Graph calls.

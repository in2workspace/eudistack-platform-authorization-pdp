# Changelog

All notable changes to `authorization-pdp` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-28

First release.

### Added

- **EUD-428 — authorization decision library** (`com.eudistack:authorization-pdp`): pure Java, with Jackson YAML and SLF4J as its only runtime dependencies.
- Decisions on actions and issuances with the platform action matrix: tenant and power domain, user types and scopes, granting of powers and read-only powers. A denial is returned as a value.
- Queries for what a caller can do and whether it can grant a power.
- Matrix validation, and a file provider that reloads it without a restart and keeps the last valid one.
- Common cases in YAML, published as a separate artifact for other engines.
- CI, and publication to GitHub Packages on a release tag.

# Changelog

All notable changes to LinuxGuard are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/), and the project aims to follow [Semantic Versioning](https://semver.org/) once `v1.0` is released.

## [Unreleased]

### Added
- Phase 0 design documents: threat model, scope, event schema, architecture, test plan, research notes, roadmap.
- Repository skeleton: README, LICENSE, SECURITY, `.gitignore`, `.env.example`, Makefile.
- Continuous integration with ruff and pytest (GitHub Actions).
- `results/README.md` describing how test evidence is saved.

### Changed
- Decided on a single C loader binary that loads all eBPF programs.
- Added `event.ingested` and ID conventions to the event schema.

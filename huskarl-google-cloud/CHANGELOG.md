# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.8.6...huskarl-google-cloud-v0.9.0) - 2026-12-05

### Added

- *(core)* [**breaking**] Add RFC 9964 AKP JWK support ([#401](https://github.com/huskarl-rs/huskarl/pull/401))

### Other

- Update cargo dependencies to fix minimal version mismatches ([#406](https://github.com/huskarl-rs/huskarl/pull/406))
- [**breaking**] Update dependencies ([#403](https://github.com/huskarl-rs/huskarl/pull/403))
- Update dependencies ([#400](https://github.com/huskarl-rs/huskarl/pull/400))

## [0.8.6](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.8.5...huskarl-google-cloud-v0.8.6) - 2026-11-17

### Other

- *(docs)* Build docs against normal #[cfg(doc)] instead of docsrs. ([#388](https://github.com/huskarl-rs/huskarl/pull/388))
- Add minimal direct bounds checks, improve current minimal bounds ([#382](https://github.com/huskarl-rs/huskarl/pull/382))

## [0.8.5](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.8.4...huskarl-google-cloud-v0.8.5) - 2026-10-23

### Added

- Adds clock/timer abstraction, plumbs it through the codebase ([#371](https://github.com/huskarl-rs/huskarl/pull/371))

## [0.8.4](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.8.3...huskarl-google-cloud-v0.8.4) - 2026-10-19

### Added

- Add tracing to crypto/Google Cloud/reqwest/redis ([#362](https://github.com/huskarl-rs/huskarl/pull/362))

### Fixed

- Fix flaky tracing test ([#364](https://github.com/huskarl-rs/huskarl/pull/364))

## [0.8.3](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.8.2...huskarl-google-cloud-v0.8.3) - 2026-10-06

### Other

- Update docs, add conformance info, fix nightly clippy. ([#337](https://github.com/huskarl-rs/huskarl/pull/337))

## [0.8.2](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.8.1...huskarl-google-cloud-v0.8.2) - 2026-09-28

### Other

- Improve signing documentation ([#327](https://github.com/huskarl-rs/huskarl/pull/327))

## [0.8.1](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.8.0...huskarl-google-cloud-v0.8.1) - 2026-09-18

### Other

- cargo fmt ([#308](https://github.com/huskarl-rs/huskarl/pull/308))

## [0.8.0](https://github.com/huskarl-rs/huskarl/compare/huskarl-google-cloud-v0.7.0...huskarl-google-cloud-v0.8.0) - 2026-08-24

### Other

- [**breaking**] Update dependencies and update crate descriptions. ([#304](https://github.com/huskarl-rs/huskarl/pull/304))
- *(google-cloud)* Import huskarl-google-cloud into this workspace. ([#303](https://github.com/huskarl-rs/huskarl/pull/303))

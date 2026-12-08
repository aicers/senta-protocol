# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.1](https://github.com/aicers/senta-protocol/compare/0.5.0...0.5.1) - 2026-12-08

### Other

- update shared instruction blocks to 0.7.0 ([#94](https://github.com/aicers/senta-protocol/pull/94))

## [0.5.0](https://github.com/aicers/senta-protocol/compare/0.4.0...0.5.0) - 2026-12-03

### Added

- [**breaking**] add endpoint response commands, results, status and immediate ping ([#87](https://github.com/aicers/senta-protocol/pull/87))

## [0.4.0](https://github.com/aicers/senta-protocol/compare/0.3.0...0.4.0) - 2026-12-02

### Added

- [**breaking**] add AMSI, ETW and Sysmon bodies and collection policies ([#85](https://github.com/aicers/senta-protocol/pull/85))

### Other

- *(telemetry)* recognize restored records in omission checks ([#82](https://github.com/aicers/senta-protocol/pull/82))

## [0.3.0](https://github.com/aicers/senta-protocol/compare/0.2.0...0.3.0) - 2026-12-02

### Added

- [**breaking**] add host-state snapshot contracts ([#78](https://github.com/aicers/senta-protocol/pull/78))

### Fixed

- encode host-state envelopes as definite-length CBOR maps ([#80](https://github.com/aicers/senta-protocol/pull/80))

### Other

- update shared instruction blocks to 0.6.6 ([#75](https://github.com/aicers/senta-protocol/pull/75))

## [0.2.0](https://github.com/aicers/senta-protocol/compare/0.1.2...0.2.0) - 2026-11-25

### Added

- *(auth)* [**breaking**] carry per-platform update packages and per-OS Sysmon policy in signed documents ([#73](https://github.com/aicers/senta-protocol/pull/73))

## [0.1.2](https://github.com/aicers/senta-protocol/compare/0.1.1...0.1.2) - 2026-11-24

### Added

- *(control)* report a stopped Sysmon, a changed Sysmon config and an unexpected restart ([#69](https://github.com/aicers/senta-protocol/pull/69))

## [0.1.1](https://github.com/aicers/senta-protocol/compare/0.1.0...0.1.1) - 2026-11-24

### Added

- *(auth)* verify a key set signed by its own current_kid ([#66](https://github.com/aicers/senta-protocol/pull/66))

## [0.1.0](https://github.com/aicers/senta-protocol/releases/tag/0.1.0) - 2026-11-23

Initial release.

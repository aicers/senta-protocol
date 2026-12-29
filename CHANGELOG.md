# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.11.2](https://github.com/aicers/senta-protocol/compare/0.11.1...0.11.2) - 2026-12-29

### Added

- *(control)* report a quarantine whose recovery has not finished ([#145](https://github.com/aicers/senta-protocol/pull/145))

## [0.11.1](https://github.com/aicers/senta-protocol/compare/0.11.0...0.11.1) - 2026-12-28

### Other

- *(telemetry)* restore acknowledged-copy coverage ([#143](https://github.com/aicers/senta-protocol/pull/143))
- *(telemetry)* batch records while awaiting acknowledgements ([#140](https://github.com/aicers/senta-protocol/pull/140))

## [0.11.0](https://github.com/aicers/senta-protocol/compare/0.10.0...0.11.0) - 2026-12-26

### Added

- [**breaking**] report which response commands a macOS endpoint can do and what it lacks ([#137](https://github.com/aicers/senta-protocol/pull/137))

## [0.10.0](https://github.com/aicers/senta-protocol/compare/0.9.2...0.10.0) - 2026-12-25

### Added

- [**breaking**] add macOS record kinds, process keys, machine identifiers and collection status ([#133](https://github.com/aicers/senta-protocol/pull/133))

### Other

- give the 1211 full vector every process field ([#135](https://github.com/aicers/senta-protocol/pull/135))
- update shared instruction blocks to 0.7.4 ([#131](https://github.com/aicers/senta-protocol/pull/131))
- add endpoint evaluation vectors checked against rulec's Hog matcher ([#129](https://github.com/aicers/senta-protocol/pull/129))
- accept losses reported for a sequence number reused after a rollback ([#127](https://github.com/aicers/senta-protocol/pull/127))

## [0.9.2](https://github.com/aicers/senta-protocol/compare/0.9.1...0.9.2) - 2026-12-18

### Fixed

- omit overflowing timestamps wrapped in CBOR tags ([#123](https://github.com/aicers/senta-protocol/pull/123))

### Other

- *(auth)* verify address documents with two ML-DSA-87 roots ([#124](https://github.com/aicers/senta-protocol/pull/124))
- cover Linux rule filtering and truncated conditions under negation ([#122](https://github.com/aicers/senta-protocol/pull/122))

## [0.9.1](https://github.com/aicers/senta-protocol/compare/0.9.0...0.9.1) - 2026-12-18

### Added

- add endpoint rule packs, evaluation and shared Giganto field conversion ([#118](https://github.com/aicers/senta-protocol/pull/118))

### Other

- fix the stale typ count in a JWS test comment ([#113](https://github.com/aicers/senta-protocol/pull/113))

## [0.9.0](https://github.com/aicers/senta-protocol/compare/0.8.0...0.9.0) - 2026-12-17

### Added

- [**breaking**] add endpoint rule packs and verdict contracts ([#111](https://github.com/aicers/senta-protocol/pull/111))

## [0.8.0](https://github.com/aicers/senta-protocol/compare/0.7.0...0.8.0) - 2026-12-17

### Added

- [**breaking**] add the open_shell and run_query commands and end-to-end shell frames ([#109](https://github.com/aicers/senta-protocol/pull/109))

## [0.7.0](https://github.com/aicers/senta-protocol/compare/0.6.0...0.7.0) - 2026-12-16

### Added

- [**breaking**] add the run_script command and its output ([#107](https://github.com/aicers/senta-protocol/pull/107))

## [0.6.0](https://github.com/aicers/senta-protocol/compare/0.5.0...0.6.0) - 2026-12-16

### Added

- [**breaking**] add evidence collection commands and the senta-evidence statement ([#106](https://github.com/aicers/senta-protocol/pull/106))
- *(auth)* [**breaking**] mark jws::Algorithm as non-exhaustive ([#105](https://github.com/aicers/senta-protocol/pull/105))
- *(auth)* [**breaking**] accept ML-DSA-87 endpoint certificates ([#103](https://github.com/aicers/senta-protocol/pull/103))
- *(auth)* [**breaking**] accept ML-DSA-87 in compact JWS and JWKs ([#93](https://github.com/aicers/senta-protocol/pull/93))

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

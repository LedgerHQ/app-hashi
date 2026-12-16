# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-15

### Changed

- Update of the Bitcoin base app to the latest `baseapp` branch
- A BIP-322 message signing request is refused with `SW_NOT_SUPPORTED`, as the app has no message review

## [0.2.0] - 2026-11-10

### Added

- Hashi deposit verification: the app recomputes the deposit address from the Sui recipient and the pinned Hashi keys, and refuses a deposit that does not match
- Display of the Sui recipient and the deposit amount for a Hashi deposit output
- Minimum deposit of each network: 30000 satoshis on mainnet, 1 BTC on testnet
- Unit tests for the deposit address derivation, and for the refusals of an unreadable output and of a failed derivation

### Changed

- Update of the Bitcoin base app to the latest `baseapp` branch

### Removed

- The demo custom APDU (INS 128) inherited from the template

## [0.1.3] - 2026-09-16

### Changed

- Adaptation to v2.5.1 of app-bitcoin

## [0.1.2] - 2026-08-07

### Added

- Enabling stack protector

## [0.1.1] - 2025-09-08

### Added

- Apex P porting

## [0.1.0] - 2025-03-13

### Added

- Initial boilerplate for derived applications with custom signing behaviors.

### Changed

- ...

### Fixed

- ...

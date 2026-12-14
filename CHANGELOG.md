# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.2] - 2026-12-14

### Added

- Solana application decoder
- Ethereum application decoder: transactions (legacy, EIP-2930, EIP-1559 and EIP-7702), personal messages, EIP-712 V0, V1 and V2, descriptors and swap error codes
- PKI certificate APDUs (`CLA B0`, INS `06`) are decoded, with the key usage named
- Application selection: `--app` on the command line, checkboxes in the web version
- Smart application selection: after an application opening or a START_SIGNING_TRANSACTION, the decoder of the application that runs is tried first
- Test vectors recorded from the app-exchange, app-solana and app-ethereum tests
- The logs recorded newest first (Ledger Live mobile logs, APDU files that start with a response and end with a command) are detected and read bottom to top

### Changed

- Stronger parsing of the Ledger Wallet logs
- Stronger APDU decoding
- `--reverse` now takes a value: `on` (bottom to top), `off` (top to bottom) or `auto` (default, detects the logs recorded newest first). `--reverse` without a value is no longer accepted: use `--reverse on`. The web version has a "Parsing order" choice, with three checkboxes: Auto detect (default), Top to bottom and Bottom to top. A forced order disables the detection
- Web version: the default application selection is All, every application, as on the command line. An All checkbox comes before the applications: ticking an application unticks it, and it comes back when no application is ticked
- Web version: uploading a file decodes it at once, without a click on Decode. If the Python runtime is still loading, the decode starts when it is ready

### Fixed

- Web version: loading a log file clears the decoded output and the extracted APDUs of the previous log
- Web version: picking the same file again reloads it

## [0.0.1]

### Added

- Start of version tracking

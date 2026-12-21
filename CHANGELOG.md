# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-21

### Added
- `-o/--output <FILE>` to write output to a file; stdout remains the default.
- Grouped, aligned plain output: indicators are grouped under a header per
  type instead of one flat list.
- Heuristic `suspicion` labels on indicators (`defanged`, `ip_url`, `external`,
  `local`), shown as `[tag]` in plain output and as a `suspicion` field in JSON
  and CSV. Offline and deterministic; not a reputation verdict.

### Changed
- Plain output format changed from `[type] value (hits: N)` to the grouped layout.
- CSV gained a trailing `suspicion` column.
- JSON objects gained a `suspicion` field.

## [0.2.0] - 2026-12-21

### Added
- `--demo` flag to scan a built-in sample of defanged IOCs for a quick look at
  the output without providing input.

### Fixed
- Running `io-seeker` with no target on an interactive terminal now prints a clear
  error and exits instead of blocking forever waiting on stdin.

## [0.1.0] - 2026-12-21

### Added
- Initial release of `io-seeker`.
- Extracts IPv4 addresses, URLs, MD5 and SHA-256 hashes.
- Refanging of common defanged IOCs (`hxxp://`, `[.]`, `[:]`, `(.)`).
- Input from a file, a directory (recursive, parallel via `rayon`), or piped stdin.
- `plain`, `json`, and `csv` output formats.
- Bounded-memory chunked streaming scanner (no `unsafe`, no `mmap`).
- Unit tests for refanging, detection, boundaries, and chunk-boundary handling.

[Unreleased]: https://github.com/aZtech0x/io-seeker/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.3.0
[0.2.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.2.0
[0.1.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.1.0

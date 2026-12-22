# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Documentation and metadata cohesion pass: added package metadata to
  `Cargo.toml` (description, license, repository, keywords, categories),
  clarified the minimal-dependency policy in the README/CONTRIBUTING, and fixed
  stale "classic PCAP only" wording to mention PCAPNG.
- Noted in the README that the tool has no cryptography dependencies — just a
  small set of general-purpose crates (parsing, CLI, serialization, parallelism).

## [0.14.0] - 2026-12-22

### Removed
- Reverted JA3 TLS fingerprinting (added in 0.13.0) and the `md-5` dependency.
  The PCAP parser still extracts TLS SNI hostnames; JA3 can be revisited later
  behind an optional flag if it's needed.

## [0.13.0] - 2026-12-22

### Added
- JA3 TLS fingerprints from PCAP TLS ClientHello messages (reverted in 0.14.0).

## [0.12.0] - 2026-12-22

### Added
- TCP stream reassembly in the PCAP parser. Segments are buffered per flow and
  reassembled in sequence order (using the SYN's sequence number as the stream
  start) before HTTP/TLS inspection and text scanning, so requests split across
  multiple segments — or captured out of order — are still reconstructed.

## [0.11.0] - 2026-12-22

### Added
- `CVE` identifiers (e.g. `CVE-2021-44228`), normalised to upper case.
- `ip:port` indicators (e.g. `203.0.113.9:8080`), tagged local/external by IP.

### Changed
- URL scheme and host are lowercased before counting, so case-only variants
  dedupe to one indicator; the path/query keep their original case.

### Notes
- Tor `.onion` addresses were already captured as domains (no separate type).

## [0.10.0] - 2026-12-22

### Added
- `--flows` for PCAP captures: prints a per-flow (TCP/UDP) summary with
  source/destination endpoints, packet and byte counts, instead of IOCs.
  Supported in plain, JSON, CSV and Markdown output.
- Release workflow now builds and attaches binaries for Linux (x86_64, aarch64),
  macOS (Intel, Apple Silicon) and Windows (x86_64).
- `CONTRIBUTING.md`, pull request template and bug/feature issue templates.
- `cargo audit` (rustsec/audit-check) job in CI.

## [0.9.0] - 2026-12-22

### Added
- `--pcap-protocols <LAYERS>` to restrict PCAP extraction to specific layers
  (`ip`, `dns`, `http`, `tls`, comma-separated). Defaults to all layers, with
  unparsed payloads falling back to the text scanner; when a subset is chosen,
  unselected protocols are not text-scanned.

## [0.8.0] - 2026-12-22

### Added
- `--no-refang` to keep indicators exactly as written (no `hxxp`/`[.]`/`[@]`
  normalisation), preserving the raw form and defanged suspicion tags.
- Install instructions in the README (prebuilt release tarball and
  `cargo install --git`).

### Changed
- Directory scans now report files and directories they couldn't read to stderr
  instead of silently skipping them. stdout output is unchanged.

## [0.7.0] - 2026-12-22

### Added
- PCAPNG support in the PCAP parser, in addition to classic PCAP. Handles
  Section Header, Interface Description, Enhanced Packet, Simple Packet and
  legacy Packet blocks, with per-interface link types.
- `--only <TYPES>` / `--exclude <TYPES>` to filter results by IOC type
  (comma-separated, e.g. `--only url,domain`).
- `--min-count <N>` to drop indicators seen fewer than N times.
- `IocType` is now a `clap::ValueEnum` so types can be given on the CLI.

## [0.6.0] - 2026-12-22

### Added
- `--pcap` (auto-detected by magic bytes) to parse classic libpcap captures and
  extract protocol-level IOCs: IP source/destination, DNS query names and
  A/AAAA/CNAME answers, HTTP `Host` + request path as a URL, and TLS ClientHello
  SNI hostnames. Unparsed payloads still go through the text scanner.
- Supports Ethernet (with optional 802.1Q VLAN), raw IP, and Linux cooked (SLL)
  link types over IPv4/IPv6 and TCP/UDP. (PCAPNG support was added in 0.7.0.)

## [0.5.0] - 2026-12-22

### Added
- `--strings` (opt-in) to extract printable strings before scanning — useful for
  binaries, memory dumps and firmware. Raw byte scanning remains the default.
- `--min-len <N>` to set the minimum string length for `--strings` (default 4).
- `--utf16` to also detect UTF-16LE/BE strings in `--strings` mode.
- Markdown reports record the scan mode in their metadata table.

### Changed
- `scan_target` now takes a `ScanMode`; the default `Raw` behaviour is unchanged.

## [0.4.0] - 2026-12-21

### Added
- `--format markdown` (alias `md`) for a self-contained, pastable report with
  source, generation time (UTC, ISO 8601), tool version, summary, and grouped
  indicator tables.
- `--defang` to obfuscate indicators in plain/markdown output (`hxxps://`,
  `[.]`, `[@]`, `[:]`) for safe sharing.
- New indicators: domains, email addresses, IPv6 addresses, SHA-1 hashes, and
  defanged IPv4 addresses.
- Defanging support extended to `[dot]`, `(dot)`, `[@]`, `[at]`, `(at)`, and
  case-insensitive `hxxp`/bracket markers.
- Report metadata and handling guidance aligned with common Australian
  Government / ASD ACSC incident-response and event-logging documentation
  practices (UTC timestamps, provenance, validation caveat, classification/TLP
  handling).

### Changed
- URLs now have trailing sentence punctuation trimmed and IPv6 values are
  canonicalised/lowercased; hashes are lowercased for consistent counting.
- Plain output groups include domains, email addresses, IPv6, and SHA-1.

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

[Unreleased]: https://github.com/aZtech0x/io-seeker/compare/v0.14.0...HEAD
[0.14.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.14.0
[0.13.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.13.0
[0.12.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.12.0
[0.11.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.11.0
[0.10.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.10.0
[0.9.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.9.0
[0.8.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.8.0
[0.7.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.7.0
[0.6.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.6.0
[0.5.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.5.0
[0.4.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.4.0
[0.3.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.3.0
[0.2.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.2.0
[0.1.0]: https://github.com/aZtech0x/io-seeker/releases/tag/v0.1.0

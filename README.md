# io-seeker

[![CI](https://github.com/aZtech0x/io-seeker/actions/workflows/ci.yml/badge.svg)](https://github.com/aZtech0x/io-seeker/actions/workflows/ci.yml)
[![Release](https://github.com/aZtech0x/io-seeker/actions/workflows/release.yml/badge.svg)](https://github.com/aZtech0x/io-seeker/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/aZtech0x/io-seeker)](https://github.com/aZtech0x/io-seeker/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg)](https://www.rust-lang.org)

Fast, safe, multi-threaded **Indicator of Compromise (IOC) extractor** written in Rust.

`io-seeker` scans text, files, or directories (or piped stdin) and extracts common
IOCs, refanging common threat-report obfuscation (e.g. `hxxps://evil[.]example`),
counting each unique indicator.

## Indicators detected

| Type | Example |
|---|---|
| IPv4 address | `192.168.1.1` |
| IPv6 address | `2001:db8::1` |
| Domain / hostname | `evil.example` |
| Email address | `hunter@evil.example` |
| URL | `https://evil.example/payload?x=1` |
| MD5 hash | `d41d8cd98f00b204e9800998ecf8427e` |
| SHA-1 hash | `da39a3ee5e6b4b0d3255bfef95601890afd80709` |
| SHA-256 hash | `e3b0c44298fc1c149afbf4c8996fb924...` |

**Refanging:** `hxxp://` / `hxxps://`, `[.]`, `[:]`, `(.)`, `[dot]`, `[@]`,
`[at]` are normalized back to their real form before deduplication (matched
case-insensitively).

Domain extraction uses a curated TLD allowlist so filenames such as `report.txt`
or `script.py` are not reported as domains.

## Usage

```sh
# Scan a file
io-seeker report.txt

# Scan a directory recursively
io-seeker ./samples

# Read from stdin
cat report.txt | io-seeker

# Output formats: plain (default), json, csv, markdown (alias: md)
io-seeker report.txt --format json
io-seeker report.txt --format csv
io-seeker report.txt --format markdown -o report.md

# Defang indicators in plain/markdown output for safe sharing
io-seeker report.txt --format markdown --defang -o report.md

# Write to a file instead of stdout (stdout is the default)
io-seeker report.txt -o /path/to/iocs.json --format json

# Try it instantly with a built-in sample
io-seeker --demo

# Scan printable strings inside binaries/dumps (opt-in; raw scan is the default)
io-seeker malware.exe --strings
io-seeker malware.exe --strings --min-len 6
io-seeker malware.exe --strings --utf16
```

## Example output

Plain output is grouped by indicator type and annotated with a heuristic
`[tag]` for indicators worth a closer look (`[defanged]`, `[ip_url]`,
`[external]`, `[local]`):

```
$ io-seeker --demo
URLs (3)
  http://198.51.100.20/gate    x1  [ip_url]
  http://bad.test/path         x1  [defanged]
  https://evil.example/beacon  x1  [defanged]

Domains (2)
  evil.example  x2  [defanged]
  bad.test      x1  [defanged]

Email addresses (1)
  hunter@evil.example  x1  [defanged]

IPv4 (2)
  203.0.113.42   x2  [external]
  198.51.100.20  x1  [external]

IPv6 (1)
  2001:db8::1  x1  [external]

SHA-256 (1)
  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  x1

SHA-1 (1)
  da39a3ee5e6b4b0d3255bfef95601890afd80709  x1

MD5 (1)
  d41d8cd98f00b204e9800998ecf8427e  x1
```

The `suspicion` tags are deterministic, offline heuristics (not reputation
verdicts): `defanged` (obfuscated in the source), `ip_url` (URL host is a raw
IPv4), `external` (public routable IP), `local` (private/loopback/link-local IP).
Hash-only rows have no tag.

### Markdown report for pasting into tickets or chat

`--format markdown` (`md`) produces a self-contained report with source,
generation time, tool version, a summary table, and grouped indicator tables:

```md
# IOC Report

| Field | Value |
|---|---|
| Source | `report.txt` |
| Generated (UTC) | `2026-12-21T23:49:49Z` |
| Tool | io-seeker `0.4.0` |
| Unique indicators | 12 |
| Defanged | yes |

> Suspicion labels are offline heuristics, not reputation verdicts. Validate
> indicators before blocking or acting on them. ...

## URLs

| Indicator | Hits | Suspicion |
|---|---:|---|
| `hxxps://evil[.]example/beacon` | 1 | defanged |
```

## Documentation and handling practices

The report format is designed with common Australian Government / ASD ACSC
incident-response and event-logging documentation practices in mind:

- **Time:** generation time is recorded in UTC using ISO 8601
  (`YYYY-MM-DDTHH:MM:SSZ`).
- **Provenance:** the input source and tool version are recorded in the report.
- **Confidence vs. verdict:** `suspicion` labels are offline heuristics; the
  report states they are not reputation verdicts and must be validated before
  blocking or actioning.
- **Safe sharing:** `--defang` obfuscates indicators (`hxxps://`, `[.]`, `[@]`,
  `[:]`) so a report can be pasted into documentation without creating live
  links; the report states to handle it per your organisation's
  classification/TLP requirements.
- **Evidence handling:** inputs are opened read-only and never modified; write
  reports to a separate file with `-o`.

This tool supports documentation; it does not replace your organisation's
incident-response plan, classification markings, or reporting obligations.

JSON:

```json
[
  { "kind": "url", "value": "https://evil.example/a", "count": 1, "suspicion": "defanged" },
  { "kind": "ipv4", "value": "1.2.3.4", "count": 1, "suspicion": "external" }
]
```

## Binary / strings mode

By default the scanner reads raw bytes (unchanged in 0.5.0). For binaries, memory
dumps, firmware, or other files with binary noise, `--strings` extracts printable
strings first and scans those instead:

- `--strings` — extract runs of printable ASCII (default min length 4).
- `--min-len <N>` — minimum string length (default 4).
- `--utf16` — also detect UTF-16LE/BE strings (e.g. PowerShell logs, Windows
  event logs, registry exports), which the raw scanner does not match.

The scan mode is recorded in Markdown reports (e.g. `strings (min_len=4, utf16=false)`).

## Design notes

- **Bounded memory:** input is streamed in 4 MiB chunks with a 128-byte overlap
  window so matches spanning chunk boundaries are detected exactly once. No file
  is fully mapped, so there is no `unsafe` and no risk of `SIGBUS` on truncated
  files.
- **Parallelism:** directory scans run across CPU cores with `rayon`.
- **Linear-time regexes:** uses `regex`'s guaranteed-linear automata, no
  backtracking.
- **Stable output:** results are sorted by hit count, then kind, then value.

## Build & test

```sh
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## License

MIT — see [LICENSE](LICENSE).

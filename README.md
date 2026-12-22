# io-seeker

[![CI](https://github.com/aZtech0x/io-seeker/actions/workflows/ci.yml/badge.svg)](https://github.com/aZtech0x/io-seeker/actions/workflows/ci.yml)
[![Release](https://github.com/aZtech0x/io-seeker/actions/workflows/release.yml/badge.svg)](https://github.com/aZtech0x/io-seeker/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/aZtech0x/io-seeker)](https://github.com/aZtech0x/io-seeker/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg)](https://www.rust-lang.org)

io-seeker pulls Indicators of Compromise (IOCs) out of text, files, or a directory
full of them. Point it at a threat report, a log file, or a pcap, and it finds the
URLs, domains, IPs and hashes, tidies up things like `hxxps://evil[.]example`, and
tells you how many times each one shows up.

It's a single Rust binary with no runtime dependencies. It reads files in chunks
so it won't blow up on large inputs, and it never modifies what you give it.

## What it finds

| Type | Example |
|---|---|
| IPv4 address | `192.168.1.1` |
| IPv4 with port | `203.0.113.9:8080` |
| IPv6 address | `2001:db8::1` |
| Domain | `evil.example` |
| Email address | `hunter@evil.example` |
| URL | `https://evil.example/payload?x=1` |
| CVE | `CVE-2021-44228` |
| JA3 fingerprint (PCAP) | `6169fabc98e3e6c9690301eaf306d632` |
| MD5 hash | `d41d8cd98f00b204e9800998ecf8427e` |
| SHA-1 hash | `da39a3ee5e6b4b0d3255bfef95601890afd80709` |
| SHA-256 hash | `e3b0c44298fc1c149afbf4c8996fb924...` |

Defanged indicators are turned back into their real form before they're counted.
That covers `hxxp://` / `hxxps://`, `[.]`, `[:]`, `(.)`, `[dot]`, `(dot)`, `[@]`
and `[at]`, and it's case-insensitive, so `HXXPS://Evil[.]Example` is handled too.

Domains are checked against a list of common TLDs, so filenames like `report.txt`
or `script.py` don't end up reported as domains. The scheme and host of URLs are
lowercased before counting, so `https://EVIL.example/Path` and
`https://evil.example/Path` count as one indicator (the path keeps its case).
Tor `.onion` addresses are reported as domains.

## Install

Prebuilt binaries for Linux (x86_64, aarch64), macOS (Intel, Apple Silicon) and
Windows are on the [releases page](https://github.com/aZtech0x/io-seeker/releases).
For example on Linux:

```sh
tar -xzf io-seeker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 io-seeker /usr/local/bin/io-seeker
```

Or build from source with Cargo:

```sh
cargo install --git https://github.com/aZtech0x/io-seeker.git
```

## Try it

No setup needed to see what it does:

```sh
io-seeker --demo
```

That runs a built-in sample of defanged indicators and prints the result.

## How to use it

```sh
# Scan a single file
io-seeker report.txt

# Scan a directory recursively (files are scanned in parallel)
io-seeker ./samples

# Pipe something in
cat report.txt | io-seeker
grep -i "blocked" firewall.log | io-seeker

# Pick a different output format
io-seeker report.txt --format json
io-seeker report.txt --format csv

# Write to a file instead of the terminal
io-seeker report.txt --format markdown -o report.md
```

## Example output

By default you get a grouped list, with a tag next to indicators worth a closer
look:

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

The tags are quick, offline guesses — they're not a reputation lookup:

- `defanged` — it was obfuscated in the source, usually a sign it came from intel.
- `ip_url` — the URL points at a raw IP address rather than a name.
- `external` — a public, routable IP.
- `local` — a private, loopback, link-local or otherwise non-routable IP.

Hashes don't get a tag.

## Use cases

A few ways people tend to use it:

**Pull IOCs out of a threat report or blog post**

```sh
io-seeker threat-report.txt
```

Or pipe a webpage straight in:

```sh
curl -s https://example.com/blog/post | io-seeker
```

**Get a shareable report for a ticket or chat**

`--format markdown` produces a self-contained report — source, time, version, a
summary table and grouped indicator tables — that you can paste into Jira, Slack
or a document.

```sh
io-seeker incident-notes.txt --format markdown -o report.md
```

And if the report is going somewhere it might be clicked, `--defang` rewrites the
indicators back to `hxxps://` and `[.]` form:

```sh
io-seeker incident-notes.txt --format markdown --defang -o report.md
```

**Scan a pcap for indicators**

Point it at a classic (libpcap) capture and it reads the protocol fields directly
as well as the payloads — so you get IPs from the IP headers, DNS queries and
answers, the `Host` + path of HTTP requests, the SNI hostname from TLS
handshakes and a JA3 TLS fingerprint, not just whatever happens to appear as text:

```sh
io-seeker capture.pcap
io-seeker capture.pcap --pcap          # force PCAP parsing
io-seeker capture.pcap --pcap-protocols dns,http   # only these layers
```

PCAP files are detected automatically by their magic bytes, so the flag isn't
usually needed. It supports Ethernet (with optional VLAN), raw IP, and Linux
cooked captures, over IPv4/IPv6 and TCP/UDP. Both classic PCAP and PCAPNG are
supported. TCP segments are reassembled per flow (in sequence order) before
inspection, so a request split across packets is still reconstructed.

By default every layer is extracted (IP addresses, DNS, HTTP, TLS SNI + JA3) and any
payload a protocol parser doesn't consume is passed to the normal text scanner.
`--pcap-protocols` narrows this to specific layers (`ip`, `dns`, `http`, `tls`);
when set, unselected protocols aren't text-scanned either.

JA3 is an MD5 fingerprint of the TLS ClientHello (`version,ciphers,extensions,
curves,point_formats`, with GREASE values ignored). It's reported as a `ja3`
indicator and can be filtered with `--only ja3`.

To see the conversations instead of the indicators, use `--flows` — it prints a
per-flow summary (proto, source/destination endpoints, packet and byte counts):

```sh
io-seeker capture.pcap --flows
# TCP  192.168.1.5:50001  ->  203.0.113.50:80   (4 pkts, 712 bytes)
# UDP  192.168.1.5:50000  ->  8.8.8.8:53        (1 pkts, 30 bytes)
```

**Filter the results**

Once you've got a mix of indicator types, narrow things down from the CLI:

```sh
io-seeker report.txt --only url,domain     # just URLs and domains
io-seeker report.txt --exclude domain,email # everything except domains/emails
io-seeker report.txt --min-count 2          # only anything seen 2+ times
```

**Dig IOCs out of a binary or memory dump**

Most of a binary is noise, so `--strings` extracts printable strings first and
scans those:

```sh
io-seeker malware.exe --strings

# ignore short junk strings
io-seeker malware.exe --strings --min-len 6

# also pick up UTF-16 text (Windows logs, PowerShell transcripts, registry exports)
io-seeker malware.exe --strings --utf16
```

**Feed results into something else**

`--format json` gives you a clean array you can hand to `jq` or a script:

```sh
io-seeker report.txt --format json | jq '.[] | .value'
```

## Flags

| Flag | What it does |
|---|---|
| `--demo` | Scan a built-in sample instead of a file |
| `-f, --format <FORMAT>` | `plain` (default), `json`, `csv`, or `markdown` (alias `md`) |
| `-o, --output <FILE>` | Write to a file instead of stdout |
| `--defang` | Rewrite indicators in plain/markdown output so they're safe to share |
| `--strings` | Extract printable strings first, then scan those |
| `--min-len <N>` | Minimum string length for `--strings` (default 4) |
| `--utf16` | Also detect UTF-16LE/BE strings (needs `--strings`) |
| `--pcap` | Parse a PCAP/PCAPNG capture and extract protocol-level IOCs |
| `--pcap-protocols <LAYERS>` | Restrict PCAP extraction to `ip`, `dns`, `http`, `tls` (default: all) |
| `--flows` | Print a per-flow (TCP/UDP) summary instead of IOCs |
| `--only <TYPE,...>` | Keep only these IOC types (e.g. `--only url,domain`) |
| `--exclude <TYPE,...>` | Drop these IOC types (e.g. `--exclude domain,email`) |
| `--min-count <N>` | Drop indicators seen fewer than N times |
| `--no-refang` | Keep indicators exactly as written instead of refanging |

## Reports and safe handling

The markdown report is put together with incident-handling documentation in mind:

- Times are recorded in UTC, ISO 8601 (`YYYY-MM-DDTHH:MM:SSZ`).
- The input source and tool version are included so the report stands on its own.
- Tags are clearly labelled as heuristics, not verdicts — validate before you block
  or act on anything.
- `--defang` keeps indicators from being live links when a report is shared, and
  the report reminds the reader to handle it per their organisation's
  classification requirements.
- Inputs are opened read-only and never changed.
- `--strings` mode is noted in the report metadata.

This tool helps with documentation; it doesn't replace your organisation's
incident response plan or reporting obligations.

## Build it yourself

```sh
cargo build --release     # binary at target/release/io-seeker
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Contributing

Issues and PRs are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).

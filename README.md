# io-seeker

Fast, safe, multi-threaded **Indicator of Compromise (IOC) extractor** written in Rust.

`io-seeker` scans text, files, or directories (or piped stdin) and extracts common
IOCs, refanging common threat-report obfuscation (e.g. `hxxps://evil[.]example`),
counting each unique indicator.

## Indicators detected

| Type | Example |
|---|---|
| IPv4 address | `192.168.1.1` |
| URL | `https://evil.example/payload?x=1` |
| MD5 hash | `d41d8cd98f00b204e9800998ecf8427e` |
| SHA-256 hash | `e3b0c44298fc1c149afbf4c8996fb924...` |

**Refanging:** `hxxp://` / `hxxps://`, `[.]`, `[:]`, `(.)` are normalized back to
their real form before deduplication.

## Usage

```sh
# Scan a file
io-seeker report.txt

# Scan a directory recursively
io-seeker ./samples

# Read from stdin
cat report.txt | io-seeker

# Output formats: plain (default), json, csv
io-seeker report.txt --format json
io-seeker report.txt --format csv

# Write to a file instead of stdout (stdout is the default)
io-seeker report.txt -o /path/to/iocs.json --format json

# Try it instantly with a built-in sample
io-seeker --demo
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

IPv4 (2)
  203.0.113.42   x2  [external]
  198.51.100.20  x1  [external]

SHA-256 (1)
  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  x1

MD5 (1)
  d41d8cd98f00b204e9800998ecf8427e  x1
```

The `suspicion` tags are deterministic, offline heuristics (not reputation
verdicts): `defanged` (obfuscated in the source), `ip_url` (URL host is a raw
IPv4), `external` (public IPv4), `local` (private/loopback/link-local IPv4).
Hash-only rows have no tag.

JSON:

```json
[
  { "kind": "url", "value": "https://evil.example/a", "count": 1, "suspicion": "defanged" },
  { "kind": "ipv4", "value": "1.2.3.4", "count": 1, "suspicion": "external" }
]
```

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

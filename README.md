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

# Try it instantly with a built-in sample
io-seeker --demo
```

## Example output

```
$ echo 'visit hxxps://evil[.]example/a and 1.2.3.4' | io-seeker
[url] https://evil.example/a (hits: 1)
[ipv4] 1.2.3.4 (hits: 1)
```

JSON:

```json
[
  { "kind": "url", "value": "https://evil.example/a", "count": 1 },
  { "kind": "ipv4", "value": "1.2.3.4", "count": 1 }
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

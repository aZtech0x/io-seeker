use crate::models::{ExtractedIoc, IocType, Suspicion};
use anyhow::{Context, Result};
use rayon::prelude::*;
use regex::bytes::Regex;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;

/// Chunk size used when streaming a file. Peak memory stays roughly this size.
const CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Bytes carried from the end of one chunk into the next so a match that
/// straddles a chunk boundary (e.g. a 64-char SHA256) is still detected.
const OVERLAP_BYTES: usize = 128;

struct Patterns {
    ipv4: Regex,
    sha256: Regex,
    md5: Regex,
    url: Regex,
    url_defanged: Regex,
}

/// Aggregated hit data for one unique `(kind, value)` indicator.
#[derive(Debug, Default, Clone, Copy)]
struct Hit {
    count: usize,
    defanged: bool,
}

impl Hit {
    fn merge(&mut self, other: Hit) {
        self.count += other.count;
        self.defanged |= other.defanged;
    }
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        ipv4: Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        )
        .unwrap(),
        sha256: Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap(),
        md5: Regex::new(r"\b[a-fA-F0-9]{32}\b").unwrap(),
        url: Regex::new(r#"\b(?:https?|hxxps?)://[^\s\x00-\x1f"'<>]+"#).unwrap(),
        // Only match schemas with a bracketed separator (e.g. `hxxp[:]//`) so
        // normal URLs are not double-counted by both patterns.
        url_defanged: Regex::new(r#"\b(?:https?|hxxps?)\[:\]+/+[^\s\x00-\x1f"'<>]+"#).unwrap(),
    })
}

/// Auto-detects whether input is stdin, a single file, or a directory
pub fn scan_target(target: Option<&Path>) -> Result<Vec<ExtractedIoc>> {
    let mut counts: HashMap<(IocType, String), Hit> = HashMap::new();

    match target {
        None => {
            // With no target we read from stdin. If stdin is an interactive
            // terminal (i.e. nothing is piped in), reading would block forever,
            // so bail with a helpful message instead of hanging silently.
            if io::stdin().is_terminal() {
                anyhow::bail!(
                    "no target given and stdin is a terminal; provide a file/directory path or pipe input (e.g. `cat file | io-seeker`)"
                );
            }
            // Stream piped stdin through the bounded chunk scanner.
            let stdin = io::stdin();
            let mut locked = stdin.lock();
            merge_counts(&mut counts, scan_reader(&mut locked)?);
        }
        Some(path) if path.is_file() => {
            merge_counts(&mut counts, scan_file(path)?);
        }
        Some(path) if path.is_dir() => {
            let files: Vec<PathBuf> = WalkDir::new(path)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path())
                .collect();

            // Scan all files across CPU cores in parallel
            let results: Vec<HashMap<(IocType, String), Hit>> = files
                .par_iter()
                .filter_map(|file| scan_file(file).ok())
                .collect();

            for map in results {
                merge_counts(&mut counts, map);
            }
        }
        Some(path) => anyhow::bail!("Target path does not exist: {}", path.display()),
    }

    Ok(finalize(counts))
}

/// Convert raw counts into the sorted, user-facing IOC list.
fn finalize(counts: HashMap<(IocType, String), Hit>) -> Vec<ExtractedIoc> {
    let mut list: Vec<ExtractedIoc> = counts
        .into_iter()
        .map(|((kind, value), hit)| {
            let suspicion = classify(kind, &value, hit.defanged);
            ExtractedIoc {
                kind,
                value,
                count: hit.count,
                suspicion,
            }
        })
        .collect();
    // Sort by highest hit count first, tie-break by kind name then value for stable output.
    list.sort_by_key(|ioc| (Reverse(ioc.count), ioc.kind.as_str(), ioc.value.clone()));
    list
}

/// Deterministic, offline heuristic classification of an indicator.
fn classify(kind: IocType, value: &str, defanged: bool) -> Suspicion {
    // Defanged indicators came from obfuscated intel and are the most notable.
    if defanged {
        return Suspicion::Defanged;
    }
    match kind {
        IocType::Ipv4 => {
            if is_local_ipv4(value) {
                Suspicion::Local
            } else {
                Suspicion::External
            }
        }
        IocType::Url => {
            if url_host_is_ipv4(value) {
                Suspicion::IpUrl
            } else {
                Suspicion::None
            }
        }
        _ => Suspicion::None,
    }
}

/// True for private, loopback, link-local, and other non-routable IPv4 literals.
fn is_local_ipv4(value: &str) -> bool {
    let mut parts = value.split('.');
    let (Some(a), Some(b), Some(_c), Some(_d)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Ok(a), Ok(b)) = (a.parse::<u8>(), b.parse::<u8>()) else {
        return false;
    };
    matches!(
        (a, b),
        (10, _) | (172, 16..=31) | (192, 168) | (127, _) | (169, 254) | (0, _)
    )
}

/// True when a URL's host is a raw IPv4 address (e.g. `http://1.2.3.4/x`).
fn url_host_is_ipv4(value: &str) -> bool {
    let rest = match value.split_once("://") {
        Some((_scheme, rest)) => rest,
        None => return false,
    };
    // Authority ends at the first path/query/fragment separator.
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = host_port
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(host_port);
    let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    host.split('.').count() == 4
        && host
            .split('.')
            .all(|o| !o.is_empty() && o.parse::<u8>().is_ok())
}

/// Built-in sample text used by `--demo` so the tool can be tried without input.
pub const DEMO_TEXT: &str = "\
C2 server: hxxps://evil[.]example/beacon
Backup:    http://198.51.100.20/gate
IP:        203.0.113.42
IP:        203.0.113.42
Malware MD5: d41d8cd98f00b204e9800998ecf8427e
Payload SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Email contact: hunter@evil[.]example
Bracketed web: hxxp[:]//bad[.]test/path
";

/// Scan the built-in sample, returning the same sorted summary as `scan_target`.
pub fn scan_demo() -> Vec<ExtractedIoc> {
    finalize(scan_bytes(DEMO_TEXT.as_bytes()))
}

fn scan_file(path: &Path) -> Result<HashMap<(IocType, String), Hit>> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(HashMap::new());
    }
    let mut reader = io::BufReader::with_capacity(CHUNK_BYTES, file);
    scan_reader(&mut reader)
}

/// Scan an arbitrary byte stream in bounded chunks, carrying an overlap window
/// across boundaries so matches split between chunks are not detected twice and
/// not lost. No `unsafe`.
fn scan_reader<R: Read>(reader: &mut R) -> Result<HashMap<(IocType, String), Hit>> {
    let mut counts = HashMap::new();
    let mut chunk = vec![0u8; CHUNK_BYTES];
    let mut carry: Vec<u8> = Vec::with_capacity(OVERLAP_BYTES);

    // Absolute stream offset of the start of `carry`. Together with the carry
    // length this tells us which matches were already visible in a prior window.
    let mut carry_start: u64 = 0;
    let mut previous_end: u64 = 0;

    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }

        let mut window = Vec::with_capacity(carry.len() + read);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&chunk[..read]);

        // A match is counted in this window only if it was not fully contained
        // in the previous window. The previous window ended at `previous_end`
        // (absolute). Match absolute span is [carry_start + start, carry_start + end).
        // It is new iff it ends beyond `previous_end`.
        merge_counts(&mut counts, scan_slice(&window, carry_start, previous_end));

        previous_end = carry_start + window.len() as u64;

        // Keep the tail as overlap for the next chunk, but only the last
        // `OVERLAP_BYTES` so memory stays bounded.
        let tail_start = window.len().saturating_sub(OVERLAP_BYTES);
        carry_start += tail_start as u64;
        carry.clear();
        carry.extend_from_slice(&window[tail_start..]);
    }

    Ok(counts)
}

#[cfg_attr(not(test), allow(dead_code))]
fn scan_bytes(data: &[u8]) -> HashMap<(IocType, String), Hit> {
    // Whole-buffer scan: every match is new (previous_end = 0).
    scan_slice(data, 0, 0)
}

/// Scan `data`, which starts at absolute stream offset `base`, counting only
/// matches whose absolute end offset is greater than `previous_end` (i.e. they
/// were not already fully contained in a previously scanned window).
fn scan_slice(data: &[u8], base: u64, previous_end: u64) -> HashMap<(IocType, String), Hit> {
    let p = patterns();
    let mut local_counts: HashMap<(IocType, String), Hit> = HashMap::new();

    let rules = [
        (IocType::Url, &p.url, false),
        (IocType::Url, &p.url_defanged, true),
        (IocType::Sha256, &p.sha256, false),
        (IocType::Md5, &p.md5, false),
        (IocType::Ipv4, &p.ipv4, false),
    ];

    for (kind, regex, is_defanged_pattern) in rules {
        for mat in regex.find_iter(data) {
            let abs_end = base + mat.end() as u64;
            if abs_end <= previous_end {
                continue;
            }
            let raw_bytes = mat.as_bytes();
            let raw_str = String::from_utf8_lossy(raw_bytes);
            // Defanged if it came from the bracketed-scheme pattern or the text
            // itself carried an obfuscation marker.
            let defanged = is_defanged_pattern || is_defanged_text(&raw_str);
            let value = refang(&raw_str);
            local_counts
                .entry((kind, value))
                .or_default()
                .merge(Hit { count: 1, defanged });
        }
    }
    local_counts
}

/// Detect common defanging markers in raw matched text.
fn is_defanged_text(raw: &str) -> bool {
    raw.contains("[.]") || raw.contains("[:]") || raw.contains("(.)") || raw.contains("hxxp")
}

/// Undo common IOC defanging used in threat reports: hxxp -> http, [.] -> ., and
/// bracketed separators like `[:]`.
fn refang(raw: &str) -> String {
    // Normalize bracketed separators first so `hxxp[:]//` becomes `hxxp://`
    // before the scheme replacement runs.
    raw.replace("[.]", ".")
        .replace("[:]", ":")
        .replace("(.)", ".")
        .replace("[://]", "://")
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
}

fn merge_counts(
    master: &mut HashMap<(IocType, String), Hit>,
    batch: HashMap<(IocType, String), Hit>,
) {
    for (key, hit) in batch {
        master.entry(key).or_default().merge(hit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refangs_common_defanging() {
        assert_eq!(refang("hxxps://evil[.]example/a"), "https://evil.example/a");
        assert_eq!(refang("hxxp[:]//bad(.)test"), "http://bad.test");
    }

    #[test]
    fn detects_ipv4_and_hashes() {
        let data = b"ip 192.168.1.1 sha256 ";
        let found = scan_bytes(data);
        assert!(found.contains_key(&(IocType::Ipv4, "192.168.1.1".to_string())));

        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        let found = scan_bytes(md5.as_bytes());
        assert!(found.contains_key(&(IocType::Md5, md5.to_string())));
    }

    #[test]
    fn sha256_not_reported_as_md5() {
        let sha = "a".repeat(64);
        let found = scan_bytes(sha.as_bytes());
        assert!(found.contains_key(&(IocType::Sha256, sha.clone())));
        assert!(!found.keys().any(|(kind, _)| *kind == IocType::Md5));
    }

    #[test]
    fn ipv4_boundary_does_not_match_longer_octet() {
        let found = scan_bytes(b"1.2.3.456");
        assert!(!found.contains_key(&(IocType::Ipv4, "1.2.3.4".to_string())));
    }

    #[test]
    fn counts_repeated_values() {
        let found = scan_bytes(b"1.2.3.4 1.2.3.4 1.2.3.4");
        let hit = found.get(&(IocType::Ipv4, "1.2.3.4".to_string()));
        assert_eq!(hit.map(|h| h.count), Some(3));
    }

    #[test]
    fn demo_extracts_expected_indicators() {
        let iocs = scan_demo();
        assert!(
            iocs.iter()
                .any(|i| i.kind == IocType::Url && i.value == "https://evil.example/beacon")
        );
        assert!(
            iocs.iter()
                .any(|i| i.kind == IocType::Ipv4 && i.value == "203.0.113.42" && i.count == 2)
        );
    }

    #[test]
    fn hash_spanning_chunk_boundary_counted_once() {
        // Build a stream slightly larger than CHUNK_BYTES with a SHA256 placed
        // so it straddles the boundary, then scan it through scan_reader.
        let sha = "b".repeat(64);
        let mut data = Vec::new();
        data.extend(std::iter::repeat_n(b'x', CHUNK_BYTES - 11));
        data.push(b' ');
        data.extend_from_slice(sha.as_bytes());
        data.push(b' ');
        data.extend(std::iter::repeat_n(b'y', CHUNK_BYTES + 10));

        let mut cursor = std::io::Cursor::new(data);
        let found = scan_reader(&mut cursor).unwrap();
        assert_eq!(found.get(&(IocType::Sha256, sha)).map(|h| h.count), Some(1));
    }

    #[test]
    fn classifies_ipv4_local_vs_external() {
        assert!(is_local_ipv4("10.0.0.5"));
        assert!(is_local_ipv4("192.168.1.1"));
        assert!(is_local_ipv4("127.0.0.1"));
        assert!(!is_local_ipv4("8.8.8.8"));
        assert_eq!(classify(IocType::Ipv4, "10.0.0.5", false), Suspicion::Local);
        assert_eq!(
            classify(IocType::Ipv4, "8.8.8.8", false),
            Suspicion::External
        );
    }

    #[test]
    fn classifies_defanged_overrides_other_labels() {
        assert_eq!(
            classify(IocType::Ipv4, "8.8.8.8", true),
            Suspicion::Defanged
        );
    }

    #[test]
    fn classifies_url_with_raw_ip_host() {
        assert!(url_host_is_ipv4("http://1.2.3.4/x"));
        assert!(!url_host_is_ipv4("http://example.com/x"));
        assert_eq!(
            classify(IocType::Url, "http://1.2.3.4/x", false),
            Suspicion::IpUrl
        );
    }

    #[test]
    fn defanged_scan_marks_suspicion() {
        let iocs = scan_demo();
        let url = iocs
            .iter()
            .find(|i| i.value == "https://evil.example/beacon")
            .unwrap();
        assert_eq!(url.suspicion, Suspicion::Defanged);
    }
}

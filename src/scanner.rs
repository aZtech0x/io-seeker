use crate::models::{ExtractedIoc, IocType, Suspicion};
use crate::pcap;
use anyhow::{Context, Result};
use rayon::prelude::*;
use regex::bytes::Regex;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;

/// Chunk size used when streaming a file. Peak memory stays roughly this size.
const CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Bytes carried from the end of one chunk into the next so a match that
/// straddles a chunk boundary (e.g. a 64-char SHA256) is still detected.
const OVERLAP_BYTES: usize = 128;

/// How input bytes are turned into text before IOC matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    /// Scan the raw bytes as-is (the default; unchanged behaviour).
    Raw,
    /// Extract printable strings first, then scan those.
    Strings { min_len: usize, utf16: bool },
    /// Parse a classic PCAP capture and extract protocol-level indicators
    /// (DNS, HTTP, TLS SNI) plus scan the application payloads.
    Pcap,
}

struct Patterns {
    ipv4: Regex,
    ipv4_defanged: Regex,
    ip_port: Regex,
    ipv6: Regex,
    domain: Regex,
    email: Regex,
    cve: Regex,
    sha256: Regex,
    sha1: Regex,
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
        ipv4_defanged: Regex::new(
            r"(?i)\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\[\.\]|\(\.\)|\[dot\])){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        )
        .unwrap(),
        // IPv4 with an explicit port, e.g. `203.0.113.9:8080`.
        ip_port: Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?):(\d{1,5})\b",
        )
        .unwrap(),
        // Candidate IPv6 token; validated/canonicalised via `Ipv6Addr` in `normalize`.
        ipv6: Regex::new(r"(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}").unwrap(),
        // Domain candidate with optional defanged separators; TLD is validated in `normalize`.
        domain: Regex::new(
            r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]|\(\.\)|\[dot\]))+[a-z]{2,24}\b",
        )
        .unwrap(),
        email: Regex::new(
            r"(?i)\b[a-z0-9._%+\-]+(?:@|\[@\]|\(at\)|\[at\])(?:[a-z0-9-]+(?:\.|\[\.\]|\(\.\)|\[dot\]))+[a-z]{2,24}\b",
        )
        .unwrap(),
        // CVE identifiers, e.g. CVE-2021-44228.
        cve: Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").unwrap(),
        sha256: Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap(),
        sha1: Regex::new(r"\b[a-fA-F0-9]{40}\b").unwrap(),
        md5: Regex::new(r"\b[a-fA-F0-9]{32}\b").unwrap(),
        url: Regex::new(r#"\b(?:https?|hxxps?)://[^\s\x00-\x1f"'<>]+"#).unwrap(),
        // Only match schemas with a bracketed separator (e.g. `hxxp[:]//`) so
        // normal URLs are not double-counted by both patterns.
        url_defanged: Regex::new(r#"\b(?:https?|hxxps?)\[:\]+/+[^\s\x00-\x1f"'<>]+"#).unwrap(),
    })
}

/// Curated set of real/reserved TLDs used to keep domain extraction from
/// flagging filenames (`.txt`, `.py`, `.md`, `.zip`, ...) as domains.
const ALLOWED_TLDS: &[&str] = &[
    "com",
    "net",
    "org",
    "edu",
    "gov",
    "mil",
    "int",
    "info",
    "biz",
    "name",
    "pro",
    "xyz",
    "online",
    "site",
    "club",
    "shop",
    "store",
    "app",
    "dev",
    "cloud",
    "tech",
    "website",
    "space",
    "host",
    "press",
    "link",
    "click",
    "work",
    "email",
    "support",
    "solutions",
    "services",
    "systems",
    "network",
    "digital",
    "agency",
    "company",
    "group",
    "global",
    "country",
    "city",
    "news",
    "media",
    "blog",
    "wiki",
    "page",
    "art",
    "design",
    "studio",
    "codes",
    "tools",
    "run",
    "market",
    "bid",
    "loan",
    "download",
    "review",
    "trade",
    "date",
    "party",
    "racing",
    "stream",
    "fun",
    "icu",
    "buzz",
    "rest",
    "cafe",
    "express",
    "fyi",
    "one",
    "cool",
    "life",
    "live",
    "love",
    "lol",
    "mom",
    "dad",
    "new",
    "now",
    "ooo",
    "pub",
    "rip",
    "team",
    "uno",
    "vip",
    "win",
    "top",
    "world",
    "today",
    "au",
    "nz",
    "us",
    "uk",
    "ca",
    "ie",
    "de",
    "fr",
    "es",
    "it",
    "pt",
    "nl",
    "be",
    "ch",
    "at",
    "se",
    "no",
    "fi",
    "dk",
    "pl",
    "cz",
    "sk",
    "hu",
    "ro",
    "bg",
    "gr",
    "tr",
    "ru",
    "ua",
    "by",
    "kz",
    "in",
    "pk",
    "bd",
    "lk",
    "sg",
    "my",
    "id",
    "th",
    "vn",
    "ph",
    "jp",
    "kr",
    "tw",
    "hk",
    "cn",
    "mo",
    "br",
    "ar",
    "cl",
    "co",
    "mx",
    "pe",
    "za",
    "ng",
    "ke",
    "eg",
    "il",
    "ae",
    "sa",
    "ir",
    "iq",
    "io",
    "ai",
    "gg",
    "to",
    "cc",
    "ws",
    "tv",
    "me",
    "onion",
    "example",
    "test",
    "invalid",
];

/// Auto-detects whether input is stdin, a single file, or a directory
pub fn scan_target(
    target: Option<&Path>,
    mode: ScanMode,
    refang: bool,
    protocols: pcap::Protocols,
) -> Result<Vec<ExtractedIoc>> {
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
            merge_counts(&mut counts, scan_reader(&mut locked, mode, refang)?);
        }
        Some(path) if path.is_file() => {
            merge_counts(&mut counts, scan_file(path, mode, refang, protocols)?);
        }
        Some(path) if path.is_dir() => {
            let mut files: Vec<PathBuf> = Vec::new();
            for entry in WalkDir::new(path) {
                match entry {
                    Ok(e) if e.file_type().is_file() => files.push(e.into_path()),
                    Ok(_) => {}
                    // Report directories we couldn't read rather than silently
                    // missing their contents.
                    Err(err) => eprintln!("io-seeker: skipped unreadable entry: {err}"),
                }
            }

            // Scan all files across CPU cores in parallel. Collect both hits and
            // any errors so unreadable files can be reported on stderr (keeping
            // stdout clean) after the parallel phase.
            let outcomes: Vec<Result<HashMap<(IocType, String), Hit>>> = files
                .par_iter()
                .map(|file| scan_file(file, mode, refang, protocols))
                .collect();
            for outcome in outcomes {
                match outcome {
                    Ok(map) => merge_counts(&mut counts, map),
                    Err(err) => eprintln!("io-seeker: skipped file: {err}"),
                }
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

/// Post-scan filtering: restrict by IOC type and/or minimum hit count.
#[derive(Debug, Default, Clone)]
pub struct Filter {
    /// If non-empty, keep only these IOC types.
    pub only: Vec<IocType>,
    /// Drop these IOC types.
    pub exclude: Vec<IocType>,
    /// Drop indicators with fewer than this many hits (0 = no minimum).
    pub min_count: usize,
}

/// Apply a [`Filter`] to a finished IOC list, preserving the existing order.
pub fn apply_filter(mut iocs: Vec<ExtractedIoc>, filter: &Filter) -> Vec<ExtractedIoc> {
    iocs.retain(|i| {
        if !filter.only.is_empty() && !filter.only.contains(&i.kind) {
            return false;
        }
        if filter.exclude.contains(&i.kind) {
            return false;
        }
        if filter.min_count > 0 && i.count < filter.min_count {
            return false;
        }
        true
    });
    iocs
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
        IocType::Ipv6 => {
            if is_local_ipv6(value) {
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
        IocType::IpPort => {
            let ip = value.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(value);
            if is_local_ipv4(ip) {
                Suspicion::Local
            } else {
                Suspicion::External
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

/// True for private, loopback, link-local, and other non-routable IPv6 literals.
fn is_local_ipv6(value: &str) -> bool {
    let Ok(ip) = value.parse::<Ipv6Addr>() else {
        return false;
    };
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (o[0] & 0xfe) == 0xfc // fc00::/7 unique local
        || (o[0] == 0xfe && (o[1] & 0xc0) == 0x80) // fe80::/10 link-local
        || (o[..10].iter().all(|&b| b == 0)
            && o[10] == 0xff
            && o[11] == 0xff
            && is_local_ipv4(&format!("{}.{}.{}.{}", o[12], o[13], o[14], o[15])))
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
IPv6:      2001:db8::1
Malware MD5: d41d8cd98f00b204e9800998ecf8427e
Payload SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Malware SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709
Email contact: hunter@evil[.]example
Bracketed web: hxxp[:]//bad[.]test/path
";

/// Scan the built-in sample, returning the same sorted summary as `scan_target`.
pub fn scan_demo() -> Vec<ExtractedIoc> {
    finalize(scan_bytes(DEMO_TEXT.as_bytes()))
}

fn scan_file(
    path: &Path,
    mode: ScanMode,
    refang: bool,
    protocols: pcap::Protocols,
) -> Result<HashMap<(IocType, String), Hit>> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(HashMap::new());
    }
    if is_pcap_mode(mode, path)? {
        return scan_pcap_file(path, refang, protocols);
    }
    let mut reader = io::BufReader::with_capacity(CHUNK_BYTES, file);
    scan_reader(&mut reader, mode, refang)
}

/// True when the mode is `Pcap`, or when the file starts with a PCAP magic
/// number (auto-detection), so a capture is handled correctly even without
/// passing `--pcap`.
fn is_pcap_mode(mode: ScanMode, path: &Path) -> Result<bool> {
    if matches!(mode, ScanMode::Pcap) {
        return Ok(true);
    }
    // In Raw mode, auto-detect a PCAP by its first four bytes.
    if matches!(mode, ScanMode::Raw) {
        let mut f = File::open(path)?;
        let mut head = [0u8; 4];
        let n = f.read(&mut head)?;
        return Ok(n == 4 && pcap::is_pcap(&head));
    }
    Ok(false)
}

/// Parse a PCAP file, merging protocol-field hits and scanning payloads.
fn scan_pcap_file(
    path: &Path,
    refang: bool,
    protocols: pcap::Protocols,
) -> Result<HashMap<(IocType, String), Hit>> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let findings = pcap::parse(file, protocols)?;
    let mut counts: HashMap<(IocType, String), Hit> = HashMap::new();
    for ((kind, value), count) in findings.hits {
        counts.entry((kind, value)).or_default().merge(Hit {
            count,
            defanged: false,
        });
    }
    // Also run the text scanner over each application payload for anything
    // the protocol parsers don't cover (e.g. URLs in SMTP or arbitrary data).
    for payload in &findings.payloads {
        merge_counts(&mut counts, scan_text(payload, 0, 0, false, refang));
    }
    Ok(counts)
}

/// Parse a PCAP file and return its per-flow packet/byte summary.
pub fn scan_pcap_flows(path: &Path) -> Result<Vec<pcap::Flow>> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let findings = pcap::parse(file, pcap::Protocols::all())?;
    Ok(findings.flow_list())
}

/// Scan an arbitrary byte stream in bounded chunks, carrying an overlap window
/// across boundaries so matches split between chunks are not detected twice and
/// not lost. No `unsafe`.
fn scan_reader<R: Read>(
    reader: &mut R,
    mode: ScanMode,
    refang: bool,
) -> Result<HashMap<(IocType, String), Hit>> {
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
        merge_counts(
            &mut counts,
            scan_slice(&window, carry_start, previous_end, mode, refang),
        );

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
    scan_slice(data, 0, 0, ScanMode::Raw, true)
}

/// Scan `data`, which starts at absolute stream offset `base`, counting only
/// matches whose absolute end offset is greater than `previous_end` (i.e. they
/// were not already fully contained in a previously scanned window).
fn scan_slice(
    data: &[u8],
    base: u64,
    previous_end: u64,
    mode: ScanMode,
    refang: bool,
) -> HashMap<(IocType, String), Hit> {
    match mode {
        ScanMode::Raw => scan_text(data, base, previous_end, false, refang),
        ScanMode::Strings { min_len, utf16 } => {
            let mut counts = HashMap::new();
            for extracted in extract_strings(data, min_len, utf16) {
                // String mode has no cross-chunk overlap semantics; each
                // extracted string is scanned independently and fully.
                merge_counts(&mut counts, scan_text(&extracted, 0, 0, true, refang));
            }
            counts
        }
        ScanMode::Pcap => {
            // PCAP is handled at the file level; scanning a raw slice as text
            // is the sensible fallback if this is ever reached directly.
            scan_text(data, base, previous_end, false, refang)
        }
    }
}

/// Core matcher over a text window. `strings_mode` relaxes the `\b` boundaries
/// to whitespace/edge boundaries so hostnames and URLs embedded in strings
/// (e.g. `host=evil[.]example`) are still found. When `refang` is false the raw
/// matched text is kept as-is instead of being de-obfuscated.
fn scan_text(
    data: &[u8],
    base: u64,
    previous_end: u64,
    strings_mode: bool,
    do_refang: bool,
) -> HashMap<(IocType, String), Hit> {
    let p = patterns();
    let mut local_counts: HashMap<(IocType, String), Hit> = HashMap::new();

    let rules = [
        (IocType::Url, &p.url, false),
        (IocType::Url, &p.url_defanged, true),
        (IocType::Domain, &p.domain, false),
        (IocType::Email, &p.email, false),
        (IocType::Cve, &p.cve, false),
        (IocType::IpPort, &p.ip_port, false),
        (IocType::Sha256, &p.sha256, false),
        (IocType::Sha1, &p.sha1, false),
        (IocType::Md5, &p.md5, false),
        (IocType::Ipv4, &p.ipv4, false),
        (IocType::Ipv4, &p.ipv4_defanged, true),
        (IocType::Ipv6, &p.ipv6, false),
    ];

    for (kind, regex, is_defanged_pattern) in rules {
        for mat in regex.find_iter(data) {
            let abs_end = base + mat.end() as u64;
            if abs_end <= previous_end {
                continue;
            }
            if strings_mode && !strings_boundaries_ok(data, mat.start(), mat.end(), kind) {
                continue;
            }
            if kind == IocType::Ipv6 && !ipv6_boundaries_ok(data, mat.start(), mat.end()) {
                continue;
            }
            let raw_str = String::from_utf8_lossy(mat.as_bytes());
            // Defanged if it came from the bracketed-scheme pattern or the text
            // itself carried an obfuscation marker.
            let defanged = is_defanged_pattern || is_defanged_text(&raw_str);
            let Some(value) = normalize(kind, &raw_str, do_refang) else {
                continue;
            };
            local_counts
                .entry((kind, value))
                .or_default()
                .merge(Hit { count: 1, defanged });
        }
    }
    local_counts
}

/// In strings mode, `\b` is too strict when an IOC is glued to punctuation in a
/// string (e.g. `host=evil.example`, `url: https://x/a`). A match is accepted
/// when it is not immediately embedded in a run of identifier characters
/// (letters/digits) — i.e. the character before/after is not alphanumeric.
/// URLs and emails are exempt from the left check because schemes/`@` already
/// delimit them.
fn strings_boundaries_ok(data: &[u8], start: usize, end: usize, kind: IocType) -> bool {
    let is_ident = |b: u8| b.is_ascii_alphanumeric();
    let left_ok = start == 0
        || match kind {
            IocType::Url | IocType::Email => true,
            _ => !is_ident(data[start - 1]),
        };
    let right_ok = end == data.len()
        || match kind {
            IocType::Url | IocType::Email => true,
            _ => !is_ident(data[end]),
        };
    left_ok && right_ok
}

/// Extract printable ASCII strings of at least `min_len` bytes from `data`.
/// When `utf16` is enabled, also detects UTF-16LE/BE text and returns it as
/// UTF-8 so the patterns can match it.
fn extract_strings(data: &[u8], min_len: usize, utf16: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if utf16 {
        extract_utf16(data, min_len, &mut out);
    }
    let mut run: Vec<u8> = Vec::new();
    for &b in data {
        if is_printable(b) {
            run.push(b);
        } else {
            if run.len() >= min_len {
                out.push(std::mem::take(&mut run));
            } else {
                run.clear();
            }
        }
    }
    if run.len() >= min_len {
        out.push(run);
    }
    out
}

fn is_printable(b: u8) -> bool {
    // Printable ASCII plus tab; exclude control bytes and the NUL bytes used by
    // UTF-16 so UTF-16 text is handled by the dedicated path.
    matches!(b, 0x20..=0x7e | b'\t')
}

/// Detect UTF-16LE or UTF-16BE runs and emit them as UTF-8 strings.
fn extract_utf16(data: &[u8], min_len: usize, out: &mut Vec<Vec<u8>>) {
    for big_endian in [false, true] {
        let mut decoded: Vec<u8> = Vec::new();
        let mut i = 0;
        while i + 1 < data.len() {
            let (lo, hi) = if big_endian {
                (data[i + 1], data[i])
            } else {
                (data[i], data[i + 1])
            };
            if hi == 0 && is_printable(lo) {
                decoded.push(lo);
            } else {
                if decoded.len() >= min_len {
                    out.push(std::mem::take(&mut decoded));
                } else {
                    decoded.clear();
                }
            }
            i += 2;
        }
        if decoded.len() >= min_len {
            out.push(decoded);
        }
    }
}

/// Validate and canonicalise a raw regex match for the given IOC type.
fn normalize(kind: IocType, raw: &str, do_refang: bool) -> Option<String> {
    let deobfuscate = |s: &str| {
        if do_refang { refang(s) } else { s.to_string() }
    };
    match kind {
        IocType::Url => {
            let v = deobfuscate(raw);
            let trimmed = trim_url_punctuation(&v);
            if trimmed.len() > 8 && trimmed.contains("://") {
                Some(canonicalise_url(trimmed))
            } else if !do_refang && raw.contains(":") {
                Some(raw.to_string())
            } else {
                None
            }
        }
        IocType::Ipv4 => {
            let v = deobfuscate(raw);
            if v.split('.').count() == 4 && v.split('.').all(|o| o.parse::<u8>().is_ok()) {
                Some(v)
            } else if !do_refang {
                // Without refanging the defanged form can't be dotted-quad
                // validated, but it matched the defanged IPv4 pattern, so keep
                // the raw text verbatim.
                Some(raw.to_string())
            } else {
                None
            }
        }
        IocType::Ipv6 => raw.parse::<Ipv6Addr>().ok().map(|ip| ip.to_string()),
        IocType::Cve => Some(raw.to_ascii_uppercase()),
        IocType::IpPort => {
            let v = deobfuscate(raw);
            let (ip, port) = v.rsplit_once(':')?;
            let port: u16 = port.parse().ok()?;
            if ip.split('.').count() == 4 && ip.split('.').all(|o| o.parse::<u8>().is_ok()) {
                Some(format!("{ip}:{port}"))
            } else if !do_refang {
                Some(raw.to_string())
            } else {
                None
            }
        }
        IocType::Domain => {
            let v = deobfuscate(raw).to_ascii_lowercase();
            if domain_tld_allowed(&v) {
                Some(v)
            } else if !do_refang {
                Some(raw.to_ascii_lowercase())
            } else {
                None
            }
        }
        IocType::Email => {
            let v = deobfuscate(raw).to_ascii_lowercase();
            let (local, domain) = v.rsplit_once('@')?;
            if !local.is_empty() && domain.contains('.') && domain_tld_allowed(domain) {
                Some(v)
            } else if !do_refang {
                Some(raw.to_ascii_lowercase())
            } else {
                None
            }
        }
        IocType::Sha256 | IocType::Sha1 | IocType::Md5 | IocType::Ja3 => {
            Some(raw.to_ascii_lowercase())
        }
    }
}

/// Lowercase the scheme and host of a URL so case-only variants dedupe to one
/// indicator, while leaving the path/query untouched (it can be case-sensitive).
fn canonicalise_url(v: &str) -> String {
    let Some((scheme, rest)) = v.split_once("://") else {
        return v.to_string();
    };
    let scheme = scheme.to_ascii_lowercase();
    // Authority ends at the first '/', '?' or '#'.
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    format!("{scheme}://{}{tail}", authority.to_ascii_lowercase())
}

fn domain_tld_allowed(domain: &str) -> bool {
    let Some(tld) = domain.rsplit('.').next() else {
        return false;
    };
    let tld = tld.to_ascii_lowercase();
    tld.starts_with("xn--") || ALLOWED_TLDS.contains(&tld.as_str())
}

/// Strip trailing sentence punctuation from an extracted URL, keeping balanced
/// trailing brackets (e.g. IPv6 host literals or parenthesised paths).
fn trim_url_punctuation(mut v: &str) -> &str {
    while let Some(last) = v.chars().last() {
        let trim = match last {
            '.' | ',' | ';' | ':' | '!' | '?' => true,
            ')' => v.matches(')').count() > v.matches('(').count(),
            ']' => v.matches(']').count() > v.matches('[').count(),
            '}' => v.matches('}').count() > v.matches('{').count(),
            _ => false,
        };
        if !trim {
            break;
        }
        v = &v[..v.len() - last.len_utf8()];
    }
    v
}

/// Reject partial IPv6 tokens (e.g. a match that starts mid-hex-run).
fn ipv6_boundaries_ok(data: &[u8], start: usize, end: usize) -> bool {
    let is_token = |b: u8| b.is_ascii_hexdigit() || b == b':';
    if start > 0 && is_token(data[start - 1]) {
        return false;
    }
    if end < data.len() && is_token(data[end]) {
        return false;
    }
    true
}

/// Detect common defanging markers in raw matched text.
fn is_defanged_text(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("[.]")
        || lower.contains("[:]")
        || lower.contains("(.)")
        || lower.contains("[dot]")
        || lower.contains("(dot)")
        || lower.contains("[@]")
        || lower.contains("[at]")
        || lower.contains("(at)")
        || lower.contains("hxxp")
}

/// Undo common IOC defanging used in threat reports, case-insensitively.
fn refang(raw: &str) -> String {
    let mut s = raw.to_string();
    for (from, to) in [
        ("[.]", "."),
        ("[:]", ":"),
        ("(.)", "."),
        ("[dot]", "."),
        ("(dot)", "."),
        ("[@]", "@"),
        ("[at]", "@"),
        ("(at)", "@"),
        ("[://]", "://"),
        ("hxxps://", "https://"),
        ("hxxp://", "http://"),
    ] {
        s = replace_ci(&s, from, to);
    }
    s
}

/// ASCII case-insensitive replacement (needle must be lowercase ASCII).
fn replace_ci(input: &str, needle: &str, replacement: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut last = 0;
    let mut search = 0;
    while let Some(found) = lower[search..].find(needle) {
        let pos = search + found;
        out.push_str(&input[last..pos]);
        out.push_str(replacement);
        last = pos + needle.len();
        search = last;
    }
    out.push_str(&input[last..]);
    out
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
        let found = scan_reader(&mut cursor, ScanMode::Raw, true).unwrap();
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

    #[test]
    fn detects_domains_and_emails_but_not_filenames() {
        let found =
            scan_bytes(b"evil[.]example hunter@evil[.]example app.evil.com report.txt script.py");
        assert!(found.contains_key(&(IocType::Domain, "evil.example".to_string())));
        assert!(found.contains_key(&(IocType::Domain, "app.evil.com".to_string())));
        assert!(found.contains_key(&(IocType::Email, "hunter@evil.example".to_string())));
        assert!(
            found
                .get(&(IocType::Domain, "evil.example".to_string()))
                .unwrap()
                .defanged
        );
        assert!(
            !found
                .keys()
                .any(|(k, v)| *k == IocType::Domain && (v == "report.txt" || v == "script.py"))
        );
    }

    #[test]
    fn detects_ipv6_and_sha1_and_rejects_non_ipv6_colons() {
        let found = scan_bytes(
            b"v6 2001:0DB8:0000:0000:0000:0000:0000:0001 sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709",
        );
        assert!(found.contains_key(&(IocType::Ipv6, "2001:db8::1".to_string())));
        assert!(found.contains_key(&(
            IocType::Sha1,
            "da39a3ee5e6b4b0d3255bfef95601890afd80709".to_string()
        )));

        let found = scan_bytes(b"time 12:34:56 mac aa:bb:cc:dd:ee:ff");
        assert!(!found.keys().any(|(k, _)| *k == IocType::Ipv6));
    }

    #[test]
    fn trims_trailing_url_punctuation() {
        let found = scan_bytes(b"visit https://evil.example/a)., next");
        assert!(found.contains_key(&(IocType::Url, "https://evil.example/a".to_string())));
    }

    #[test]
    fn detects_defanged_ipv4() {
        let found = scan_bytes(b"203[.]0[.]113[.]42");
        let hit = found
            .get(&(IocType::Ipv4, "203.0.113.42".to_string()))
            .unwrap();
        assert!(hit.defanged);
    }

    #[test]
    fn classifies_ipv6_local_vs_external() {
        assert!(is_local_ipv6("fe80::1"));
        assert!(is_local_ipv6("fd00::1"));
        assert!(!is_local_ipv6("2001:db8::1"));
        assert_eq!(classify(IocType::Ipv6, "fe80::1", false), Suspicion::Local);
        assert_eq!(
            classify(IocType::Ipv6, "2001:db8::1", false),
            Suspicion::External
        );
    }

    #[test]
    fn refang_is_case_insensitive() {
        assert_eq!(refang("HXXPS://Evil[.]Example"), "https://Evil.Example");
    }

    fn scan_strings(data: &[u8], min_len: usize, utf16: bool) -> HashMap<(IocType, String), Hit> {
        scan_slice(data, 0, 0, ScanMode::Strings { min_len, utf16 }, true)
    }

    #[test]
    fn strings_mode_finds_ioc_inside_binary() {
        // Binary padding with NULs/high bytes and a URL embedded in the middle.
        let mut data = vec![0u8; 64];
        data.extend_from_slice(b"\x00\x01\x02https://evil.example/beacon\x00\xff\xfe");
        data.extend(vec![0u8; 64]);

        // Raw mode sees it too, but strings mode should as well.
        let found = scan_strings(&data, 4, false);
        assert!(found.contains_key(&(IocType::Url, "https://evil.example/beacon".to_string())));
    }

    #[test]
    fn strings_mode_min_len_filters_short_runs() {
        // "1.2.3.4" is 7 chars; require min_len 8 so it is not extracted.
        let found = scan_strings(b"\x001.2.3.4\x00", 8, false);
        assert!(!found.keys().any(|(k, _)| *k == IocType::Ipv4));

        let found = scan_strings(b"\x001.2.3.4\x00", 4, false);
        assert!(found.contains_key(&(IocType::Ipv4, "1.2.3.4".to_string())));
    }

    #[test]
    fn strings_mode_decodes_utf16le() {
        // UTF-16LE encoding of "http://203.0.113.5/gate".
        let text = "http://203.0.113.5/gate";
        let mut data: Vec<u8> = vec![0xff, 0xfe]; // BOM (ignored as non-printable)
        for ch in text.bytes() {
            data.push(ch);
            data.push(0);
        }

        let found = scan_strings(&data, 4, true);
        assert!(found.contains_key(&(IocType::Url, "http://203.0.113.5/gate".to_string())));
    }

    #[test]
    fn strings_mode_off_by_default_in_raw() {
        // In raw mode UTF-16 text produces no matches; this documents the
        // default (unchanged) behaviour.
        let text = "http://203.0.113.5/gate";
        let mut data: Vec<u8> = Vec::new();
        for ch in text.bytes() {
            data.push(ch);
            data.push(0);
        }
        let found = scan_bytes(&data);
        assert!(!found.keys().any(|(k, _)| *k == IocType::Url));
    }

    #[test]
    fn strings_mode_handles_key_value_domains() {
        let found = scan_strings(b"host=evil.example\x00", 4, false);
        assert!(found.contains_key(&(IocType::Domain, "evil.example".to_string())));
    }

    #[test]
    fn filter_by_only_exclude_and_min_count() {
        let iocs = scan_demo();

        let only_urls = apply_filter(
            scan_demo(),
            &Filter {
                only: vec![IocType::Url],
                ..Default::default()
            },
        );
        assert!(!only_urls.is_empty());
        assert!(only_urls.iter().all(|i| i.kind == IocType::Url));

        let no_hash = apply_filter(
            scan_demo(),
            &Filter {
                exclude: vec![IocType::Md5, IocType::Sha1, IocType::Sha256],
                ..Default::default()
            },
        );
        assert!(
            !no_hash
                .iter()
                .any(|i| matches!(i.kind, IocType::Md5 | IocType::Sha1 | IocType::Sha256))
        );

        let min2 = apply_filter(
            iocs,
            &Filter {
                min_count: 2,
                ..Default::default()
            },
        );
        assert!(min2.iter().all(|i| i.count >= 2));
    }

    #[test]
    fn no_refang_keeps_raw_indicator() {
        // With refang disabled, the defanged IPv4 is kept verbatim rather than
        // being turned into a dotted quad.
        let data = b"203[.]0[.]113[.]42";
        let found = scan_slice(data, 0, 0, ScanMode::Raw, false);
        // The defanged IPv4 pattern still matches the raw text.
        assert!(found.contains_key(&(IocType::Ipv4, "203[.]0[.]113[.]42".to_string())));
    }

    #[test]
    fn detects_cves_and_normalises_case() {
        let found = scan_bytes(b"exploit for cve-2021-44228 and CVE-2022-1234");
        assert!(found.contains_key(&(IocType::Cve, "CVE-2021-44228".to_string())));
        assert!(found.contains_key(&(IocType::Cve, "CVE-2022-1234".to_string())));
    }

    #[test]
    fn detects_ip_with_port() {
        let found = scan_bytes(b"connect 203.0.113.9:8080 now");
        let hit = found
            .get(&(IocType::IpPort, "203.0.113.9:8080".to_string()))
            .unwrap();
        assert_eq!(hit.count, 1);
    }

    #[test]
    fn urls_dedupe_case_insensitively_on_host_but_keep_path_case() {
        let found = scan_bytes(b"http://EVIL.example/Path and http://evil.example/Path");
        let hit = found
            .get(&(IocType::Url, "http://evil.example/Path".to_string()))
            .unwrap();
        assert_eq!(hit.count, 2);
        assert!(
            !found
                .keys()
                .any(|(k, v)| *k == IocType::Url && v.contains("EVIL"))
        );
    }

    #[test]
    fn onion_addresses_are_detected_as_domains() {
        let addr = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        let found = scan_bytes(addr.as_bytes());
        assert!(found.contains_key(&(IocType::Domain, addr.to_string())));
    }
}

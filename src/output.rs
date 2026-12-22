use crate::models::{ExtractedIoc, IocType, OutputFormat};
use anyhow::{Context, Result};
use std::io::{self, BufWriter, Write};
use std::path::Path;

/// Metadata included in human-readable reports.
pub struct ReportMeta {
    pub source: String,
    pub generated_utc: String,
    pub tool_version: String,
    pub defang: bool,
    pub scan_mode: String,
}

const GROUPS: [(IocType, &str); 11] = [
    (IocType::Url, "URLs"),
    (IocType::Domain, "Domains"),
    (IocType::Email, "Email addresses"),
    (IocType::Ipv4, "IPv4"),
    (IocType::IpPort, "IPv4 with port"),
    (IocType::Ipv6, "IPv6"),
    (IocType::Ja3, "JA3 fingerprints"),
    (IocType::Cve, "CVEs"),
    (IocType::Sha256, "SHA-256"),
    (IocType::Sha1, "SHA-1"),
    (IocType::Md5, "MD5"),
];

/// Render to stdout (the default).
pub fn render(iocs: &[ExtractedIoc], format: &OutputFormat, meta: &ReportMeta) -> Result<()> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    render_to(&mut out, iocs, format, meta)?;
    out.flush()?;
    Ok(())
}

/// Render to a file at `path`, creating/truncating it.
pub fn render_file(
    iocs: &[ExtractedIoc],
    format: &OutputFormat,
    path: &Path,
    meta: &ReportMeta,
) -> Result<()> {
    let file = std::fs::File::create(path)
        .with_context(|| format!("Failed to create {}", path.display()))?;
    let mut out = BufWriter::new(file);
    render_to(&mut out, iocs, format, meta)?;
    out.flush()?;
    Ok(())
}

pub fn render_to<W: Write>(
    out: &mut W,
    iocs: &[ExtractedIoc],
    format: &OutputFormat,
    meta: &ReportMeta,
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, iocs)?;
            writeln!(out)?;
        }
        OutputFormat::Csv => {
            writeln!(out, "type,value,count,suspicion")?;
            for ioc in iocs {
                writeln!(
                    out,
                    "{},{},{},{}",
                    ioc.kind.as_str(),
                    csv_field(&ioc.value),
                    ioc.count,
                    ioc.suspicion.as_str()
                )?;
            }
        }
        OutputFormat::Plain => {
            render_plain(out, iocs, meta)?;
        }
        OutputFormat::Markdown => {
            render_markdown(out, iocs, meta)?;
        }
    }
    Ok(())
}

/// Render a PCAP per-flow summary (unidirectional TCP/UDP flows) to stdout.
pub fn render_flows(flows: &[crate::pcap::Flow], format: &OutputFormat) -> Result<()> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    render_flows_to(&mut out, flows, format)?;
    out.flush()?;
    Ok(())
}

/// Render a PCAP per-flow summary to `path`.
pub fn render_flows_file(
    flows: &[crate::pcap::Flow],
    format: &OutputFormat,
    path: &Path,
) -> Result<()> {
    let file = std::fs::File::create(path)
        .with_context(|| format!("Failed to create {}", path.display()))?;
    let mut out = BufWriter::new(file);
    render_flows_to(&mut out, flows, format)?;
    out.flush()?;
    Ok(())
}

pub fn render_flows_to<W: Write>(
    out: &mut W,
    flows: &[crate::pcap::Flow],
    format: &OutputFormat,
) -> Result<()> {
    match format {
        OutputFormat::Json => {
            #[derive(serde::Serialize)]
            struct FlowJson<'a> {
                proto: &'a str,
                src: &'a str,
                src_port: u16,
                dst: &'a str,
                dst_port: u16,
                packets: usize,
                bytes: usize,
            }
            let rows: Vec<FlowJson> = flows
                .iter()
                .map(|f| FlowJson {
                    proto: f.proto,
                    src: &f.src,
                    src_port: f.src_port,
                    dst: &f.dst,
                    dst_port: f.dst_port,
                    packets: f.packets,
                    bytes: f.bytes,
                })
                .collect();
            serde_json::to_writer_pretty(&mut *out, &rows)?;
            writeln!(out)?;
        }
        OutputFormat::Csv => {
            writeln!(out, "proto,src,src_port,dst,dst_port,packets,bytes")?;
            for f in flows {
                writeln!(
                    out,
                    "{},{},{},{},{},{},{}",
                    f.proto, f.src, f.src_port, f.dst, f.dst_port, f.packets, f.bytes
                )?;
            }
        }
        OutputFormat::Plain => {
            // Align source and destination endpoints into columns. IPv6
            // addresses are bracketed so the port separator is unambiguous.
            let endpoint = |ip: &str, port: u16| {
                if ip.contains(':') {
                    format!("[{ip}]:{port}")
                } else {
                    format!("{ip}:{port}")
                }
            };
            let srcs: Vec<String> = flows.iter().map(|f| endpoint(&f.src, f.src_port)).collect();
            let dsts: Vec<String> = flows.iter().map(|f| endpoint(&f.dst, f.dst_port)).collect();
            let sw = srcs.iter().map(|s| s.chars().count()).max().unwrap_or(0);
            for ((f, s), d) in flows.iter().zip(&srcs).zip(&dsts) {
                writeln!(
                    out,
                    "{:<3}  {:<sw$}  ->  {}  ({} pkts, {} bytes)",
                    f.proto,
                    s,
                    d,
                    f.packets,
                    f.bytes,
                    sw = sw
                )?;
            }
        }
        OutputFormat::Markdown => {
            writeln!(out, "# Flow Summary\n")?;
            writeln!(out, "| Proto | Source | Destination | Packets | Bytes |")?;
            writeln!(out, "|---|---|---|---:|---:|")?;
            for f in flows {
                writeln!(
                    out,
                    "| {} | `{}:{}` | `{}:{}` | {} | {} |",
                    f.proto, f.src, f.src_port, f.dst, f.dst_port, f.packets, f.bytes
                )?;
            }
        }
    }
    Ok(())
}

/// Grouped, human-readable plain output.
fn render_plain<W: Write>(out: &mut W, iocs: &[ExtractedIoc], meta: &ReportMeta) -> Result<()> {
    for (kind, label) in GROUPS {
        let group: Vec<&ExtractedIoc> = iocs.iter().filter(|i| i.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        writeln!(out, "{} ({})", label, group.len())?;
        let values: Vec<String> = group
            .iter()
            .map(|i| display_value(i, meta.defang))
            .collect();
        let width = values.iter().map(|v| v.chars().count()).max().unwrap_or(0);
        for (ioc, value) in group.iter().zip(values.iter()) {
            let pad = width - value.chars().count();
            let tag = if ioc.suspicion.is_interesting() {
                format!("  [{}]", ioc.suspicion.as_str())
            } else {
                String::new()
            };
            writeln!(out, "  {}{}  x{}{}", value, " ".repeat(pad), ioc.count, tag)?;
        }
        writeln!(out)?;
    }
    Ok(())
}

/// Markdown report suitable for pasting into tickets, chats, or documentation.
fn render_markdown<W: Write>(out: &mut W, iocs: &[ExtractedIoc], meta: &ReportMeta) -> Result<()> {
    writeln!(out, "# IOC Report\n")?;
    writeln!(out, "| Field | Value |")?;
    writeln!(out, "|---|---|")?;
    writeln!(out, "| Source | {} |", md_code(&meta.source))?;
    writeln!(
        out,
        "| Generated (UTC) | {} |",
        md_code(&meta.generated_utc)
    )?;
    writeln!(out, "| Tool | io-seeker {} |", md_code(&meta.tool_version))?;
    writeln!(out, "| Scan mode | {} |", md_code(&meta.scan_mode))?;
    writeln!(out, "| Unique indicators | {} |", iocs.len())?;
    writeln!(
        out,
        "| Defanged | {} |",
        if meta.defang { "yes" } else { "no" }
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "> Suspicion labels are offline heuristics, not reputation verdicts. \
         Validate indicators before blocking or acting on them. Handle this \
         report according to your organisation's classification/TLP requirements."
    )?;
    writeln!(out)?;

    writeln!(out, "## Summary\n")?;
    writeln!(out, "| Type | Unique indicators | Total hits |")?;
    writeln!(out, "|---|---:|---:|")?;
    for (kind, label) in GROUPS {
        let group: Vec<&ExtractedIoc> = iocs.iter().filter(|i| i.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        let total: usize = group.iter().map(|i| i.count).sum();
        writeln!(out, "| {} | {} | {} |", label, group.len(), total)?;
    }
    writeln!(out)?;

    for (kind, label) in GROUPS {
        let group: Vec<&ExtractedIoc> = iocs.iter().filter(|i| i.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        writeln!(out, "## {label}\n")?;
        writeln!(out, "| Indicator | Hits | Suspicion |")?;
        writeln!(out, "|---|---:|---|")?;
        for ioc in group {
            let value = display_value(ioc, meta.defang);
            writeln!(
                out,
                "| {} | {} | {} |",
                md_code(&value),
                ioc.count,
                ioc.suspicion.as_str()
            )?;
        }
        writeln!(out)?;
    }

    writeln!(out, "---")?;
    writeln!(
        out,
        "_Generated by io-seeker {} at {}._",
        meta.tool_version, meta.generated_utc
    )?;
    Ok(())
}

/// Value as shown in human-readable formats, optionally defanged.
fn display_value(ioc: &ExtractedIoc, defang: bool) -> String {
    if defang {
        defang_value(&ioc.value, ioc.kind)
    } else {
        ioc.value.clone()
    }
}

/// Obfuscate indicators so reports can be shared without accidental clicks.
fn defang_value(value: &str, kind: IocType) -> String {
    match kind {
        IocType::Ipv6 => value.replace(':', "[:]"),
        IocType::IpPort => value.replace('.', "[.]").replace(':', "[:]"),
        IocType::Ipv4 | IocType::Domain | IocType::Email | IocType::Url => {
            let mut v = value.replace('.', "[.]");
            if kind == IocType::Url {
                if let Some(rest) = v.strip_prefix("https://") {
                    v = format!("hxxps://{rest}");
                } else if let Some(rest) = v.strip_prefix("http://") {
                    v = format!("hxxp://{rest}");
                }
            }
            if matches!(kind, IocType::Email | IocType::Url) {
                v = v.replace('@', "[@]");
            }
            v
        }
        IocType::Sha256 | IocType::Sha1 | IocType::Md5 | IocType::Cve | IocType::Ja3 => {
            value.to_string()
        }
    }
}

/// Escape a value as a Markdown inline code span, safe inside a table cell.
fn md_code(value: &str) -> String {
    let escaped = value.replace('|', "\\|").replace('\n', " ");
    let mut max_run = 0;
    let mut run = 0;
    for ch in escaped.chars() {
        if ch == '`' {
            run += 1;
            max_run = max_run.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if max_run == 0 {
        format!("`{escaped}`")
    } else {
        format!("{fence} {escaped} {fence}")
    }
}

/// Current time formatted as ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn utc_now_iso8601() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Convert days since 1970-01-01 to (year, month, day) in the proleptic
/// Gregorian calendar (Howard Hinnant's civil_from_days algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Quote a CSV field per RFC 4180 when it contains a comma, quote, CR, or LF.
fn csv_field(value: &str) -> String {
    let needs_quoting = value
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\r' | b'\n'));
    if !needs_quoting {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ExtractedIoc, IocType, Suspicion};

    fn meta() -> ReportMeta {
        ReportMeta {
            source: "report.txt".into(),
            generated_utc: "2026-12-21T00:00:00Z".into(),
            tool_version: "0.4.0".into(),
            defang: false,
            scan_mode: "raw".into(),
        }
    }

    #[test]
    fn plain_groups_and_tags() {
        let iocs = vec![
            ExtractedIoc {
                kind: IocType::Ipv4,
                value: "8.8.8.8".into(),
                count: 1,
                suspicion: Suspicion::External,
            },
            ExtractedIoc {
                kind: IocType::Url,
                value: "https://evil.example/x".into(),
                count: 3,
                suspicion: Suspicion::Defanged,
            },
        ];
        let mut buf = Vec::new();
        render_to(&mut buf, &iocs, &OutputFormat::Plain, &meta()).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("URLs (1)"));
        assert!(text.contains("IPv4 (1)"));
        assert!(text.contains("[defanged]"));
        assert!(text.contains("[external]"));
    }

    #[test]
    fn csv_includes_suspicion_column() {
        let iocs = vec![ExtractedIoc {
            kind: IocType::Ipv4,
            value: "1.2.3.4".into(),
            count: 1,
            suspicion: Suspicion::External,
        }];
        let mut buf = Vec::new();
        render_to(&mut buf, &iocs, &OutputFormat::Csv, &meta()).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.starts_with("type,value,count,suspicion"));
        assert!(text.contains("ipv4,1.2.3.4,1,external"));
    }

    #[test]
    fn markdown_report_has_metadata_and_table() {
        let iocs = vec![ExtractedIoc {
            kind: IocType::Url,
            value: "https://evil.example/x".into(),
            count: 2,
            suspicion: Suspicion::Defanged,
        }];
        let mut buf = Vec::new();
        render_to(&mut buf, &iocs, &OutputFormat::Markdown, &meta()).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.starts_with("# IOC Report"));
        assert!(text.contains("| Source | `report.txt` |"));
        assert!(text.contains("| Generated (UTC) | `2026-12-21T00:00:00Z` |"));
        assert!(text.contains("## URLs"));
        assert!(text.contains("| `https://evil.example/x` | 2 | defanged |"));
    }

    #[test]
    fn defang_obfuscates_report_values() {
        let iocs = vec![ExtractedIoc {
            kind: IocType::Url,
            value: "https://evil.example/x?a=1".into(),
            count: 1,
            suspicion: Suspicion::Defanged,
        }];
        let m = ReportMeta {
            defang: true,
            ..meta()
        };
        let mut buf = Vec::new();
        render_to(&mut buf, &iocs, &OutputFormat::Markdown, &m).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("hxxps://evil[.]example/x?a=1"));
        assert!(!text.contains("https://evil.example"));
    }

    #[test]
    fn timestamp_conversion() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(86_400), "1970-01-02T00:00:00Z");
        assert_eq!(format_unix_utc(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn renders_flows_in_plain_and_json() {
        let flows = vec![crate::pcap::Flow {
            proto: "TCP",
            src: "192.168.1.5".into(),
            src_port: 50001,
            dst: "203.0.113.50".into(),
            dst_port: 80,
            packets: 2,
            bytes: 140,
        }];
        let mut buf = Vec::new();
        render_flows_to(&mut buf, &flows, &OutputFormat::Plain).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("192.168.1.5:50001"));
        assert!(text.contains("203.0.113.50:80"));
        assert!(text.contains("2 pkts"));

        let mut buf = Vec::new();
        render_flows_to(&mut buf, &flows, &OutputFormat::Csv).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.starts_with("proto,src,src_port,dst,dst_port,packets,bytes"));
        assert!(text.contains("TCP,192.168.1.5,50001,203.0.113.50,80,2,140"));
    }
}

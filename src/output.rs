use crate::models::{ExtractedIoc, IocType, OutputFormat};
use anyhow::{Context, Result};
use std::io::{self, BufWriter, Write};
use std::path::Path;

/// Render to stdout (the default).
pub fn render(iocs: &[ExtractedIoc], format: &OutputFormat) -> Result<()> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    render_to(&mut out, iocs, format)?;
    out.flush()?;
    Ok(())
}

/// Render to a file at `path`, creating/truncating it.
pub fn render_file(iocs: &[ExtractedIoc], format: &OutputFormat, path: &Path) -> Result<()> {
    let file = std::fs::File::create(path)
        .with_context(|| format!("Failed to create {}", path.display()))?;
    let mut out = BufWriter::new(file);
    render_to(&mut out, iocs, format)?;
    out.flush()?;
    Ok(())
}

pub fn render_to<W: Write>(
    out: &mut W,
    iocs: &[ExtractedIoc],
    format: &OutputFormat,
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
            render_plain(out, iocs)?;
        }
    }
    Ok(())
}

/// Grouped, human-readable plain output.
fn render_plain<W: Write>(out: &mut W, iocs: &[ExtractedIoc]) -> Result<()> {
    // Show groups in a stable, fixed order regardless of hit count.
    let order = [
        (IocType::Url, "URLs"),
        (IocType::Ipv4, "IPv4"),
        (IocType::Sha256, "SHA-256"),
        (IocType::Md5, "MD5"),
    ];

    for (kind, label) in order {
        let group: Vec<&ExtractedIoc> = iocs.iter().filter(|i| i.kind == kind).collect();
        if group.is_empty() {
            continue;
        }
        writeln!(out, "{} ({})", label, group.len())?;
        // Find the widest value so counts/tags line up.
        let width = group
            .iter()
            .map(|i| i.value.chars().count())
            .max()
            .unwrap_or(0);
        for ioc in group {
            let pad = width - ioc.value.chars().count();
            let tag = if ioc.suspicion.is_interesting() {
                format!("  [{}]", ioc.suspicion.as_str())
            } else {
                String::new()
            };
            writeln!(
                out,
                "  {}{}  x{}{}",
                ioc.value,
                " ".repeat(pad),
                ioc.count,
                tag
            )?;
        }
        writeln!(out)?;
    }

    Ok(())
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
        render_to(&mut buf, &iocs, &OutputFormat::Plain).unwrap();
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
        render_to(&mut buf, &iocs, &OutputFormat::Csv).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.starts_with("type,value,count,suspicion"));
        assert!(text.contains("ipv4,1.2.3.4,1,external"));
    }
}

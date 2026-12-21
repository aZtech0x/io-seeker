use crate::models::{ExtractedIoc, OutputFormat};
use anyhow::Result;
use std::io::{self, BufWriter, Write};

pub fn render(iocs: &[ExtractedIoc], format: &OutputFormat) -> Result<()> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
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
            writeln!(out, "type,value,count")?;
            for ioc in iocs {
                writeln!(
                    out,
                    "{},{},{}",
                    ioc.kind.as_str(),
                    csv_field(&ioc.value),
                    ioc.count
                )?;
            }
        }
        OutputFormat::Plain => {
            for ioc in iocs {
                writeln!(
                    out,
                    "[{}] {} (hits: {})",
                    ioc.kind.as_str(),
                    ioc.value,
                    ioc.count
                )?;
            }
        }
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

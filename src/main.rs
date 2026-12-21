mod models;
mod output;
mod scanner;

use anyhow::Result;
use clap::Parser;
use models::OutputFormat;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "io-seeker",
    version,
    about = "Fast multi-threaded IOC extractor"
)]
struct Cli {
    /// File or directory to scan (omit to read from piped stdin)
    #[arg(conflicts_with = "demo")]
    target: Option<PathBuf>,

    /// Scan a built-in sample of defanged IOCs to see the output
    #[arg(long)]
    demo: bool,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Plain)]
    format: OutputFormat,

    /// Write output to this file instead of stdout
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Defang indicators in plain/markdown output for safe sharing
    #[arg(long)]
    defang: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let iocs = if cli.demo {
        scanner::scan_demo()
    } else {
        scanner::scan_target(cli.target.as_deref())?
    };
    let source = if cli.demo {
        "built-in demo sample".to_string()
    } else if let Some(path) = &cli.target {
        path.display().to_string()
    } else {
        "stdin".to_string()
    };
    let meta = output::ReportMeta {
        source,
        generated_utc: output::utc_now_iso8601(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        defang: cli.defang,
    };
    match &cli.output {
        Some(path) => output::render_file(&iocs, &cli.format, path, &meta)?,
        None => output::render(&iocs, &cli.format, &meta)?,
    }
    Ok(())
}

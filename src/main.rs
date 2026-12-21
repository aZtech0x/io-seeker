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
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let iocs = if cli.demo {
        scanner::scan_demo()
    } else {
        scanner::scan_target(cli.target.as_deref())?
    };
    match &cli.output {
        Some(path) => output::render_file(&iocs, &cli.format, path)?,
        None => output::render(&iocs, &cli.format)?,
    }
    Ok(())
}

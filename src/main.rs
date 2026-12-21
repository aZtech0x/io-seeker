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
    target: Option<PathBuf>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = OutputFormat::Plain)]
    format: OutputFormat,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let iocs = scanner::scan_target(cli.target.as_deref())?;
    output::render(&iocs, &cli.format)?;
    Ok(())
}

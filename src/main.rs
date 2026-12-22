mod models;
mod output;
mod pcap;
mod scanner;

use anyhow::Result;
use clap::Parser;
use models::{IocType, OutputFormat};
use std::path::PathBuf;

/// Protocol layers the PCAP parser can extract indicators from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum PcapProtocol {
    Ip,
    Dns,
    Http,
    Tls,
}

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

    /// Extract printable strings first, then scan those (for binaries/dumps)
    #[arg(long)]
    strings: bool,

    /// Minimum string length for --strings
    #[arg(long, default_value_t = 4)]
    min_len: usize,

    /// Also detect UTF-16LE/BE strings in --strings mode
    #[arg(long, requires = "strings")]
    utf16: bool,

    /// Parse a classic PCAP capture and extract protocol-level IOCs (DNS, HTTP, TLS SNI)
    #[arg(long, conflicts_with = "strings")]
    pcap: bool,

    /// Only keep these IOC types (comma-separated or repeated)
    #[arg(long, value_enum, value_delimiter = ',')]
    only: Vec<IocType>,

    /// Drop these IOC types (comma-separated or repeated)
    #[arg(long, value_enum, value_delimiter = ',')]
    exclude: Vec<IocType>,

    /// Drop indicators seen fewer than this many times
    #[arg(long, default_value_t = 0)]
    min_count: usize,

    /// Keep indicators exactly as written (do not refang hxxp/[.] etc.)
    #[arg(long)]
    no_refang: bool,

    /// In PCAP mode, only extract these protocol layers (default: all)
    #[arg(long, value_enum, value_delimiter = ',', requires = "pcap")]
    pcap_protocols: Vec<PcapProtocol>,

    /// Print a per-flow (TCP/UDP) summary instead of IOC results
    #[arg(long, conflicts_with_all = ["demo", "strings", "only", "exclude", "min_count"])]
    flows: bool,
}

fn build_protocols(selected: &[PcapProtocol]) -> pcap::Protocols {
    if selected.is_empty() {
        return pcap::Protocols::all();
    }
    // A specific subset was requested: only extract from those layers, and do
    // not fall back to text-scanning payloads of other protocols.
    let mut p = pcap::Protocols::none();
    for layer in selected {
        match layer {
            PcapProtocol::Ip => p.ip = true,
            PcapProtocol::Dns => p.dns = true,
            PcapProtocol::Http => p.http = true,
            PcapProtocol::Tls => p.tls = true,
        }
    }
    p
}

fn run_flows(cli: &Cli) -> Result<()> {
    let path = cli
        .target
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--flows needs a PCAP file path (not stdin)"))?;
    let flows = scanner::scan_pcap_flows(path)?;
    match &cli.output {
        Some(out) => output::render_flows_file(&flows, &cli.format, out),
        None => output::render_flows(&flows, &cli.format),
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.flows {
        return run_flows(&cli);
    }
    let mode = if cli.pcap {
        scanner::ScanMode::Pcap
    } else if cli.strings {
        scanner::ScanMode::Strings {
            min_len: cli.min_len.max(1),
            utf16: cli.utf16,
        }
    } else {
        scanner::ScanMode::Raw
    };
    let mut iocs = if cli.demo {
        scanner::scan_demo()
    } else {
        let protocols = build_protocols(&cli.pcap_protocols);
        scanner::scan_target(cli.target.as_deref(), mode, !cli.no_refang, protocols)?
    };
    let filter = scanner::Filter {
        only: cli.only,
        exclude: cli.exclude,
        min_count: cli.min_count,
    };
    iocs = scanner::apply_filter(iocs, &filter);
    let source = if cli.demo {
        "built-in demo sample".to_string()
    } else if let Some(path) = &cli.target {
        path.display().to_string()
    } else {
        "stdin".to_string()
    };
    let scan_mode = match mode {
        scanner::ScanMode::Raw => "raw".to_string(),
        scanner::ScanMode::Strings { min_len, utf16 } => {
            format!("strings (min_len={}, utf16={})", min_len, utf16)
        }
        scanner::ScanMode::Pcap => "pcap".to_string(),
    };
    let meta = output::ReportMeta {
        source,
        generated_utc: output::utc_now_iso8601(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        defang: cli.defang,
        scan_mode,
    };
    match &cli.output {
        Some(path) => output::render_file(&iocs, &cli.format, path, &meta)?,
        None => output::render(&iocs, &cli.format, &meta)?,
    }
    Ok(())
}

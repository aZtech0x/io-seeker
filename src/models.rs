use clap::ValueEnum;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IocType {
    Ipv4,
    Sha256,
    Md5,
    Url,
}

impl IocType {
    /// Stable, human- and machine-readable name matching the JSON `snake_case` output.
    pub fn as_str(self) -> &'static str {
        match self {
            IocType::Ipv4 => "ipv4",
            IocType::Sha256 => "sha256",
            IocType::Md5 => "md5",
            IocType::Url => "url",
        }
    }
}

/// A lightweight, offline heuristic label indicating why an indicator is worth
/// looking at. This is NOT a reputation verdict; it is deterministic and derived
/// only from the indicator's shape and how it appeared in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Suspicion {
    /// Public routable IPv4 address.
    External,
    /// Private, loopback, link-local, or otherwise non-routable IPv4 address.
    Local,
    /// URL whose host is a raw IPv4 address rather than a hostname.
    IpUrl,
    /// Indicator was obfuscated (defanged) in the source text (hxxp, [.], [:], ...).
    Defanged,
    /// No heuristic flagged this indicator.
    None,
}

impl Suspicion {
    pub fn as_str(self) -> &'static str {
        match self {
            Suspicion::External => "external",
            Suspicion::Local => "local",
            Suspicion::IpUrl => "ip_url",
            Suspicion::Defanged => "defanged",
            Suspicion::None => "",
        }
    }

    /// True for labels that indicate elevated interest.
    pub fn is_interesting(self) -> bool {
        matches!(
            self,
            Suspicion::Defanged | Suspicion::IpUrl | Suspicion::External
        )
    }
}

#[derive(Debug, Serialize)]
pub struct ExtractedIoc {
    pub kind: IocType,
    pub value: String,
    pub count: usize,
    pub suspicion: Suspicion,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum OutputFormat {
    Json,
    Csv,
    Plain,
}

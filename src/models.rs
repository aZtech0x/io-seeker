use clap::ValueEnum;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum IocType {
    Ipv4,
    Ipv6,
    Domain,
    Email,
    Url,
    IpPort,
    Cve,
    Ja3,
    Sha256,
    Sha1,
    Md5,
}

impl IocType {
    /// Stable, human- and machine-readable name matching the JSON `snake_case` output.
    pub fn as_str(self) -> &'static str {
        match self {
            IocType::Ipv4 => "ipv4",
            IocType::Ipv6 => "ipv6",
            IocType::Domain => "domain",
            IocType::Email => "email",
            IocType::Url => "url",
            IocType::IpPort => "ip_port",
            IocType::Cve => "cve",
            IocType::Ja3 => "ja3",
            IocType::Sha256 => "sha256",
            IocType::Sha1 => "sha1",
            IocType::Md5 => "md5",
        }
    }
}

/// A lightweight, offline heuristic label indicating why an indicator is worth
/// looking at. This is NOT a reputation verdict; it is deterministic and derived
/// only from the indicator's shape and how it appeared in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Suspicion {
    /// Public routable IP address.
    External,
    /// Private, loopback, link-local, or otherwise non-routable IP address.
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
    /// Human-readable Markdown report suitable for pasting into tickets/chats.
    #[value(alias = "md")]
    Markdown,
}

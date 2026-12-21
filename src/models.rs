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

#[derive(Debug, Serialize)]
pub struct ExtractedIoc {
    pub kind: IocType,
    pub value: String,
    pub count: usize,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum OutputFormat {
    Json,
    Csv,
    Plain,
}

use crate::scope::Scope;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{net::Ipv4Addr, num::NonZeroU16, path::PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Quick,
    #[default]
    Standard,
}

impl Profile {
    pub const fn limits(self) -> Limits {
        Limits {
            tcp_ports: match self {
                Self::Quick => TcpPorts::Top1000,
                Self::Standard => TcpPorts::All,
            },
            max_network_tasks: 2,
            rustscan_connections: 1500,
            http_requests_per_second: 20,
            http_concurrency: 2,
            directory_depth: match self {
                Self::Quick => None,
                Self::Standard => Some(2),
            },
            port_discovery_seconds: 1800,
            service_detection_seconds: 600,
            directory_seconds: 1800,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpPorts {
    Top1000,
    All,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Limits {
    pub tcp_ports: TcpPorts,
    pub max_network_tasks: u8,
    pub rustscan_connections: u16,
    pub http_requests_per_second: u32,
    pub http_concurrency: u8,
    pub directory_depth: Option<u8>,
    pub port_discovery_seconds: u32,
    pub service_detection_seconds: u32,
    pub directory_seconds: u32,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Skipped,
    Interrupted,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Running,
    Completed,
    Failed,
    Partial,
    Cancelled,
    Interrupted,
}

pub type ScanId = String;

#[derive(Debug, Deserialize, Serialize)]
pub struct Scan {
    pub id: ScanId,
    #[serde(default)]
    pub modules: Vec<String>,
    pub scope: Scope,
    pub profile: Profile,
    pub limits: Limits,
    pub insecure_tls: bool,
    pub status: ScanStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Task {
    pub id: String,
    pub module: String,
    pub target: String,
    pub dependencies: Vec<String>,
    pub reason: String,
    pub source_evidence_ids: Vec<String>,
    pub status: TaskStatus,
    pub detail: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub execution: Option<ExecutionMetadata>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ExecutionMetadata {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub tool_version: String,
    pub adapter_version: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Evidence {
    pub id: String,
    pub task_id: String,
    pub path: PathBuf,
    pub sha256: Option<String>,
    pub location: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceMethod {
    Table,
    Probed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Potential,
    NeedsVerification,
    Confirmed,
    NotAffected,
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct HttpSecurityInfo {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub present_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub technologies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cookie_issues: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ScriptOutput {
    pub id: String,
    pub output: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Finding {
    pub id: String,
    pub target: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_cpe: Option<String>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f32>,
    #[serde(default)]
    pub kev: bool,
    pub status: FindingStatus,
    #[serde(default)]
    pub backport_possible: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backport_note: Option<String>,
    pub summary_tr: String,
    pub summary_en: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_evidence_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Observation {
    OpenTcpPort {
        address: Ipv4Addr,
        port: NonZeroU16,
        evidence_id: String,
    },
    Service {
        address: Ipv4Addr,
        port: NonZeroU16,
        name: String,
        method: ServiceMethod,
        #[serde(default)]
        tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        product: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extrainfo: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cpes: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scripts: Vec<ScriptOutput>,
        evidence_id: String,
    },
    DnsResolution {
        hostname: String,
        addresses: Vec<Ipv4Addr>,
        selected_address: Ipv4Addr,
        resolved_at: String,
        resolver: String,
        evidence_id: String,
    },
    HttpResponse {
        url: String,
        address: Ipv4Addr,
        status: u16,
        location: Option<String>,
        body_sha256: Option<String>,
        body_complete: bool,
        #[serde(default)]
        classification: String,
        #[serde(default)]
        reference_evidence_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        security_info: Option<HttpSecurityInfo>,
        evidence_id: String,
    },
    DirectoryCandidate {
        url: String,
        address: Ipv4Addr,
        status: u16,
        evidence_id: String,
    },
}

pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Deserialize, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub scan: Scan,
    pub tasks: Vec<Task>,
    pub observations: Vec<Observation>,
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
}

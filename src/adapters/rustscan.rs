use crate::model::{Observation, Profile};
use std::{collections::BTreeSet, ffi::OsString, fmt, net::Ipv4Addr, num::NonZeroU16};

pub const SUPPORTED_VERSION: &str = "2.4.1";
pub const QUALIFIED_KALI_REPORTED_VERSION: &str = "2.3.0";
pub const QUALIFIED_KALI_SHA256: &str =
    "09c357563970f1dbdcc63157adf529c2742ad3621abe7cae62e8930f38e1f274";
pub const TOP1000: &str = include_str!("../../config/rustscan-2.4.1-top1000.txt");
pub const DEFAULT_BATCH_SIZE: u16 = 1500;
pub const MIN_BATCH_SIZE: u16 = 64;
pub const MAX_BATCH_SIZE: u16 = 4500;
pub const DEFAULT_TIMEOUT_MS: u32 = 1500;

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

pub fn ports(profile: Profile, override_ports: &BTreeSet<u16>) -> BTreeSet<u16> {
    assert!(!override_ports.contains(&0), "port 0 is not authorized");
    if !override_ports.is_empty() {
        return override_ports.clone();
    }
    match profile {
        Profile::Quick => TOP1000
            .lines()
            .map(|line| line.parse().expect("versioned port list"))
            .collect(),
        Profile::Standard => (1..=u16::MAX).collect(),
    }
}

/// Nmap's comma-separated port/range syntax; RustScan only accepts a single range.
pub fn port_ranges(ports: &BTreeSet<u16>) -> String {
    let mut ranges = Vec::new();
    let mut iter = ports.iter().copied();
    let Some(mut start) = iter.next() else {
        return String::new();
    };
    let mut end = start;
    for port in iter {
        if end.checked_add(1) == Some(port) {
            end = port;
        } else {
            ranges.push(if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            });
            start = port;
            end = port;
        }
    }
    ranges.push(if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    });
    ranges.join(",")
}

/// The caller must pass a nonempty, authorized TCP port set.
pub fn args(target: Ipv4Addr, ports: &BTreeSet<u16>, batch_size: u16) -> Vec<OsString> {
    assert!(
        !ports.is_empty() && !ports.contains(&0),
        "invalid authorized TCP port set"
    );
    let batch = batch_size.clamp(MIN_BATCH_SIZE, MAX_BATCH_SIZE);
    let ulimit = usize::from(batch).saturating_add(500).max(5000);
    let mut args: Vec<OsString> = [
        "--greppable",
        "--scripts",
        "none",
        "--no-config",
        // 2.4.1 reads config before checking no-config; /dev/null also prevents parse errors.
        "--config-path",
        "/dev/null",
        "--ulimit",
        &ulimit.to_string(),
        "--batch-size",
        &batch.to_string(),
        "--timeout",
        &DEFAULT_TIMEOUT_MS.to_string(),
        "--addresses",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.push(target.to_string().into());
    let first = *ports.first().expect("nonempty ports checked");
    let last = *ports.last().expect("nonempty ports checked");
    if usize::from(last - first) + 1 == ports.len() {
        args.extend(["--range".into(), format!("{first}-{last}").into()]);
    } else {
        // Bound individual arguments below Linux MAX_ARG_STRLEN even for fragmented sets.
        let ports: Vec<_> = ports.iter().map(u16::to_string).collect();
        for chunk in ports.chunks(1000) {
            args.extend(["--ports".into(), chunk.join(",").into()]);
        }
    }
    args
}

pub fn parse_version(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let version = text.strip_prefix("rustscan ")?;
    let version = version.strip_suffix('\n').unwrap_or(version);
    let mut parts = version.split('.');
    if parts.clone().count() != 3
        || !parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(version.to_owned())
}

pub fn validate_version(version: &str) -> bool {
    version == SUPPORTED_VERSION
}

pub fn validate_binary(version: &str, sha256: Option<&str>) -> bool {
    // Upstream release 2.4.1 retains Cargo's 2.3.0 banner; qualify only this tested Kali build.
    validate_version(version)
        || (version == QUALIFIED_KALI_REPORTED_VERSION && sha256 == Some(QUALIFIED_KALI_SHA256))
}

/// Parse only after a successful exit with complete stdout/stderr capture.
/// 2.4.1 emits no stdout when no ports are open, and has no completion marker.
pub fn parse_output(
    bytes: &[u8],
    expected_target: Ipv4Addr,
    expected_ports: &BTreeSet<u16>,
    evidence_id: &str,
) -> Result<Vec<Observation>, ParseError> {
    if expected_ports.is_empty() || expected_ports.contains(&0) || evidence_id.is_empty() {
        return Err(ParseError(
            "invalid expected port set or evidence ID".into(),
        ));
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ParseError("RustScan output is not UTF-8".into()))?;
    let line = text
        .strip_suffix('\n')
        .ok_or_else(|| ParseError("incomplete RustScan record".into()))?;
    let (address, raw_ports) = line
        .split_once(" -> [")
        .ok_or_else(|| ParseError("invalid RustScan record".into()))?;
    if address != expected_target.to_string() {
        return Err(ParseError(
            "RustScan output contains an unexpected IPv4 address".into(),
        ));
    }
    let raw_ports = raw_ports
        .strip_suffix(']')
        .ok_or_else(|| ParseError("incomplete RustScan port list".into()))?;
    let mut found = BTreeSet::new();
    for raw in raw_ports.split(',') {
        let port = raw
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0 && raw == port.to_string())
            .ok_or_else(|| ParseError("invalid RustScan TCP port".into()))?;
        if !expected_ports.contains(&port) {
            return Err(ParseError(
                "RustScan output contains an unexpected TCP port".into(),
            ));
        }
        found.insert(port);
    }
    Ok(found
        .into_iter()
        .map(|port| Observation::OpenTcpPort {
            address: expected_target,
            port: NonZeroU16::new(port).expect("nonzero port checked"),
            evidence_id: evidence_id.to_owned(),
        })
        .collect())
}

use crate::model::{Finding, FindingStatus, Observation, ServiceMethod, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};

pub const BUNDLED_CATALOG_JSON: &str = include_str!("../config/cve-catalog.json");
pub const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MAX_IMPORT_BYTES: u64 = 16 * 1024 * 1024;
const LOCAL_CATALOG_FILE: &str = "cve-catalog.json";
const LOCAL_KEV_FILE: &str = "cve-kev.json";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Catalog {
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub source_note: String,
    pub entries: Vec<CatalogEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CatalogEntry {
    pub id: String,
    pub vendor: String,
    pub product: String,
    pub severity: Severity,
    #[serde(default)]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub kev: bool,
    pub ranges: Vec<VersionRange>,
    pub summary_tr: String,
    pub summary_en: String,
    #[serde(default)]
    pub reference: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VersionRange {
    #[serde(default)]
    pub exact: Option<String>,
    #[serde(default)]
    pub min_incl: Option<String>,
    #[serde(default)]
    pub max_excl: Option<String>,
    #[serde(default)]
    pub max_incl: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KevFeed {
    vulnerabilities: Vec<KevVulnerability>,
}

#[derive(Debug, Deserialize)]
struct KevVulnerability {
    #[serde(rename = "cveID")]
    cve_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CatalogStatus {
    pub bundled_entries: usize,
    pub bundled_updated_at: String,
    pub local_catalog_path: PathBuf,
    pub local_catalog_entries: usize,
    pub kev_path: PathBuf,
    pub kev_entries: usize,
    pub effective_entries: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportSummary {
    pub kind: String,
    pub destination: PathBuf,
    pub entries: usize,
    pub sha256: String,
}

pub fn load_catalog(data_dir: Option<&Path>) -> Catalog {
    let mut catalog: Catalog =
        serde_json::from_str(BUNDLED_CATALOG_JSON).expect("bundled CVE catalog must be valid JSON");
    if let Some(dir) = data_dir {
        let local_path = dir.join(LOCAL_CATALOG_FILE);
        if let Ok(bytes) = read_bounded(&local_path)
            && let Ok(extra) = serde_json::from_slice::<Catalog>(&bytes)
        {
            for entry in extra.entries {
                if let Some(existing) = catalog.entries.iter_mut().find(|e| e.id == entry.id) {
                    *existing = entry;
                } else {
                    catalog.entries.push(entry);
                }
            }
        }
        let kev_path = dir.join(LOCAL_KEV_FILE);
        if let Ok(bytes) = read_bounded(&kev_path)
            && let Ok(feed) = serde_json::from_slice::<KevFeed>(&bytes)
        {
            let kev_ids: HashSet<String> = feed
                .vulnerabilities
                .into_iter()
                .map(|v| v.cve_id.to_ascii_uppercase())
                .collect();
            for entry in &mut catalog.entries {
                if kev_ids.contains(&entry.id.to_ascii_uppercase()) {
                    entry.kev = true;
                }
            }
        }
    }
    catalog
}

/// Parses CPE 2.2 (`cpe:/a:vendor:product:version`) and CPE 2.3 (`cpe:2.3:a:vendor:product:version:...`).
pub fn parse_cpe(cpe: &str) -> Option<(String, String, Option<String>)> {
    let trimmed = cpe.trim();
    let parts: Vec<&str> = if let Some(rest) = trimmed.strip_prefix("cpe:2.3:") {
        rest.split(':').collect()
    } else {
        let rest = trimmed.strip_prefix("cpe:/")?;
        rest.split(':').collect()
    };
    if parts.len() < 3 {
        return None;
    }
    let vendor = parts[1].trim().to_ascii_lowercase();
    let product = parts[2].trim().to_ascii_lowercase();
    if vendor.is_empty() || product.is_empty() || vendor == "*" || product == "*" {
        return None;
    }
    let version = parts
        .get(3)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty() && *v != "*" && *v != "-")
        .map(str::to_owned);
    Some((vendor, product, version))
}

fn product_matches(entry_vendor: &str, entry_product: &str, vendor: &str, product: &str) -> bool {
    let ev = entry_vendor.to_ascii_lowercase();
    let ep = entry_product.to_ascii_lowercase();
    let v = vendor.to_ascii_lowercase();
    let p = product.to_ascii_lowercase();
    if ep == p
        && (ev == v
            || v.is_empty()
            || (ep == "nginx" && matches!(v.as_str(), "f5" | "nginx" | "igor_sysoev")))
    {
        return true;
    }
    // Common alias for nginx/apache/mariadb in older Nmap CPEs.
    matches!(
        (ep.as_str(), p.as_str()),
        ("http_server", "httpd" | "apache") | ("mysql", "mariadb") | ("dropbear_ssh", "dropbear")
    )
}

pub fn normalize_product_alias(product: &str) -> Option<(&'static str, &'static str)> {
    let lower = product.trim().to_ascii_lowercase();
    if lower.contains("openssh") {
        Some(("openbsd", "openssh"))
    } else if lower.contains("apache httpd") || lower == "apache" || lower == "httpd" {
        Some(("apache", "http_server"))
    } else if lower.contains("tomcat") {
        Some(("apache", "tomcat"))
    } else if lower.contains("nginx") {
        Some(("f5", "nginx"))
    } else if lower.contains("vsftpd") {
        Some(("vsftpd_project", "vsftpd"))
    } else if lower.contains("proftpd") {
        Some(("proftpd", "proftpd"))
    } else if lower.contains("exim") {
        Some(("exim", "exim"))
    } else if lower.contains("samba") {
        Some(("samba", "samba"))
    } else if lower.contains("openssl") {
        Some(("openssl", "openssl"))
    } else if lower.contains("redis") {
        Some(("redis", "redis"))
    } else if lower.contains("postgresql") || lower == "postgres" {
        Some(("postgresql", "postgresql"))
    } else if lower.contains("mysql") || lower.contains("mariadb") {
        Some(("oracle", "mysql"))
    } else if lower.contains("jenkins") {
        Some(("jenkins", "jenkins"))
    } else if lower == "php" || lower.starts_with("php ") || lower.starts_with("php/") {
        Some(("php", "php"))
    } else if lower.contains("dropbear") {
        Some(("dropbear_ssh_project", "dropbear_ssh"))
    } else if lower.contains("lighttpd") {
        Some(("lighttpd", "lighttpd"))
    } else if lower.contains("mosquitto") {
        Some(("eclipse", "mosquitto"))
    } else if lower.contains("memcached") {
        Some(("memcached", "memcached"))
    } else if lower.contains("postfix") {
        Some(("postfix", "postfix"))
    } else if lower.contains("dovecot") {
        Some(("dovecot", "dovecot"))
    } else {
        None
    }
}

pub fn has_backport_marker(version: Option<&str>, extrainfo: Option<&str>) -> bool {
    let markers = [
        "ubuntu", "debian", "deb", "kali", "el7", "el8", "el9", "el10", "rhel", "centos", "alma",
        "rocky", "fedora", "suse", "raspbian",
    ];
    for text in [version, extrainfo].into_iter().flatten() {
        let lower = text.to_ascii_lowercase();
        if markers.iter().any(|m| lower.contains(m)) {
            return true;
        }
    }
    false
}

/// Strips distro packaging suffixes so `8.2p1 Ubuntu-4ubuntu0.5` parses as `8.2p1`.
fn clean_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    let head = trimmed.split_whitespace().next().unwrap_or(trimmed);
    let head = head.split('+').next().unwrap_or(head);
    let head = head.split('~').next().unwrap_or(head);
    head.split('-').next().unwrap_or(head)
}

#[derive(Debug, PartialEq, Eq)]
struct VerToken {
    num: u64,
    suffix: String,
}

fn tokenize_version(raw: &str) -> Vec<VerToken> {
    let cleaned = clean_version(raw);
    let mut tokens = Vec::new();
    for part in cleaned.split('.') {
        let digit_end = part
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(part.len());
        let num = part[..digit_end].parse::<u64>().unwrap_or(0);
        let suffix = part[digit_end..].to_ascii_lowercase();
        tokens.push(VerToken { num, suffix });
    }
    tokens
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let ta = tokenize_version(a);
    let tb = tokenize_version(b);
    let len = ta.len().max(tb.len());
    for i in 0..len {
        let default = VerToken {
            num: 0,
            suffix: String::new(),
        };
        let va = ta.get(i).unwrap_or(&default);
        let vb = tb.get(i).unwrap_or(&default);
        match va.num.cmp(&vb.num) {
            Ordering::Equal => {}
            ord => return ord,
        }
        if va.suffix != vb.suffix {
            // Handle OpenSSH `p1` / `p2` numerically if both start with `p` + digits.
            if let (Some(pa), Some(pb)) = (va.suffix.strip_prefix('p'), vb.suffix.strip_prefix('p'))
                && let (Ok(na), Ok(nb)) = (pa.parse::<u64>(), pb.parse::<u64>())
            {
                return na.cmp(&nb);
            }
            return va.suffix.cmp(&vb.suffix);
        }
    }
    Ordering::Equal
}

fn range_matches(range: &VersionRange, version: &str) -> bool {
    if let Some(exact) = range.exact.as_deref() {
        return compare_versions(version, exact) == Ordering::Equal;
    }
    if let Some(min_incl) = range.min_incl.as_deref()
        && compare_versions(version, min_incl) == Ordering::Less
    {
        return false;
    }
    if let Some(max_excl) = range.max_excl.as_deref()
        && compare_versions(version, max_excl) != Ordering::Less
    {
        return false;
    }
    if let Some(max_incl) = range.max_incl.as_deref()
        && compare_versions(version, max_incl) == Ordering::Greater
    {
        return false;
    }
    range.min_incl.is_some() || range.max_excl.is_some() || range.max_incl.is_some()
}

struct MatchContext<'a> {
    target: &'a str,
    service_label: &'a str,
    matched_cpe: Option<String>,
    status: FindingStatus,
    backport_possible: bool,
    evidence_ids: Vec<String>,
}

fn match_entry(
    catalog: &Catalog,
    vendor: &str,
    product: &str,
    version: &str,
    ctx: &MatchContext<'_>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for entry in &catalog.entries {
        if !product_matches(&entry.vendor, &entry.product, vendor, product) {
            continue;
        }
        if entry.ranges.iter().any(|r| range_matches(r, version)) {
            out.push(Finding {
                id: entry.id.clone(),
                target: ctx.target.to_owned(),
                service: ctx.service_label.to_owned(),
                matched_cpe: ctx.matched_cpe.clone(),
                severity: entry.severity,
                cvss: entry.cvss,
                kev: entry.kev,
                status: ctx.status,
                backport_possible: ctx.backport_possible,
                summary_tr: entry.summary_tr.clone(),
                summary_en: entry.summary_en.clone(),
                reference: entry.reference.clone(),
                source_evidence_ids: ctx.evidence_ids.clone(),
            });
        }
    }
    out
}

/// Matches ONLY `probed` Nmap service observations against the offline catalog.
/// Table guesses (`ServiceMethod::Table`) never generate CVE candidates.
pub fn match_observations(observations: &[Observation], data_dir: Option<&Path>) -> Vec<Finding> {
    let catalog = load_catalog(data_dir);
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut findings = Vec::new();

    for obs in observations {
        let Observation::Service {
            address,
            port,
            name,
            method,
            product,
            version,
            extrainfo,
            cpes,
            evidence_id,
            ..
        } = obs
        else {
            continue;
        };
        if !matches!(method, ServiceMethod::Probed) {
            continue;
        }
        let target = format!("{address}:{port}");
        let service_label = match (product.as_deref(), version.as_deref()) {
            (Some(p), Some(v)) => format!("{p} {v}"),
            (Some(p), None) => p.to_owned(),
            (None, Some(v)) => format!("{name} {v}"),
            (None, None) => name.clone(),
        };
        let backport = has_backport_marker(version.as_deref(), extrainfo.as_deref());
        let mut matched_any_cpe = false;

        for cpe in cpes {
            if let Some((vendor, prod, cpe_ver)) = parse_cpe(cpe) {
                let effective_ver = cpe_ver.as_deref().or(version.as_deref());
                if let Some(ver) = effective_ver {
                    matched_any_cpe = true;
                    let ctx = MatchContext {
                        target: &target,
                        service_label: &service_label,
                        matched_cpe: Some(cpe.clone()),
                        status: FindingStatus::NeedsVerification,
                        backport_possible: backport,
                        evidence_ids: vec![evidence_id.clone()],
                    };
                    for f in match_entry(&catalog, &vendor, &prod, ver, &ctx) {
                        if seen.insert((f.target.clone(), f.id.clone())) {
                            findings.push(f);
                        }
                    }
                }
            }
        }

        if !matched_any_cpe
            && let Some(prod_raw) = product.as_deref()
            && let Some(ver) = version.as_deref()
            && let Some((vendor, prod)) = normalize_product_alias(prod_raw)
        {
            let ctx = MatchContext {
                target: &target,
                service_label: &service_label,
                matched_cpe: None,
                status: FindingStatus::Potential,
                backport_possible: backport,
                evidence_ids: vec![evidence_id.clone()],
            };
            for f in match_entry(&catalog, vendor, prod, ver, &ctx) {
                if seen.insert((f.target.clone(), f.id.clone())) {
                    findings.push(f);
                }
            }
        }
    }

    sort_findings(&mut findings);
    findings
}

pub fn lookup(query: &str, version: Option<&str>, data_dir: Option<&Path>) -> Vec<Finding> {
    let catalog = load_catalog(data_dir);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut findings = Vec::new();
    let (vendor, product, cpe_ver, matched_cpe, status) =
        if let Some((v, p, ver)) = parse_cpe(query) {
            (
                v,
                p,
                ver,
                Some(query.to_owned()),
                FindingStatus::NeedsVerification,
            )
        } else if let Some((v, p)) = normalize_product_alias(query) {
            (
                v.to_owned(),
                p.to_owned(),
                None,
                None,
                FindingStatus::Potential,
            )
        } else {
            (
                String::new(),
                query.trim().to_ascii_lowercase(),
                None,
                None,
                FindingStatus::Potential,
            )
        };
    let effective_ver = version.or(cpe_ver.as_deref());
    let backport = has_backport_marker(effective_ver, None);

    for entry in &catalog.entries {
        if !product_matches(&entry.vendor, &entry.product, &vendor, &product) {
            continue;
        }
        let matches = match effective_ver {
            Some(ver) => entry.ranges.iter().any(|r| range_matches(r, ver)),
            None => true,
        };
        if matches && seen.insert(entry.id.clone()) {
            findings.push(Finding {
                id: entry.id.clone(),
                target: "lookup".into(),
                service: match effective_ver {
                    Some(v) => format!("{query} {v}"),
                    None => query.to_owned(),
                },
                matched_cpe: matched_cpe.clone(),
                severity: entry.severity,
                cvss: entry.cvss,
                kev: entry.kev,
                status,
                backport_possible: backport,
                summary_tr: entry.summary_tr.clone(),
                summary_en: entry.summary_en.clone(),
                reference: entry.reference.clone(),
                source_evidence_ids: vec![],
            });
        }
    }

    sort_findings(&mut findings);
    findings
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| {
                b.cvss
                    .unwrap_or(0.0)
                    .partial_cmp(&a.cvss.unwrap_or(0.0))
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.id.cmp(&b.id))
    });
}

pub fn status(data_dir: &Path) -> CatalogStatus {
    let bundled: Catalog =
        serde_json::from_str(BUNDLED_CATALOG_JSON).expect("bundled catalog valid");
    let local_catalog_path = data_dir.join(LOCAL_CATALOG_FILE);
    let local_catalog_entries = read_bounded(&local_catalog_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Catalog>(&b).ok())
        .map_or(0, |c| c.entries.len());
    let kev_path = data_dir.join(LOCAL_KEV_FILE);
    let kev_entries = read_bounded(&kev_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<KevFeed>(&b).ok())
        .map_or(0, |f| f.vulnerabilities.len());
    let effective = load_catalog(Some(data_dir));
    CatalogStatus {
        bundled_entries: bundled.entries.len(),
        bundled_updated_at: bundled.updated_at,
        local_catalog_path,
        local_catalog_entries,
        kev_path,
        kev_entries,
        effective_entries: effective.entries.len(),
    }
}

pub fn import_file(src: &Path, data_dir: &Path) -> Result<ImportSummary, String> {
    let bytes = read_bounded(src)?;
    let (kind, filename, entries) = if let Ok(catalog) = serde_json::from_slice::<Catalog>(&bytes) {
        ("catalog", LOCAL_CATALOG_FILE, catalog.entries.len())
    } else if let Ok(kev) = serde_json::from_slice::<KevFeed>(&bytes) {
        ("cisa_kev", LOCAL_KEV_FILE, kev.vulnerabilities.len())
    } else {
        return Err("file must be a valid MERGEN CVE catalog JSON or CISA KEV JSON feed".into());
    };
    let dest = write_private_file(data_dir, filename, &bytes)?;
    Ok(ImportSummary {
        kind: kind.to_owned(),
        destination: dest,
        entries,
        sha256: sha256_hex(&bytes),
    })
}

pub fn update_kev(data_dir: &Path) -> Result<ImportSummary, String> {
    let output = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "3",
            "--max-time",
            "30",
            "--proto",
            "=https",
            CISA_KEV_URL,
        ])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "failed to download CISA KEV feed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if output.stdout.len() as u64 > MAX_IMPORT_BYTES {
        return Err("downloaded CISA KEV feed exceeds 16 MiB limit".into());
    }
    let feed: KevFeed = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("downloaded file is not valid CISA KEV JSON: {e}"))?;
    let dest = write_private_file(data_dir, LOCAL_KEV_FILE, &output.stdout)?;
    Ok(ImportSummary {
        kind: "cisa_kev".into(),
        destination: dest,
        entries: feed.vulnerabilities.len(),
        sha256: sha256_hex(&output.stdout),
    })
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_IMPORT_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err(format!("{} exceeds 16 MiB limit", path.display()));
    }
    Ok(bytes)
}

fn write_private_file(data_dir: &Path, filename: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let dest = data_dir.join(filename);
    let tmp = data_dir.join(format!(".{filename}.tmp"));
    let _ = fs::remove_file(&tmp);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", dest.display())
    })?;
    Ok(dest)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Ipv4Addr, num::NonZeroU16};

    #[test]
    fn parses_cpe_22_and_23() {
        assert_eq!(
            parse_cpe("cpe:/a:openbsd:openssh:8.2p1"),
            Some(("openbsd".into(), "openssh".into(), Some("8.2p1".into())))
        );
        assert_eq!(
            parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
            Some(("apache".into(), "http_server".into(), Some("2.4.49".into())))
        );
        assert_eq!(
            parse_cpe("cpe:/a:apache:http_server"),
            Some(("apache".into(), "http_server".into(), None))
        );
        assert_eq!(parse_cpe("not-a-cpe"), None);
    }

    #[test]
    fn compares_openssh_and_openssl_versions() {
        assert_eq!(compare_versions("8.2p1", "9.3p2"), Ordering::Less);
        assert_eq!(compare_versions("9.3p2", "9.3p2"), Ordering::Equal);
        assert_eq!(compare_versions("9.10p1", "9.3p2"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.1f", "1.0.1g"), Ordering::Less);
        assert_eq!(
            compare_versions("8.2p1-4ubuntu0.5", "8.2p1"),
            Ordering::Equal
        );
    }

    #[test]
    fn detects_distro_backport_markers() {
        assert!(has_backport_marker(
            Some("8.2p1"),
            Some("Ubuntu Linux; protocol 2.0")
        ));
        assert!(has_backport_marker(Some("2.4.49-1deb11u2"), None));
        assert!(!has_backport_marker(Some("2.4.49"), Some("Unix")));
    }

    #[test]
    fn rejects_table_method_and_matches_probed_cpe() {
        let obs = vec![
            Observation::Service {
                address: Ipv4Addr::LOCALHOST,
                port: NonZeroU16::new(80).unwrap(),
                name: "http".into(),
                method: ServiceMethod::Table,
                tls: false,
                product: Some("Apache httpd".into()),
                version: Some("2.4.49".into()),
                extrainfo: None,
                cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
                evidence_id: "ev-table".into(),
            },
            Observation::Service {
                address: Ipv4Addr::LOCALHOST,
                port: NonZeroU16::new(8080).unwrap(),
                name: "http".into(),
                method: ServiceMethod::Probed,
                tls: false,
                product: Some("Apache httpd".into()),
                version: Some("2.4.49".into()),
                extrainfo: None,
                cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
                evidence_id: "ev-probed".into(),
            },
        ];
        let findings = match_observations(&obs, None);
        assert!(findings.iter().all(|f| f.target == "127.0.0.1:8080"));
        assert!(findings.iter().any(|f| f.id == "CVE-2021-41773" && f.kev));
        assert!(findings.iter().any(|f| f.id == "CVE-2021-42013"));
        assert!(
            findings
                .iter()
                .all(|f| f.status == FindingStatus::NeedsVerification)
        );
    }

    #[test]
    fn bundled_catalog_is_valid_and_nonempty() {
        let catalog = load_catalog(None);
        assert!(catalog.entries.len() >= 30);
    }
}

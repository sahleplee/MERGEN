use crate::model::{Finding, Observation, Report, ServiceMethod};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceDiffItem {
    pub target: String,
    pub service: String,
    pub method: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceChange {
    pub target: String,
    pub old_service: String,
    pub new_service: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FindingDiffItem {
    pub id: String,
    pub target: String,
    pub service: String,
    pub severity: String,
    pub kev: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScanDiff {
    pub old_scan_id: String,
    pub new_scan_id: String,
    pub has_changes: bool,
    pub added_ports: Vec<String>,
    pub removed_ports: Vec<String>,
    pub added_services: Vec<ServiceDiffItem>,
    pub removed_services: Vec<ServiceDiffItem>,
    pub changed_services: Vec<ServiceChange>,
    pub added_directories: Vec<String>,
    pub removed_directories: Vec<String>,
    pub added_findings: Vec<FindingDiffItem>,
    pub removed_findings: Vec<FindingDiffItem>,
}

fn format_service(name: &str, product: Option<&str>, version: Option<&str>) -> String {
    match (product, version) {
        (Some(p), Some(v)) => format!("{name} ({p} {v})"),
        (Some(p), None) => format!("{name} ({p})"),
        (None, Some(v)) => format!("{name} ({v})"),
        (None, None) => name.to_owned(),
    }
}

fn finding_item(f: &Finding) -> FindingDiffItem {
    FindingDiffItem {
        id: f.id.clone(),
        target: f.target.clone(),
        service: f.service.clone(),
        severity: format!("{:?}", f.severity).to_ascii_lowercase(),
        kev: f.kev,
    }
}

pub fn diff_reports(old: &Report, new: &Report) -> ScanDiff {
    let collect_ports = |r: &Report| -> BTreeSet<String> {
        r.observations
            .iter()
            .filter_map(|o| match o {
                Observation::OpenTcpPort { address, port, .. } => Some(format!("{address}:{port}")),
                _ => None,
            })
            .collect()
    };
    let old_ports = collect_ports(old);
    let new_ports = collect_ports(new);
    let added_ports: Vec<_> = new_ports.difference(&old_ports).cloned().collect();
    let removed_ports: Vec<_> = old_ports.difference(&new_ports).cloned().collect();

    let collect_services = |r: &Report| -> BTreeMap<String, (String, String)> {
        let mut map = BTreeMap::new();
        for o in &r.observations {
            if let Observation::Service {
                address,
                port,
                name,
                method,
                product,
                version,
                ..
            } = o
            {
                let key = format!("{address}:{port}");
                let label = format_service(name, product.as_deref(), version.as_deref());
                let m = match method {
                    ServiceMethod::Probed => "probed",
                    ServiceMethod::Table => "table",
                }
                .to_owned();
                // Prefer probed over table when both somehow exist.
                if let Some((_, existing_m)) = map.get(&key)
                    && existing_m == "probed"
                    && m != "probed"
                {
                    continue;
                }
                map.insert(key, (label, m));
            }
        }
        map
    };
    let old_svcs = collect_services(old);
    let new_svcs = collect_services(new);
    let mut added_services = Vec::new();
    let mut removed_services = Vec::new();
    let mut changed_services = Vec::new();
    for (target, (new_label, new_m)) in &new_svcs {
        match old_svcs.get(target) {
            None => added_services.push(ServiceDiffItem {
                target: target.clone(),
                service: new_label.clone(),
                method: new_m.clone(),
            }),
            Some((old_label, old_m)) if old_label != new_label || old_m != new_m => {
                changed_services.push(ServiceChange {
                    target: target.clone(),
                    old_service: format!("{old_label} [{old_m}]"),
                    new_service: format!("{new_label} [{new_m}]"),
                });
            }
            _ => {}
        }
    }
    for (target, (old_label, old_m)) in &old_svcs {
        if !new_svcs.contains_key(target) {
            removed_services.push(ServiceDiffItem {
                target: target.clone(),
                service: old_label.clone(),
                method: old_m.clone(),
            });
        }
    }

    let collect_dirs = |r: &Report| -> BTreeSet<String> {
        r.observations
            .iter()
            .filter_map(|o| match o {
                Observation::DirectoryCandidate { url, .. } => Some(url.clone()),
                _ => None,
            })
            .collect()
    };
    let old_dirs = collect_dirs(old);
    let new_dirs = collect_dirs(new);
    let added_directories: Vec<_> = new_dirs.difference(&old_dirs).cloned().collect();
    let removed_directories: Vec<_> = old_dirs.difference(&new_dirs).cloned().collect();

    let collect_findings = |r: &Report| -> BTreeMap<(String, String), FindingDiffItem> {
        r.findings
            .iter()
            .map(|f| ((f.target.clone(), f.id.clone()), finding_item(f)))
            .collect()
    };
    let old_f = collect_findings(old);
    let new_f = collect_findings(new);
    let added_findings: Vec<_> = new_f
        .iter()
        .filter(|(k, _)| !old_f.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();
    let removed_findings: Vec<_> = old_f
        .iter()
        .filter(|(k, _)| !new_f.contains_key(*k))
        .map(|(_, v)| v.clone())
        .collect();

    let has_changes = !(added_ports.is_empty()
        && removed_ports.is_empty()
        && added_services.is_empty()
        && removed_services.is_empty()
        && changed_services.is_empty()
        && added_directories.is_empty()
        && removed_directories.is_empty()
        && added_findings.is_empty()
        && removed_findings.is_empty());

    ScanDiff {
        old_scan_id: old.scan.id.clone(),
        new_scan_id: new.scan.id.clone(),
        has_changes,
        added_ports,
        removed_ports,
        added_services,
        removed_services,
        changed_services,
        added_directories,
        removed_directories,
        added_findings,
        removed_findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{FindingStatus, Profile, REPORT_SCHEMA_VERSION, Scan, ScanStatus, Severity},
        scope::Scope,
    };
    use std::{net::Ipv4Addr, num::NonZeroU16};

    fn base_report(id: &str) -> Report {
        Report {
            schema_version: REPORT_SCHEMA_VERSION,
            scan: Scan {
                id: id.into(),
                modules: vec![],
                scope: Scope::parse(Some("127.0.0.1"), None).unwrap(),
                profile: Profile::Quick,
                limits: Profile::Quick.limits(),
                insecure_tls: false,
                status: ScanStatus::Completed,
                started_at: "2026-12-24T12:00:00Z".into(),
                finished_at: Some("2026-12-24T12:00:05Z".into()),
            },
            tasks: vec![],
            observations: vec![
                Observation::OpenTcpPort {
                    address: Ipv4Addr::LOCALHOST,
                    port: NonZeroU16::new(22).unwrap(),
                    evidence_id: "e1".into(),
                },
                Observation::Service {
                    address: Ipv4Addr::LOCALHOST,
                    port: NonZeroU16::new(22).unwrap(),
                    name: "ssh".into(),
                    method: ServiceMethod::Probed,
                    tls: false,
                    product: Some("OpenSSH".into()),
                    version: Some("8.2p1".into()),
                    extrainfo: None,
                    cpes: vec![],
                    scripts: vec![],
                    evidence_id: "e1".into(),
                },
            ],
            evidence: vec![],
            findings: vec![Finding {
                id: "CVE-2023-38408".into(),
                target: "127.0.0.1:22".into(),
                service: "OpenSSH 8.2p1".into(),
                matched_cpe: None,
                severity: Severity::Critical,
                cvss: Some(9.8),
                epss: None,
                epss_percentile: None,
                kev: false,
                status: FindingStatus::NeedsVerification,
                backport_possible: false,
                backport_note: None,
                summary_tr: "a".into(),
                summary_en: "a".into(),
                reference: None,
                source_evidence_ids: vec![],
            }],
        }
    }

    #[test]
    fn identical_reports_have_no_changes_and_diffs_are_detected() {
        let old = base_report("scan-1");
        assert!(!diff_reports(&old, &old).has_changes);

        let mut new = base_report("scan-2");
        new.observations.push(Observation::OpenTcpPort {
            address: Ipv4Addr::LOCALHOST,
            port: NonZeroU16::new(8080).unwrap(),
            evidence_id: "e2".into(),
        });
        new.observations.push(Observation::DirectoryCandidate {
            url: "http://127.0.0.1:8080/admin/".into(),
            address: Ipv4Addr::LOCALHOST,
            status: 200,
            evidence_id: "e3".into(),
        });
        if let Observation::Service { version, .. } = &mut new.observations[1] {
            *version = Some("9.8p1".into());
        }
        new.findings.clear();

        let d = diff_reports(&old, &new);
        assert!(d.has_changes);
        assert_eq!(d.added_ports, vec!["127.0.0.1:8080"]);
        assert_eq!(d.changed_services.len(), 1);
        assert_eq!(d.added_directories, vec!["http://127.0.0.1:8080/admin/"]);
        assert_eq!(d.removed_findings.len(), 1);
    }
}

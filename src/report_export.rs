use crate::{
    display::{self, Lang},
    model::{FindingStatus, Observation, Report, ServiceMethod, Severity},
};
use std::{
    fmt::Write as _,
    io::{self, Write},
    path::Path,
};

pub fn export_text_noclobber(content: &str, path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    // Set restrictive 0600 permissions before writing report contents.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o600))?;
    }
    temp.as_file_mut().write_all(content.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_md(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn counts(report: &Report) -> (usize, usize, usize, usize, usize, usize) {
    let mut unique_ports = std::collections::BTreeSet::new();
    let mut probed = 0;
    let mut table = 0;
    let mut http = 0;
    let mut dirs = 0;
    for obs in &report.observations {
        match obs {
            Observation::OpenTcpPort { address, port, .. } => {
                unique_ports.insert((*address, port.get()));
            }
            Observation::Service {
                address,
                port,
                method: ServiceMethod::Probed,
                ..
            } => {
                unique_ports.insert((*address, port.get()));
                probed += 1;
            }
            Observation::Service {
                address,
                port,
                method: ServiceMethod::Table,
                ..
            } => {
                unique_ports.insert((*address, port.get()));
                table += 1;
            }
            Observation::HttpResponse { url, .. } => {
                if !display::is_soft404_probe_url(url) {
                    http += 1;
                }
            }
            Observation::DirectoryCandidate { .. } => dirs += 1,
            Observation::DnsResolution { .. } => {}
        }
    }
    (
        unique_ports.len(),
        probed,
        table,
        http,
        dirs,
        report.findings.len(),
    )
}

pub fn render_markdown(report: &Report, lang: Lang) -> String {
    let tr = lang.is_tr();
    let mut out = String::new();
    let (ports, probed, table, http, dirs, cves) = counts(report);

    writeln!(
        out,
        "# MERGEN — {}",
        if tr { "Tarama Raporu" } else { "Scan Report" }
    )
    .ok();
    writeln!(out).ok();
    writeln!(
        out,
        "| {} | {} |",
        if tr { "Alan" } else { "Field" },
        if tr { "Değer" } else { "Value" }
    )
    .ok();
    writeln!(out, "|---|---|").ok();
    writeln!(
        out,
        "| {} | `{}` |",
        if tr { "Tarama ID" } else { "Scan ID" },
        escape_md(&report.scan.id)
    )
    .ok();
    writeln!(
        out,
        "| {} | {} |",
        if tr { "Durum" } else { "Status" },
        display::scan_status_label(&report.scan.status, lang)
    )
    .ok();
    writeln!(
        out,
        "| {} | {:?} |",
        if tr { "Profil" } else { "Profile" },
        report.scan.profile
    )
    .ok();
    writeln!(
        out,
        "| {} | `{}` |",
        if tr { "Başlangıç" } else { "Started" },
        escape_md(&report.scan.started_at)
    )
    .ok();
    writeln!(
        out,
        "| {} | `{}` |",
        if tr { "Bitiş" } else { "Finished" },
        escape_md(report.scan.finished_at.as_deref().unwrap_or("-"))
    )
    .ok();
    writeln!(
        out,
        "| TLS | {} |",
        if report.scan.insecure_tls {
            if tr {
                "Doğrulama kapalı (--insecure-tls)"
            } else {
                "Verification disabled (--insecure-tls)"
            }
        } else if tr {
            "Doğrulama açık"
        } else {
            "Verification enabled"
        }
    )
    .ok();
    writeln!(out).ok();

    writeln!(out, "## {}", if tr { "Özet" } else { "Summary" }).ok();
    writeln!(out).ok();
    writeln!(
        out,
        "- {}: **{}** | {} (probed): **{}** | {} (table): **{}** | HTTP: **{}** | {}: **{}** | CVE: **{}** | {}: **{}**",
        if tr { "Açık TCP port" } else { "Open TCP ports" },
        ports,
        if tr { "Servis" } else { "Services" },
        probed,
        if tr { "Tahmin" } else { "Guesses" },
        table,
        http,
        if tr { "Dizin adayı" } else { "Directory candidates" },
        dirs,
        cves,
        if tr { "Kanıt" } else { "Evidence" },
        report.evidence.len()
    )
    .ok();
    writeln!(out).ok();

    // Services
    writeln!(out, "## {}", if tr { "Servisler" } else { "Services" }).ok();
    writeln!(out).ok();
    let services: Vec<_> = report
        .observations
        .iter()
        .filter(|o| matches!(o, Observation::Service { .. }))
        .collect();
    if services.is_empty() {
        writeln!(
            out,
            "_{}_",
            if tr {
                "Servis kaydı yok."
            } else {
                "No services recorded."
            }
        )
        .ok();
    } else {
        writeln!(
            out,
            "| {} | {} | {} | {} | TLS | {} |",
            if tr { "Hedef" } else { "Target" },
            if tr { "Servis" } else { "Service" },
            if tr {
                "Ürün / Sürüm"
            } else {
                "Product / Version"
            },
            if tr { "Yöntem" } else { "Method" },
            if tr {
                "Pasif Betikler"
            } else {
                "Passive Scripts"
            }
        )
        .ok();
        writeln!(out, "|---|---|---|---|---|---|").ok();
        for obs in services {
            if let Observation::Service {
                address,
                port,
                name,
                method,
                tls,
                product,
                version,
                scripts,
                ..
            } = obs
            {
                let pv = match (product.as_deref(), version.as_deref()) {
                    (Some(p), Some(v)) => format!("{p} {v}"),
                    (Some(p), None) => p.to_owned(),
                    (None, Some(v)) => v.to_owned(),
                    (None, None) => "-".into(),
                };
                let sc = if scripts.is_empty() {
                    "-".into()
                } else {
                    scripts
                        .iter()
                        .map(|s| format!("{}: {}", s.id, s.output))
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                writeln!(
                    out,
                    "| `{address}:{port}` | `{}` | {} | {:?} | {} | {} |",
                    escape_md(name),
                    escape_md(&pv),
                    method,
                    if *tls { "yes" } else { "no" },
                    escape_md(&sc)
                )
                .ok();
            }
        }
    }
    writeln!(out).ok();

    // HTTP & Security headers
    writeln!(
        out,
        "## {}",
        if tr {
            "HTTP Yanıtları ve Güvenlik Başlıkları"
        } else {
            "HTTP Responses & Security Headers"
        }
    )
    .ok();
    writeln!(out).ok();
    let md_soft404_matched: std::collections::BTreeSet<&str> = report
        .observations
        .iter()
        .filter_map(|o| match o {
            Observation::HttpResponse {
                url,
                classification,
                ..
            } if classification == "matched" => Some(url.as_str()),
            _ => None,
        })
        .collect();
    let mut md_soft404 = 0usize;
    let mut md_filtered_404: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut md_http_seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let https: Vec<_> = report
        .observations
        .iter()
        .filter(|o| match o {
            Observation::HttpResponse {
                url,
                status,
                classification,
                ..
            } => {
                if display::is_soft404_probe_url(url) {
                    md_soft404 += 1;
                    false
                } else if !display::is_accessible_http(*status, classification) {
                    md_filtered_404.insert(url.as_str());
                    false
                } else {
                    md_http_seen.insert(url.as_str())
                }
            }
            _ => false,
        })
        .collect();
    if https.is_empty() {
        writeln!(
            out,
            "_{}_",
            if tr {
                "Erişilebilir HTTP yanıtı yok."
            } else {
                "No accessible HTTP responses."
            }
        )
        .ok();
    } else {
        writeln!(
            out,
            "| URL | {} | {} | {} | {} |",
            if tr { "Durum" } else { "Status" },
            if tr { "Teknolojiler" } else { "Technologies" },
            if tr {
                "Eksik Başlıklar"
            } else {
                "Missing Headers"
            },
            if tr {
                "Çerez Uyarıları"
            } else {
                "Cookie Issues"
            }
        )
        .ok();
        writeln!(out, "|---|---|---|---|---|").ok();
        for obs in https {
            if let Observation::HttpResponse {
                url,
                status,
                security_info,
                ..
            } = obs
            {
                let (tech, missing, cookies) = match security_info {
                    Some(info) => (
                        if info.technologies.is_empty() {
                            "-".into()
                        } else {
                            info.technologies.join(", ")
                        },
                        if info.missing_headers.is_empty() {
                            "-".into()
                        } else {
                            info.missing_headers.join(", ")
                        },
                        if info.cookie_issues.is_empty() {
                            "-".into()
                        } else {
                            info.cookie_issues.join("; ")
                        },
                    ),
                    None => ("-".into(), "-".into(), "-".into()),
                };
                writeln!(
                    out,
                    "| `{}` | `{status}` | {} | {} | {} |",
                    escape_md(url),
                    escape_md(&tech),
                    escape_md(&missing),
                    escape_md(&cookies)
                )
                .ok();
            }
        }
    }
    // Directory candidates
    writeln!(
        out,
        "## {}",
        if tr {
            "Dizin Adayları"
        } else {
            "Directory Candidates"
        }
    )
    .ok();
    writeln!(out).ok();
    let mut md_dir_seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let dir_obs: Vec<_> = report
        .observations
        .iter()
        .filter(|o| match o {
            Observation::DirectoryCandidate { url, status, .. } => {
                if display::is_soft404_probe_url(url) {
                    md_soft404 += 1;
                    false
                } else if *status == 404 || md_soft404_matched.contains(url.as_str()) {
                    md_filtered_404.insert(url.as_str());
                    false
                } else if md_http_seen.contains(url.as_str()) && !display::is_non_root_url(url) {
                    false
                } else {
                    md_dir_seen.insert(url.as_str())
                }
            }
            _ => false,
        })
        .collect();
    if dir_obs.is_empty() {
        writeln!(
            out,
            "_{}_",
            if tr {
                "Erişilebilir dizin adayı yok."
            } else {
                "No accessible directory candidates."
            }
        )
        .ok();
    } else {
        for obs in dir_obs {
            if let Observation::DirectoryCandidate { url, status, .. } = obs {
                writeln!(out, "- `{status}` `{}`", escape_md(url)).ok();
            }
        }
    }
    if let Some(note) = display::format_filtered_web_note(md_filtered_404.len(), md_soft404, lang) {
        writeln!(out, "\n_{}_", escape_md(&note)).ok();
    }
    writeln!(out).ok();

    // CVE candidates
    writeln!(
        out,
        "## {}",
        if tr {
            "CVE Adayları (Doğrulama Gerekir)"
        } else {
            "CVE Candidates (Verification Required)"
        }
    )
    .ok();
    writeln!(out).ok();
    if report.findings.is_empty() {
        writeln!(
            out,
            "_{}_",
            if tr {
                "CVE adayı bulunamadı."
            } else {
                "No CVE candidates found."
            }
        )
        .ok();
    } else {
        writeln!(
            out,
            "| CVE | {} | CVSS | EPSS | KEV | {} | {} | {} |",
            if tr { "Önem" } else { "Severity" },
            if tr { "Durum" } else { "Status" },
            if tr { "Hedef" } else { "Target" },
            if tr {
                "Özet / Backport"
            } else {
                "Summary / Backport"
            }
        )
        .ok();
        writeln!(out, "|---|---|---|---|---|---|---|---|").ok();
        for f in &report.findings {
            let cvss = f
                .cvss
                .map(|c| format!("{c:.1}"))
                .unwrap_or_else(|| "-".into());
            let epss = f
                .epss
                .map(|e| format!("{:.1}%", e * 100.0))
                .unwrap_or_else(|| "-".into());
            let mut note = if tr {
                f.summary_tr.clone()
            } else {
                f.summary_en.clone()
            };
            if let Some(bn) = &f.backport_note {
                note.push_str(&format!(" ({bn})"));
            } else if f.backport_possible {
                note.push_str(if tr {
                    " (backport olabilir)"
                } else {
                    " (possible backport)"
                });
            }
            writeln!(
                out,
                "| `{}` | {} | {cvss} | {epss} | {} | {} | `{}` | {} |",
                escape_md(&f.id),
                display::severity_label(f.severity, lang),
                if f.kev { "KEV" } else { "-" },
                display::finding_status_label(f.status, lang),
                escape_md(&f.target),
                escape_md(&note)
            )
            .ok();
        }
    }
    writeln!(out).ok();

    // Evidence
    writeln!(
        out,
        "## {}",
        if tr {
            "Kanıt Bütünlüğü (SHA-256)"
        } else {
            "Evidence Integrity (SHA-256)"
        }
    )
    .ok();
    writeln!(out).ok();
    writeln!(
        out,
        "| ID | {} | SHA-256 |",
        if tr { "Dosya" } else { "File" }
    )
    .ok();
    writeln!(out, "|---|---|---|").ok();
    for ev in &report.evidence {
        writeln!(
            out,
            "| `{}` | `{}` | `{}` |",
            escape_md(&ev.id),
            escape_md(&ev.path.display().to_string()),
            escape_md(ev.sha256.as_deref().unwrap_or("-"))
        )
        .ok();
    }
    out
}

pub fn render_html(report: &Report, lang: Lang) -> String {
    let tr = lang.is_tr();
    let (ports, probed, table, http, dirs, cves) = counts(report);
    let mut out = String::new();
    let title = if tr {
        format!("MERGEN Tarama Raporu — {}", report.scan.id)
    } else {
        format!("MERGEN Scan Report — {}", report.scan.id)
    };
    write!(
        out,
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{}</title><style>\
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px;line-height:1.5}}\
.wrap{{max-width:1180px;margin:0 auto}}\
h1{{margin:0 0 8px;color:#38bdf8;font-size:1.6rem}}\
h2{{margin:28px 0 10px;color:#cbd5e1;font-size:1.15rem;border-bottom:1px solid #334155;padding-bottom:6px}}\
.meta{{color:#94a3b8;font-size:.9rem;margin-bottom:20px}}\
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0 24px}}\
.card{{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:12px}}\
.card .num{{font-size:1.5rem;font-weight:700;color:#f8fafc}}\
.card .lbl{{font-size:.8rem;color:#94a3b8}}\
table{{width:100%;border-collapse:collapse;background:#1e293b;border:1px solid #334155;border-radius:8px;overflow:hidden;font-size:.86rem}}\
th,td{{padding:8px 10px;border-bottom:1px solid #334155;text-align:left;vertical-align:top}}\
th{{background:#0f172a;color:#94a3b8;font-weight:600}}\
code{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:.82rem;color:#bae6fd}}\
.badge{{display:inline-block;padding:2px 7px;border-radius:4px;font-weight:600;font-size:.75rem}}\
.sev-critical{{background:#7f1d1d;color:#fecaca}}\
.sev-high{{background:#7c2d12;color:#fed7aa}}\
.sev-medium{{background:#713f12;color:#fef08a}}\
.sev-low{{background:#1e3a5f;color:#bae6fd}}\
.sev-info{{background:#334155;color:#cbd5e1}}\
.kev{{background:#991b1b;color:#fff;margin-left:4px}}\
.ok{{background:#14532d;color:#bbf7d0}}\
.warn{{color:#fbbf24;font-size:.8rem}}\
.muted{{color:#94a3b8}}\
</style></head><body><div class=\"wrap\">",
        if tr { "tr" } else { "en" },
        escape_html(&title)
    )
    .ok();

    writeln!(
        out,
        "<h1>{}</h1><div class=\"meta\">ID: <code>{}</code> &middot; {}: <strong>{}</strong> &middot; {}: <code>{}</code> &rarr; <code>{}</code> &middot; {}: {:?}</div>",
        escape_html(&title),
        escape_html(&report.scan.id),
        if tr { "Durum" } else { "Status" },
        escape_html(display::scan_status_label(&report.scan.status, lang)),
        if tr { "Zaman" } else { "Time" },
        escape_html(&report.scan.started_at),
        escape_html(report.scan.finished_at.as_deref().unwrap_or("-")),
        if tr { "Profil" } else { "Profile" },
        report.scan.profile
    )
    .ok();

    writeln!(out, "<div class=\"cards\">").ok();
    for (num, lbl) in [
        (
            ports,
            if tr {
                "Açık TCP Port"
            } else {
                "Open TCP Ports"
            },
        ),
        (
            probed,
            if tr {
                "Probed Servis"
            } else {
                "Probed Services"
            },
        ),
        (table, if tr { "Tablo Tahmini" } else { "Table Guesses" }),
        (
            http,
            if tr {
                "HTTP Yanıtı"
            } else {
                "HTTP Responses"
            },
        ),
        (
            dirs,
            if tr {
                "Dizin Adayı"
            } else {
                "Directory Candidates"
            },
        ),
        (cves, if tr { "CVE Adayı" } else { "CVE Candidates" }),
        (
            report.evidence.len(),
            if tr {
                "Kanıt Dosyası"
            } else {
                "Evidence Files"
            },
        ),
    ] {
        writeln!(
            out,
            "<div class=\"card\"><div class=\"num\">{num}</div><div class=\"lbl\">{lbl}</div></div>"
        )
        .ok();
    }
    writeln!(out, "</div>").ok();

    // Services table
    writeln!(
        out,
        "<h2>{}</h2>",
        if tr {
            "Servisler ve Pasif Betikler"
        } else {
            "Services & Passive Scripts"
        }
    )
    .ok();
    let services: Vec<_> = report
        .observations
        .iter()
        .filter(|o| matches!(o, Observation::Service { .. }))
        .collect();
    if services.is_empty() {
        writeln!(
            out,
            "<p class=\"muted\">{}</p>",
            if tr {
                "Servis kaydı yok."
            } else {
                "No services recorded."
            }
        )
        .ok();
    } else {
        writeln!(
            out,
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            if tr { "Hedef" } else { "Target" },
            if tr { "Servis" } else { "Service" },
            if tr { "Ürün / Sürüm" } else { "Product / Version" },
            if tr { "Yöntem" } else { "Method" },
            if tr { "Pasif Betikler" } else { "Passive Scripts" }
        )
        .ok();
        for obs in services {
            if let Observation::Service {
                address,
                port,
                name,
                method,
                tls,
                product,
                version,
                scripts,
                ..
            } = obs
            {
                let pv = match (product.as_deref(), version.as_deref()) {
                    (Some(p), Some(v)) => format!("{p} {v}"),
                    (Some(p), None) => p.to_owned(),
                    (None, Some(v)) => v.to_owned(),
                    (None, None) => "-".into(),
                };
                let sc_html = if scripts.is_empty() {
                    "<span class=\"muted\">-</span>".to_owned()
                } else {
                    scripts
                        .iter()
                        .map(|s| {
                            format!(
                                "<div><strong>{}</strong>: <code>{}</code></div>",
                                escape_html(&s.id),
                                escape_html(&s.output)
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("")
                };
                writeln!(
                    out,
                    "<tr><td><code>{address}:{port}</code></td><td><code>{}</code>{}</td><td>{}</td><td>{:?}</td><td>{sc_html}</td></tr>",
                    escape_html(name),
                    if *tls { " <span class=\"badge ok\">TLS</span>" } else { "" },
                    escape_html(&pv),
                    method
                )
                .ok();
            }
        }
        writeln!(out, "</tbody></table>").ok();
    }

    // HTTP table
    writeln!(
        out,
        "<h2>{}</h2>",
        if tr {
            "HTTP Güvenlik Başlıkları, Teknolojiler ve Çerezler"
        } else {
            "HTTP Security Headers, Technologies & Cookies"
        }
    )
    .ok();
    let html_soft404_matched: std::collections::BTreeSet<&str> = report
        .observations
        .iter()
        .filter_map(|o| match o {
            Observation::HttpResponse {
                url,
                classification,
                ..
            } if classification == "matched" => Some(url.as_str()),
            _ => None,
        })
        .collect();
    let mut html_soft404 = 0usize;
    let mut html_filtered_404: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut html_http_seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let https: Vec<_> = report
        .observations
        .iter()
        .filter(|o| match o {
            Observation::HttpResponse {
                url,
                status,
                classification,
                ..
            } => {
                if display::is_soft404_probe_url(url) {
                    html_soft404 += 1;
                    false
                } else if !display::is_accessible_http(*status, classification) {
                    html_filtered_404.insert(url.as_str());
                    false
                } else {
                    html_http_seen.insert(url.as_str())
                }
            }
            _ => false,
        })
        .collect();
    if https.is_empty() {
        writeln!(
            out,
            "<p class=\"muted\">{}</p>",
            if tr {
                "Erişilebilir HTTP yanıtı yok."
            } else {
                "No accessible HTTP responses."
            }
        )
        .ok();
    } else {
        writeln!(
            out,
            "<table><thead><tr><th>URL</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            if tr { "Durum" } else { "Status" },
            if tr { "Teknolojiler" } else { "Technologies" },
            if tr { "Eksik Başlıklar" } else { "Missing Headers" },
            if tr { "Çerez Uyarıları" } else { "Cookie Issues" }
        )
        .ok();
        for obs in https {
            if let Observation::HttpResponse {
                url,
                status,
                security_info,
                ..
            } = obs
            {
                let (tech, missing, cookies) = match security_info {
                    Some(info) => (
                        if info.technologies.is_empty() {
                            "-".into()
                        } else {
                            escape_html(&info.technologies.join(", "))
                        },
                        if info.missing_headers.is_empty() {
                            "<span class=\"badge ok\">OK</span>".into()
                        } else {
                            escape_html(&info.missing_headers.join(", "))
                        },
                        if info.cookie_issues.is_empty() {
                            "-".into()
                        } else {
                            escape_html(&info.cookie_issues.join("; "))
                        },
                    ),
                    None => ("-".into(), "-".into(), "-".into()),
                };
                writeln!(
                    out,
                    "<tr><td><code>{}</code></td><td><code>{status}</code></td><td>{tech}</td><td>{missing}</td><td>{cookies}</td></tr>",
                    escape_html(url)
                )
                .ok();
            }
        }
        writeln!(out, "</tbody></table>").ok();
    }
    // Directories
    writeln!(
        out,
        "<h2>{}</h2>",
        if tr {
            "Dizin Adayları"
        } else {
            "Directory Candidates"
        }
    )
    .ok();
    let mut html_dir_seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let dir_obs: Vec<_> = report
        .observations
        .iter()
        .filter(|o| match o {
            Observation::DirectoryCandidate { url, status, .. } => {
                if display::is_soft404_probe_url(url) {
                    html_soft404 += 1;
                    false
                } else if *status == 404 || html_soft404_matched.contains(url.as_str()) {
                    html_filtered_404.insert(url.as_str());
                    false
                } else if html_http_seen.contains(url.as_str()) && !display::is_non_root_url(url) {
                    false
                } else {
                    html_dir_seen.insert(url.as_str())
                }
            }
            _ => false,
        })
        .collect();
    if dir_obs.is_empty() {
        writeln!(
            out,
            "<p class=\"muted\">{}</p>",
            if tr {
                "Erişilebilir dizin adayı yok."
            } else {
                "No accessible directory candidates."
            }
        )
        .ok();
    } else {
        writeln!(out, "<ul>").ok();
        for obs in dir_obs {
            if let Observation::DirectoryCandidate { url, status, .. } = obs {
                writeln!(
                    out,
                    "<li><code>{status}</code> <code>{}</code></li>",
                    escape_html(url)
                )
                .ok();
            }
        }
        writeln!(out, "</ul>").ok();
    }
    if let Some(note) =
        display::format_filtered_web_note(html_filtered_404.len(), html_soft404, lang)
    {
        writeln!(out, "<p class=\"muted\">{}</p>", escape_html(&note)).ok();
    }

    // CVE table
    writeln!(
        out,
        "<h2>{}</h2>",
        if tr {
            "CVE Adayları (Nmap Sürüm/CPE — Doğrulama Gerekir)"
        } else {
            "CVE Candidates (Nmap Version/CPE — Verification Required)"
        }
    )
    .ok();
    if report.findings.is_empty() {
        writeln!(
            out,
            "<p class=\"muted\">{}</p>",
            if tr {
                "CVE adayı bulunamadı."
            } else {
                "No CVE candidates found."
            }
        )
        .ok();
    } else {
        writeln!(
            out,
            "<table><thead><tr><th>CVE</th><th>{}</th><th>CVSS / EPSS</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            if tr { "Önem" } else { "Severity" },
            if tr { "Durum" } else { "Status" },
            if tr { "Hedef" } else { "Target" },
            if tr { "Özet ve Notlar" } else { "Summary & Notes" }
        )
        .ok();
        for f in &report.findings {
            let sev_cls = match f.severity {
                Severity::Critical => "sev-critical",
                Severity::High => "sev-high",
                Severity::Medium => "sev-medium",
                Severity::Low => "sev-low",
                Severity::Info => "sev-info",
            };
            let status_html = if f.status == FindingStatus::NotAffected {
                format!(
                    "<span class=\"badge ok\">{}</span>",
                    escape_html(display::finding_status_label(f.status, lang))
                )
            } else {
                escape_html(display::finding_status_label(f.status, lang))
            };
            let metrics = format!(
                "{}{}",
                f.cvss
                    .map(|c| format!("CVSS {c:.1}"))
                    .unwrap_or_else(|| "-".into()),
                f.epss
                    .map(|e| format!(" / EPSS {:.1}%", e * 100.0))
                    .unwrap_or_default()
            );
            let summary = if tr { &f.summary_tr } else { &f.summary_en };
            let note = if let Some(bn) = &f.backport_note {
                format!("<div class=\"warn\">{}</div>", escape_html(bn))
            } else if f.backport_possible {
                format!(
                    "<div class=\"warn\">{}</div>",
                    if tr {
                        "Dağıtım backport yaması olabilir; yalnız sürüm numarasına güvenmeyin."
                    } else {
                        "Distro backport patch may apply; do not rely on version string alone."
                    }
                )
            } else {
                String::new()
            };
            writeln!(
                out,
                "<tr><td><code>{}</code>{}</td><td><span class=\"badge {sev_cls}\">{}</span></td><td>{metrics}</td><td>{status_html}</td><td><code>{}</code><div class=\"muted\">{}</div></td><td>{}{note}</td></tr>",
                escape_html(&f.id),
                if f.kev { "<span class=\"badge kev\">KEV</span>" } else { "" },
                escape_html(display::severity_label(f.severity, lang)),
                escape_html(&f.target),
                escape_html(&f.service),
                escape_html(summary)
            )
            .ok();
        }
        writeln!(out, "</tbody></table>").ok();
    }

    // Evidence table
    writeln!(
        out,
        "<h2>{}</h2><table><thead><tr><th>ID</th><th>{}</th><th>SHA-256</th></tr></thead><tbody>",
        if tr {
            "Kanıt Bütünlüğü (SHA-256)"
        } else {
            "Evidence Integrity (SHA-256)"
        },
        if tr { "Dosya" } else { "File" }
    )
    .ok();
    for ev in &report.evidence {
        writeln!(
            out,
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
            escape_html(&ev.id),
            escape_html(&ev.path.display().to_string()),
            escape_html(ev.sha256.as_deref().unwrap_or("-"))
        )
        .ok();
    }
    writeln!(out, "</tbody></table></div></body></html>").ok();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{
            Finding, HttpSecurityInfo, Profile, REPORT_SCHEMA_VERSION, Scan, ScanStatus,
            ScriptOutput,
        },
        scope::Scope,
    };
    use std::{net::Ipv4Addr, num::NonZeroU16};

    fn sample() -> Report {
        Report {
            schema_version: REPORT_SCHEMA_VERSION,
            scan: Scan {
                id: "scan-exp1".into(),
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
                Observation::Service {
                    address: Ipv4Addr::LOCALHOST,
                    port: NonZeroU16::new(80).unwrap(),
                    name: "http".into(),
                    method: ServiceMethod::Probed,
                    tls: false,
                    product: Some("Apache httpd".into()),
                    version: Some("2.4.49".into()),
                    extrainfo: None,
                    cpes: vec![],
                    scripts: vec![ScriptOutput {
                        id: "http-title".into(),
                        output: "<script>alert(1)</script>".into(),
                    }],
                    evidence_id: "ev-1".into(),
                },
                Observation::HttpResponse {
                    url: "http://127.0.0.1/".into(),
                    address: Ipv4Addr::LOCALHOST,
                    status: 200,
                    location: None,
                    body_sha256: Some("abc".into()),
                    body_complete: true,
                    classification: "root".into(),
                    reference_evidence_ids: vec![],
                    security_info: Some(HttpSecurityInfo {
                        present_headers: vec![],
                        missing_headers: vec!["x-frame-options".into()],
                        technologies: vec!["Server: Apache/2.4.49".into()],
                        cookie_issues: vec!["sid: missing HttpOnly".into()],
                    }),
                    evidence_id: "ev-2".into(),
                },
            ],
            evidence: vec![],
            findings: vec![Finding {
                id: "CVE-2021-41773".into(),
                target: "127.0.0.1:80".into(),
                service: "Apache httpd 2.4.49".into(),
                matched_cpe: None,
                severity: Severity::High,
                cvss: Some(7.5),
                epss: Some(0.942),
                epss_percentile: Some(0.999),
                kev: true,
                status: FindingStatus::NeedsVerification,
                backport_possible: false,
                backport_note: Some("Debian bookworm: 2.4.57-1 ile yamalı".into()),
                summary_tr: "Özet TR".into(),
                summary_en: "Summary EN".into(),
                reference: None,
                source_evidence_ids: vec!["ev-1".into()],
            }],
        }
    }

    #[test]
    fn renders_html_and_markdown_with_xss_escaping_and_noclobber() {
        let rep = sample();
        let html = render_html(&rep, Lang::Tr);
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("EPSS 94.2%"));
        assert!(html.contains("x-frame-options"));
        assert!(html.contains("sid: missing HttpOnly"));
        assert!(html.contains("Debian bookworm: 2.4.57-1 ile yamalı"));

        let md = render_markdown(&rep, Lang::En);
        assert!(md.contains("Summary EN"));
        assert!(md.contains("94.2%"));
        assert!(md.contains("http-title"));

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("report.html");
        export_text_noclobber(&html, &out).unwrap();
        assert!(export_text_noclobber(&html, &out).is_err());
    }
}

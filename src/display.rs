use crate::{
    cve::{CatalogStatus, ImportSummary, UpdatePlan, UpdateSummary},
    cve_db::PurgeSummary,
    diff::ScanDiff,
    doctor::DoctorReport,
    model::{
        Finding, FindingStatus, Limits, Observation, Profile, Report, Scan, ScanStatus,
        ServiceMethod, Severity, TaskStatus,
    },
    presets::Preset,
    scope::{Scope, WebTarget},
    setup::{PackageChange, SetupPlan},
};
use clap::ValueEnum;
use std::{
    env,
    fmt::Write as _,
    io::{self, IsTerminal},
    path::Path,
    sync::atomic::{AtomicU8, Ordering},
};

static ACTIVE_LANG: AtomicU8 = AtomicU8::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum Lang {
    #[default]
    Tr,
    En,
}

impl Lang {
    pub fn set_active(self) {
        let code = match self {
            Self::Tr => 0,
            Self::En => 1,
        };
        ACTIVE_LANG.store(code, Ordering::Relaxed);
    }

    pub fn active() -> Self {
        match ACTIVE_LANG.load(Ordering::Relaxed) {
            1 => Self::En,
            _ => Self::Tr,
        }
    }

    pub fn is_tr(self) -> bool {
        matches!(self, Self::Tr)
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB ({bytes} B)", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB ({bytes} B)", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn use_color() -> bool {
    io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none()
}

fn wrap_ansi(text: &str, code: &str) -> String {
    if use_color() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

pub fn style_title(text: &str) -> String {
    wrap_ansi(text, "1;36")
}

pub fn style_ok(text: &str) -> String {
    wrap_ansi(text, "1;32")
}

pub fn style_warn(text: &str) -> String {
    wrap_ansi(text, "1;33")
}

pub fn style_err(text: &str) -> String {
    wrap_ansi(text, "1;31")
}

pub fn style_dim(text: &str) -> String {
    wrap_ansi(text, "2")
}

pub fn style_accent(text: &str) -> String {
    wrap_ansi(text, "1")
}

fn badge(ok: bool, lang: Lang) -> String {
    let raw = match (ok, lang) {
        (true, Lang::Tr) => "[TAMAM]",
        (false, Lang::Tr) => "[HATA]",
        (true, Lang::En) => "[OK]",
        (false, Lang::En) => "[FAIL]",
    };
    if ok { style_ok(raw) } else { style_err(raw) }
}

pub fn scan_status_label(status: &ScanStatus, lang: Lang) -> &'static str {
    match (status, lang) {
        (ScanStatus::Running, Lang::Tr) => "çalışıyor",
        (ScanStatus::Completed, Lang::Tr) => "tamamlandı",
        (ScanStatus::Failed, Lang::Tr) => "başarısız",
        (ScanStatus::Partial, Lang::Tr) => "kısmi",
        (ScanStatus::Cancelled, Lang::Tr) => "iptal edildi",
        (ScanStatus::Interrupted, Lang::Tr) => "kesildi",
        (ScanStatus::Running, Lang::En) => "running",
        (ScanStatus::Completed, Lang::En) => "completed",
        (ScanStatus::Failed, Lang::En) => "failed",
        (ScanStatus::Partial, Lang::En) => "partial",
        (ScanStatus::Cancelled, Lang::En) => "cancelled",
        (ScanStatus::Interrupted, Lang::En) => "interrupted",
    }
}

pub fn task_status_label(status: &TaskStatus, lang: Lang) -> &'static str {
    match (status, lang) {
        (TaskStatus::Pending, Lang::Tr) => "bekliyor",
        (TaskStatus::Running, Lang::Tr) => "çalışıyor",
        (TaskStatus::Succeeded, Lang::Tr) => "başarılı",
        (TaskStatus::Failed, Lang::Tr) => "başarısız",
        (TaskStatus::Cancelled, Lang::Tr) => "iptal",
        (TaskStatus::Skipped, Lang::Tr) => "atlandı",
        (TaskStatus::Interrupted, Lang::Tr) => "kesildi",
        (TaskStatus::Pending, Lang::En) => "pending",
        (TaskStatus::Running, Lang::En) => "running",
        (TaskStatus::Succeeded, Lang::En) => "succeeded",
        (TaskStatus::Failed, Lang::En) => "failed",
        (TaskStatus::Cancelled, Lang::En) => "cancelled",
        (TaskStatus::Skipped, Lang::En) => "skipped",
        (TaskStatus::Interrupted, Lang::En) => "interrupted",
    }
}

fn profile_label(profile: Profile) -> &'static str {
    match profile {
        Profile::Quick => "quick",
        Profile::Standard => "standard",
    }
}

fn action_label(action: &str, lang: Lang) -> &str {
    match (action, lang) {
        ("keep", Lang::Tr) => "koru",
        ("install", Lang::Tr) => "kur",
        ("upgrade", Lang::Tr) => "güncelle",
        ("keep", Lang::En) => "keep",
        ("install", Lang::En) => "install",
        ("upgrade", Lang::En) => "upgrade",
        (other, _) => other,
    }
}

pub fn classification_label(value: &str, lang: Lang) -> &str {
    match (value, lang) {
        ("matched", Lang::Tr) => "soft-404 eşleşti",
        ("distinct", Lang::Tr) => "farklı (distinct)",
        ("unknown", Lang::Tr) => "belirsiz",
        ("unclassified", Lang::Tr) => "sınıflandırılmadı",
        ("matched", Lang::En) => "soft-404 matched",
        ("distinct", Lang::En) => "distinct",
        ("unknown", Lang::En) => "unknown",
        ("unclassified", Lang::En) => "unclassified",
        (other, _) => other,
    }
}

fn web_target_str(target: &WebTarget) -> &str {
    match target {
        WebTarget::Hostname(value) | WebTarget::Url(value) => value.as_str(),
    }
}

pub fn render_doctor(report: &DoctorReport, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if tr {
        writeln!(out, "{}", style_title("MERGEN Sistem ve Önkoşul Kontrolü")).ok();
        writeln!(out, "{}", style_dim("=================================")).ok();
    } else {
        writeln!(
            out,
            "{}",
            style_title("MERGEN System and Prerequisite Check")
        )
        .ok();
        writeln!(out, "{}", style_dim("====================================")).ok();
    }
    let distro = report.platform.distro.as_deref().unwrap_or("-");
    writeln!(
        out,
        "{:<8} Platform      : {}/{} ({distro})",
        badge(report.platform.ok, lang),
        report.platform.os,
        report.platform.arch
    )
    .ok();
    if !report.platform.ok {
        writeln!(out, "         -> {}", report.platform.detail).ok();
    }

    writeln!(out).ok();
    writeln!(out, "{}", if tr { "Araçlar:" } else { "Tools:" }).ok();
    for tool in &report.tools {
        let ver = tool.version.as_deref().unwrap_or("-");
        let path = tool
            .path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "  {:<8} {:<12} {:<30} {path}",
            badge(tool.ok, lang),
            tool.name,
            ver
        )
        .ok();
        if !tool.ok {
            writeln!(out, "           -> {}", tool.detail).ok();
        } else if tool.name == "rustscan" && tool.sha256.is_some() {
            writeln!(
                out,
                "           -> {}",
                if tr {
                    "Doğrulanmış Kali 2.4.1-0kali1 paketi (SHA-256 eşleşti)"
                } else {
                    "Verified Kali 2.4.1-0kali1 package (SHA-256 matched)"
                }
            )
            .ok();
        }
    }

    writeln!(out).ok();
    writeln!(
        out,
        "{:<8} {:<13} : {}",
        badge(report.isolation.ok, lang),
        if tr { "İzolasyon" } else { "Isolation" },
        if report.isolation.ok {
            if tr {
                "Bubblewrap user/PID namespace ve Feroxbuster mount testi geçti"
            } else {
                "Bubblewrap user/PID namespace and Feroxbuster mount smoke passed"
            }
        } else {
            report.isolation.detail.as_str()
        }
    )
    .ok();
    writeln!(
        out,
        "{:<8} {:<13} : {}",
        badge(report.wordlist.ok, lang),
        "Wordlist",
        if report.wordlist.ok {
            if tr {
                format!(
                    "Gömülü SecLists listesi ve lisans doğrulandı ({} girdi, SHA-256 eşleşti)",
                    report.wordlist.entries
                )
            } else {
                format!(
                    "Bundled SecLists wordlist and license verified ({} entries, SHA-256 matched)",
                    report.wordlist.entries
                )
            }
        } else {
            report.wordlist.detail.clone()
        }
    )
    .ok();
    writeln!(
        out,
        "{:<8} {:<13} : {}",
        badge(report.ca_bundle.ok, lang),
        if tr { "CA Deposu" } else { "CA Bundle" },
        if report.ca_bundle.ok {
            format!(
                "{} {}",
                report.ca_bundle.path,
                if tr { "(okunabilir)" } else { "(readable)" }
            )
        } else {
            report.ca_bundle.detail.clone()
        }
    )
    .ok();
    writeln!(
        out,
        "{:<8} {:<13} : {}",
        badge(report.data_directory.ok, lang),
        if tr { "Veri Dizini" } else { "Data Dir" },
        if !report.data_directory.ok {
            report.data_directory.detail.clone()
        } else if report.data_directory.exists {
            let mode = report.data_directory.mode.as_deref().unwrap_or("0700");
            if tr {
                format!(
                    "{} (izin: {mode}, özel ve kullanıcıya ait)",
                    report.data_directory.path.display()
                )
            } else {
                format!(
                    "{} (mode: {mode}, private and owned by user)",
                    report.data_directory.path.display()
                )
            }
        } else if tr {
            format!(
                "{} (henüz oluşturulmadı; üst dizin yazılabilir)",
                report.data_directory.path.display()
            )
        } else {
            format!(
                "{} (not created yet; parent directory is writable)",
                report.data_directory.path.display()
            )
        }
    )
    .ok();

    writeln!(out).ok();
    if report.ok {
        writeln!(
            out,
            "{}",
            style_ok(if tr {
                "Sonuç: HAZIR — MERGEN tarama çalıştırmaya hazır."
            } else {
                "Result: READY — MERGEN is ready to run scans."
            })
        )
        .ok();
    } else {
        writeln!(
            out,
            "{}",
            style_err(if tr {
                "Sonuç: EKSİK ÖNKOŞUL — Eksik paketleri incelemek için: mergen setup --dry-run"
            } else {
                "Result: MISSING PREREQUISITES — Review missing packages with: mergen setup --dry-run"
            })
        )
        .ok();
    }
    writeln!(
        out,
        "{}",
        if tr {
            "İpucu: Makinece okunabilir çıktı için: mergen doctor --json"
        } else {
            "Tip: For machine-readable output, run: mergen doctor --json"
        }
    )
    .ok();
    out
}

pub fn render_setup_plan(plan: &SetupPlan, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if tr {
        writeln!(out, "{}", style_title("MERGEN Kurulum Planı")).ok();
        writeln!(out, "{}", style_dim("====================")).ok();
        writeln!(
            out,
            "{:<18} {:<10} {:<20} {:<20} Kaynak",
            "Paket", "İşlem", "Kurulu", "Aday"
        )
        .ok();
    } else {
        writeln!(out, "{}", style_title("MERGEN Setup Plan")).ok();
        writeln!(out, "{}", style_dim("=================")).ok();
        writeln!(
            out,
            "{:<18} {:<10} {:<20} {:<20} Source",
            "Package", "Action", "Installed", "Candidate"
        )
        .ok();
    }
    for pkg in &plan.packages {
        let installed = pkg.installed_version.as_deref().unwrap_or("-");
        let candidate = pkg.candidate_version.as_deref().unwrap_or("-");
        let source = pkg.source.as_deref().unwrap_or("-");
        writeln!(
            out,
            "{:<18} {:<10} {:<20} {:<20} {source}",
            pkg.package,
            action_label(&pkg.action, lang),
            installed,
            candidate
        )
        .ok();
    }
    writeln!(out).ok();
    if !plan.changes_required {
        writeln!(
            out,
            "{}",
            if tr {
                "Durum: Tüm uyumlu paketler zaten kurulu. Değişiklik gerekmiyor."
            } else {
                "Status: All compatible packages are already installed. No changes required."
            }
        )
        .ok();
    } else {
        if tr {
            writeln!(
                out,
                "Kurulacak paket/bağımlılık sayısı : {}",
                plan.simulated_installs.len()
            )
            .ok();
            writeln!(
                out,
                "Tahmini indirme boyutu            : {}",
                format_bytes(plan.download_bytes)
            )
            .ok();
            writeln!(
                out,
                "Tahmini kurulu boyut              : {} KiB",
                plan.installed_kib
            )
            .ok();
        } else {
            writeln!(
                out,
                "Packages/dependencies to install  : {}",
                plan.simulated_installs.len()
            )
            .ok();
            writeln!(
                out,
                "Estimated download size           : {}",
                format_bytes(plan.download_bytes)
            )
            .ok();
            writeln!(
                out,
                "Estimated installed size          : {} KiB",
                plan.installed_kib
            )
            .ok();
        }
        for cmd in &plan.privileged_commands {
            writeln!(
                out,
                "{:<34}: {}",
                if tr {
                    "Çalıştırılacak komut"
                } else {
                    "Command to execute"
                },
                cmd.join(" ")
            )
            .ok();
        }
    }
    writeln!(
        out,
        "{:<34}: {}",
        if tr {
            "Wordlist kontrolü"
        } else {
            "Wordlist check"
        },
        if plan.wordlist.ok {
            if tr {
                format!("doğrulandı ({} girdi)", plan.wordlist.entries)
            } else {
                format!("verified ({} entries)", plan.wordlist.entries)
            }
        } else {
            plan.wordlist.detail.clone()
        }
    )
    .ok();
    writeln!(
        out,
        "{}",
        if tr {
            "Not: APT paket kurulumlarında otomatik geri alma (rollback) yoktur; yarıda kalan kurulumda dpkg-query farkı raporlanır."
        } else {
            "Note: APT package installation has no automatic rollback; partial failures report the dpkg-query diff."
        }
    )
    .ok();
    writeln!(
        out,
        "{}",
        if tr {
            "İpucu: JSON çıktı için: mergen setup --dry-run --json"
        } else {
            "Tip: For JSON output, run: mergen setup --dry-run --json"
        }
    )
    .ok();
    out
}

pub fn render_setup_outcome(
    status: &str,
    changes_applied: bool,
    plan: &SetupPlan,
    doctor: Option<&DoctorReport>,
    changed_packages: &[PackageChange],
    lang: Lang,
) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    match status {
        "already_satisfied" => {
            writeln!(
                out,
                "{}",
                if tr {
                    "Kurulum sonucu: ZATEN HAZIR — Tüm uyumlu paketler kurulu, hiçbir değişiklik yapılmadı."
                } else {
                    "Setup result: ALREADY SATISFIED — All compatible packages are installed; no changes were made."
                }
            )
            .ok();
            writeln!(out).ok();
            if let Some(doc) = doctor {
                out.push_str(&render_doctor(doc, lang));
            }
        }
        "installed" => {
            writeln!(
                out,
                "{}",
                if tr {
                    format!(
                        "Kurulum sonucu: TAMAMLANDI ({} paket/bağımlılık işlendi).",
                        plan.simulated_installs.len()
                    )
                } else {
                    format!(
                        "Setup result: INSTALLED ({} package(s)/dependencies processed).",
                        plan.simulated_installs.len()
                    )
                }
            )
            .ok();
            writeln!(out).ok();
            if let Some(doc) = doctor {
                out.push_str(&render_doctor(doc, lang));
            }
        }
        _ => {
            writeln!(
                out,
                "{}",
                if tr {
                    "Kurulum sonucu: BAŞARISIZ — Kurulum tamamlanamadı."
                } else {
                    "Setup result: FAILED — Installation did not complete."
                }
            )
            .ok();
            if changes_applied && !changed_packages.is_empty() {
                writeln!(
                    out,
                    "{}",
                    if tr {
                        "Değişen paketler (dpkg-query farkı):"
                    } else {
                        "Changed packages (dpkg-query diff):"
                    }
                )
                .ok();
                for pkg in changed_packages {
                    writeln!(
                        out,
                        "  - {} : {} ({}) -> {} ({})",
                        pkg.package,
                        pkg.before_status.as_deref().unwrap_or("-"),
                        pkg.before_version.as_deref().unwrap_or("-"),
                        pkg.after_status.as_deref().unwrap_or("-"),
                        pkg.after_version.as_deref().unwrap_or("-")
                    )
                    .ok();
                }
            }
            writeln!(
                out,
                "{}",
                if tr {
                    "Not: APT için otomatik geri alma (rollback) yoktur."
                } else {
                    "Note: APT has no automatic rollback."
                }
            )
            .ok();
        }
    }
    out
}

pub fn render_dry_run(
    scope: &Scope,
    profile: Profile,
    limits: &Limits,
    discovery_port_count: usize,
    insecure_tls: bool,
    wordlist: Option<&Path>,
    lang: Lang,
) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if tr {
        writeln!(
            out,
            "{}",
            style_title("MERGEN Tarama Önizlemesi (--dry-run)")
        )
        .ok();
        writeln!(out, "{}", style_dim("====================================")).ok();
        writeln!(
            out,
            "Bu modda hiçbir araç çalıştırılmaz, DNS veya ağ bağlantısı yapılmaz."
        )
        .ok();
    } else {
        writeln!(out, "{}", style_title("MERGEN Scan Preview (--dry-run)")).ok();
        writeln!(out, "{}", style_dim("===============================")).ok();
        writeln!(
            out,
            "No tools are launched and no DNS or network connections are made in this mode."
        )
        .ok();
    }
    writeln!(out).ok();
    writeln!(
        out,
        "{:<24}: {}",
        if tr { "Profil" } else { "Profile" },
        profile_label(profile)
    )
    .ok();
    writeln!(
        out,
        "{:<24}: {}",
        if tr { "IPv4 hedefleri" } else { "IPv4 targets" },
        format_ip_list(scope, lang)
    )
    .ok();
    writeln!(
        out,
        "{:<24}: {}",
        if tr { "Web hedefleri" } else { "Web targets" },
        format_web_list(scope)
    )
    .ok();
    writeln!(
        out,
        "{:<24}: {}",
        if tr {
            "Hariç tutulanlar"
        } else {
            "Exclusions"
        },
        if scope.excluded.is_empty() {
            "-".into()
        } else {
            scope.excluded.join(", ")
        }
    )
    .ok();
    writeln!(
        out,
        "{:<24}: {}",
        if tr {
            "TCP keşif port sayısı"
        } else {
            "TCP discovery ports"
        },
        discovery_port_count
    )
    .ok();
    writeln!(
        out,
        "{:<24}: {}/sn",
        if tr {
            "HTTP hız sınırı"
        } else {
            "HTTP rate limit"
        },
        limits.http_requests_per_second
    )
    .ok();
    writeln!(
        out,
        "{:<24}: {} sn",
        if tr {
            "Origin süre bütçesi"
        } else {
            "Origin time budget"
        },
        limits.directory_seconds
    )
    .ok();
    writeln!(
        out,
        "{:<24}: {}",
        if tr {
            "Dizin derinliği"
        } else {
            "Directory depth"
        },
        limits.directory_depth.map_or_else(
            || if tr {
                "kapalı (quick profil)".into()
            } else {
                "disabled (quick profile)".into()
            },
            |d| {
                if tr {
                    format!("en fazla {d} alt seviye")
                } else {
                    format!("up to {d} subdirectory levels")
                }
            }
        )
    )
    .ok();
    if matches!(profile, Profile::Standard) {
        let wl = wordlist.map_or_else(
            || {
                if tr {
                    "gömülü sabit SecLists listesi".into()
                } else {
                    "bundled pinned SecLists list".into()
                }
            },
            |p| p.display().to_string(),
        );
        writeln!(out, "{:<24}: {wl}", "Wordlist").ok();
    }
    writeln!(
        out,
        "{:<24}: {}",
        if tr {
            "TLS doğrulama"
        } else {
            "TLS verification"
        },
        if insecure_tls {
            if tr {
                "KAPALI (--insecure-tls)"
            } else {
                "OFF (--insecure-tls)"
            }
        } else if tr {
            "AÇIK (varsayılan)"
        } else {
            "ON (default)"
        }
    )
    .ok();

    writeln!(out).ok();
    writeln!(
        out,
        "{}",
        if tr {
            "Planlanan aşamalar:"
        } else {
            "Planned stages:"
        }
    )
    .ok();
    if !scope.network.is_empty() {
        writeln!(
            out,
            "  1. {}",
            if tr {
                "RustScan ile açık TCP port keşfi"
            } else {
                "TCP port discovery with RustScan"
            }
        )
        .ok();
        writeln!(
            out,
            "  2. {}",
            if tr {
                "Yalnız bulunan portlarda Nmap hafif servis tespiti"
            } else {
                "Light Nmap service detection on discovered ports only"
            }
        )
        .ok();
    }
    writeln!(
        out,
        "  - {}",
        if tr {
            "DNS IPv4 sabitleme ve HTTP doğrulama (redirect/proxy kapalı)"
        } else {
            "DNS IPv4 pinning and HTTP verification (redirects/proxies off)"
        }
    )
    .ok();
    if matches!(profile, Profile::Standard) {
        writeln!(
            out,
            "  - {}",
            if tr {
                "Bubblewrap izole Feroxbuster dizin keşfi (normal başlangıç GET + 2 kontrol GET, sonra seçilen hız)"
            } else {
                "Bubblewrap-isolated Feroxbuster directory discovery (1 base GET + 2 control GETs, then selected rate)"
            }
        )
        .ok();
    }
    writeln!(out).ok();
    writeln!(
        out,
        "{}",
        if tr {
            "İpucu: JSON önizleme için komut sonuna --json ekleyin."
        } else {
            "Tip: Add --json for machine-readable preview output."
        }
    )
    .ok();
    out
}

pub fn render_scan_confirmation(
    scope: &Scope,
    profile: Profile,
    origin_budget_secs: u64,
    http_rate: u32,
    insecure_tls: bool,
    wordlist: Option<&Path>,
    lang: Lang,
) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if tr {
        writeln!(out, "{}", style_title("MERGEN Tarama Onay Özeti")).ok();
        writeln!(out, "{}", style_dim("========================")).ok();
        writeln!(out, "  IPv4 hedefleri   : {}", format_ip_list(scope, lang)).ok();
        writeln!(out, "  Web hedefleri    : {}", format_web_list(scope)).ok();
        if !scope.excluded.is_empty() {
            writeln!(out, "  Hariç tutulanlar : {}", scope.excluded.join(", ")).ok();
        }
        writeln!(out, "  Profil           : {}", profile_label(profile)).ok();
        writeln!(out, "  Origin bütçesi   : {origin_budget_secs} sn").ok();
        writeln!(out, "  HTTP hızı        : {http_rate}/sn").ok();
        writeln!(
            out,
            "  TLS doğrulama    : {}",
            if insecure_tls {
                "KAPALI (--insecure-tls)"
            } else {
                "AÇIK"
            }
        )
        .ok();
        if matches!(profile, Profile::Standard) {
            let wl = wordlist.map_or_else(
                || "gömülü sabit SecLists listesi".into(),
                |p| p.display().to_string(),
            );
            writeln!(out, "  Wordlist         : {wl}").ok();
            writeln!(
                out,
                "  Feroxbuster notu : Her dizin görevi 1 başlangıç GET + 2 onaylı kontrol GET yapar; en fazla 2 alt seviye."
            )
            .ok();
        }
        writeln!(
            out,
            "  Kapsam notu      : Redirect/proxy kapalıdır; URL hedefi port taraması yetkisi vermez."
        )
        .ok();
    } else {
        writeln!(out, "MERGEN Scan Confirmation Summary").ok();
        writeln!(out, "================================").ok();
        writeln!(out, "  IPv4 targets     : {}", format_ip_list(scope, lang)).ok();
        writeln!(out, "  Web targets      : {}", format_web_list(scope)).ok();
        if !scope.excluded.is_empty() {
            writeln!(out, "  Exclusions       : {}", scope.excluded.join(", ")).ok();
        }
        writeln!(out, "  Profile          : {}", profile_label(profile)).ok();
        writeln!(out, "  Origin budget    : {origin_budget_secs} s").ok();
        writeln!(out, "  HTTP rate        : {http_rate}/s").ok();
        writeln!(
            out,
            "  TLS verification : {}",
            if insecure_tls {
                "OFF (--insecure-tls)"
            } else {
                "ON"
            }
        )
        .ok();
        if matches!(profile, Profile::Standard) {
            let wl = wordlist.map_or_else(
                || "bundled pinned SecLists list".into(),
                |p| p.display().to_string(),
            );
            writeln!(out, "  Wordlist         : {wl}").ok();
            writeln!(
                out,
                "  Feroxbuster note : Each directory task sends 1 base GET + 2 approved control GETs; max depth 2."
            )
            .ok();
        }
        writeln!(
            out,
            "  Scope note       : Redirects/proxies are off; URL targets never authorize port scanning."
        )
        .ok();
    }
    out
}

/// Returns true for internal soft-404 calibration probe URLs generated by MERGEN.
pub fn is_soft404_probe_url(url: &str) -> bool {
    url.contains("/__mergen_missing_")
}

/// Returns true when an HTTP observation represents an accessible endpoint
/// rather than a hard 404 or a soft-404 matched response.
pub fn is_accessible_http(status: u16, classification: &str) -> bool {
    status != 404 && classification != "matched"
}

/// Returns a concise localized note summarizing filtered 404/soft-404 paths
/// and internal soft-404 calibration probes.
pub fn format_filtered_web_note(
    filtered_404: usize,
    soft404_probes: usize,
    lang: Lang,
) -> Option<String> {
    if filtered_404 == 0 && soft404_probes == 0 {
        return None;
    }
    let tr = lang.is_tr();
    let msg = match (filtered_404, soft404_probes, tr) {
        (n, 0, true) => format!("Filtrelenen 404 / soft-404: {n} yol; ham JSON raporda saklıdır."),
        (0, m, true) => format!(
            "Soft-404 kalibrasyonu: {m} dahili kontrol gizlendi; ham JSON raporda saklıdır."
        ),
        (n, m, true) => format!(
            "Filtrelenen 404 / soft-404: {n} yol (+ {m} kalibrasyon kontrolü); ham JSON raporda saklıdır."
        ),
        (n, 0, false) => {
            format!("Filtered 404 / soft-404: {n} path(s); preserved in raw JSON report.")
        }
        (0, m, false) => format!(
            "Soft-404 calibration: {m} internal probe(s) hidden; preserved in raw JSON report."
        ),
        (n, m, false) => format!(
            "Filtered 404 / soft-404: {n} path(s) (+ {m} calibration probe(s)); preserved in raw JSON report."
        ),
    };
    Some(msg)
}

/// Returns true when a URL has a non-root path component (e.g. `/admin`, `/api/`).
pub fn is_non_root_url(url: &str) -> bool {
    url::Url::parse(url)
        .map(|u| u.path() != "/" && !u.path().is_empty())
        .unwrap_or(false)
}

pub fn render_scan_summary(report: &Report, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    let mut unique_ports = std::collections::BTreeSet::new();
    let (mut probed, mut table, mut dns, mut http, mut dirs) = (0, 0, 0, 0, 0);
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
            Observation::DnsResolution { .. } => dns += 1,
            Observation::HttpResponse { url, .. } => {
                if !is_soft404_probe_url(url) {
                    http += 1;
                }
            }
            Observation::DirectoryCandidate { .. } => dirs += 1,
        }
    }
    let ports = unique_ports.len();
    writeln!(out).ok();
    if tr {
        writeln!(out, "{}", style_title("Tarama Özeti")).ok();
        writeln!(out, "{}", style_dim("------------")).ok();
        writeln!(out, "Tarama ID : {}", report.scan.id).ok();
        writeln!(
            out,
            "Durum     : {}",
            scan_status_label(&report.scan.status, lang)
        )
        .ok();
        writeln!(
            out,
            "Bulgular  : {ports} açık TCP portu, {probed} doğrulanmış servis (probed), {table} tablo tahmini, {dns} DNS, {http} HTTP yanıtı, {dirs} dizin adayı"
        )
        .ok();
        if !report.scan.scope.network.is_empty() && ports == 0 {
            writeln!(
                out,
                "{}",
                style_warn(
                    "Uyarı     : Açık TCP portu bulunmadı (hedef erişilemez/açılışta olabilir, güvenlik duvarı paket düşürüyor olabilir veya portlar quick ilk 1.000 dışındadır)."
                )
            )
            .ok();
        }
        if !report.findings.is_empty() {
            writeln!(
                out,
                "CVE Adayı : {} aday (doğrulama gerekir; backport kontrolü yapın)",
                report.findings.len()
            )
            .ok();
        }
        writeln!(
            out,
            "Kanıtlar  : {} ham kanıt dosyası (SHA-256 doğrulamalı)",
            report.evidence.len()
        )
        .ok();
        writeln!(out, "Detaylar  : mergen scans show {}", report.scan.id).ok();
        writeln!(
            out,
            "JSON rapor: mergen report {} --format json --output rapor.json",
            report.scan.id
        )
        .ok();
    } else {
        writeln!(out, "Scan Summary").ok();
        writeln!(out, "------------").ok();
        writeln!(out, "Scan ID   : {}", report.scan.id).ok();
        writeln!(
            out,
            "Status    : {}",
            scan_status_label(&report.scan.status, lang)
        )
        .ok();
        writeln!(
            out,
            "Findings  : {ports} open TCP port(s), {probed} probed service(s), {table} table guess(es), {dns} DNS, {http} HTTP response(s), {dirs} directory candidate(s)"
        )
        .ok();
        if !report.scan.scope.network.is_empty() && ports == 0 {
            writeln!(
                out,
                "{}",
                style_warn(
                    "Warning   : No open TCP ports found (target may be unreachable/booting, filtered by a firewall, or ports may be outside quick top-1000)."
                )
            )
            .ok();
        }
        if !report.findings.is_empty() {
            writeln!(
                out,
                "CVE       : {} candidate(s) (verification required; check distro backports)",
                report.findings.len()
            )
            .ok();
        }
        writeln!(
            out,
            "Evidence  : {} raw evidence file(s) (SHA-256 verified)",
            report.evidence.len()
        )
        .ok();
        writeln!(out, "Details   : mergen scans show {}", report.scan.id).ok();
        writeln!(
            out,
            "JSON      : mergen report {} --format json --output report.json",
            report.scan.id
        )
        .ok();
    }
    out
}

pub fn render_scans_list(scans: &[Scan], lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if scans.is_empty() {
        writeln!(
            out,
            "{}",
            if tr {
                "Henüz kayıtlı tarama bulunmuyor."
            } else {
                "No saved scans found."
            }
        )
        .ok();
        return out;
    }
    if tr {
        writeln!(
            out,
            "{:<18} {:<14} {:<10} {:<24} Başlangıç",
            "Tarama ID", "Durum", "Profil", "Hedefler"
        )
        .ok();
    } else {
        writeln!(
            out,
            "{:<18} {:<14} {:<10} {:<24} Started",
            "Scan ID", "Status", "Profile", "Targets"
        )
        .ok();
    }
    writeln!(out, "{}", "-".repeat(90)).ok();
    for scan in scans {
        let targets = if !scan.scope.network.is_empty() {
            let first = scan.scope.network.iter().next().expect("nonempty network");
            if scan.scope.network.len() == 1 {
                first.to_string()
            } else {
                format!("{first} (+{})", scan.scope.network.len() - 1)
            }
        } else if let Some(first) = scan.scope.web.iter().next() {
            let s = web_target_str(first);
            if scan.scope.web.len() == 1 {
                truncate(s, 23)
            } else {
                format!("{} (+{})", truncate(s, 17), scan.scope.web.len() - 1)
            }
        } else {
            "-".into()
        };
        writeln!(
            out,
            "{:<18} {:<14} {:<10} {:<24} {}",
            scan.id,
            scan_status_label(&scan.status, lang),
            profile_label(scan.profile),
            targets,
            scan.started_at
        )
        .ok();
    }
    writeln!(out).ok();
    writeln!(
        out,
        "{}",
        if tr {
            "İpucu: Detay görmek için 'mergen scans show <ID>', JSON için '--json' ekleyin."
        } else {
            "Tip: Run 'mergen scans show <ID>' for details, or add '--json' for JSON output."
        }
    )
    .ok();
    out
}

pub fn render_report_text(report: &Report, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if tr {
        writeln!(out, "{}", style_title("MERGEN Tarama Raporu")).ok();
        writeln!(out, "{}", style_dim("====================")).ok();
        writeln!(out, "Tarama ID  : {}", report.scan.id).ok();
        writeln!(
            out,
            "Durum      : {}",
            scan_status_label(&report.scan.status, lang)
        )
        .ok();
        writeln!(out, "Profil     : {}", profile_label(report.scan.profile)).ok();
        writeln!(
            out,
            "TLS        : {}",
            if report.scan.insecure_tls {
                "doğrulama KAPALI (--insecure-tls)"
            } else {
                "doğrulama AÇIK"
            }
        )
        .ok();
        writeln!(out, "Başlangıç  : {}", report.scan.started_at).ok();
        writeln!(
            out,
            "Bitiş      : {}",
            report.scan.finished_at.as_deref().unwrap_or("-")
        )
        .ok();
        writeln!(
            out,
            "IPv4       : {}",
            format_ip_list(&report.scan.scope, lang)
        )
        .ok();
        writeln!(out, "Web        : {}", format_web_list(&report.scan.scope)).ok();
    } else {
        writeln!(out, "MERGEN Scan Report").ok();
        writeln!(out, "==================").ok();
        writeln!(out, "Scan ID    : {}", report.scan.id).ok();
        writeln!(
            out,
            "Status     : {}",
            scan_status_label(&report.scan.status, lang)
        )
        .ok();
        writeln!(out, "Profile    : {}", profile_label(report.scan.profile)).ok();
        writeln!(
            out,
            "TLS        : {}",
            if report.scan.insecure_tls {
                "verification OFF (--insecure-tls)"
            } else {
                "verification ON"
            }
        )
        .ok();
        writeln!(out, "Started    : {}", report.scan.started_at).ok();
        writeln!(
            out,
            "Finished   : {}",
            report.scan.finished_at.as_deref().unwrap_or("-")
        )
        .ok();
        writeln!(
            out,
            "IPv4       : {}",
            format_ip_list(&report.scan.scope, lang)
        )
        .ok();
        writeln!(out, "Web        : {}", format_web_list(&report.scan.scope)).ok();
    }

    #[allow(clippy::type_complexity)]
    let mut port_map: std::collections::BTreeMap<
        (std::net::Ipv4Addr, u16),
        Option<(
            &str,
            &ServiceMethod,
            bool,
            Option<&str>,
            Option<&str>,
            &[crate::model::ScriptOutput],
        )>,
    > = std::collections::BTreeMap::new();
    for obs in &report.observations {
        match obs {
            Observation::OpenTcpPort { address, port, .. } => {
                port_map.entry((*address, port.get())).or_insert(None);
            }
            Observation::Service {
                address,
                port,
                name,
                method,
                tls,
                product,
                version,
                scripts,
                ..
            } => {
                let key = (*address, port.get());
                let keep_existing = matches!(
                    port_map.get(&key),
                    Some(Some((_, ServiceMethod::Probed, _, _, _, _)))
                ) && matches!(method, ServiceMethod::Table);
                if !keep_existing {
                    port_map.insert(
                        key,
                        Some((
                            name.as_str(),
                            method,
                            *tls,
                            product.as_deref(),
                            version.as_deref(),
                            scripts.as_slice(),
                        )),
                    );
                }
            }
            _ => {}
        }
    }
    if !port_map.is_empty() {
        writeln!(out).ok();
        writeln!(
            out,
            "{}",
            style_title(if tr {
                "Açık TCP Portları ve Servisler:"
            } else {
                "Open TCP Ports and Services:"
            })
        )
        .ok();
        for ((addr, port), svc) in port_map {
            let badge = style_ok(if tr { "[AÇIK]" } else { "[OPEN]" });
            if let Some((name, method, tls, product, version, scripts)) = svc {
                let method_str = match (method, tr) {
                    (ServiceMethod::Probed, true) => "aktif prob (probed)",
                    (ServiceMethod::Table, true) => "port tablosu tahmini (table)",
                    (ServiceMethod::Probed, false) => "probed",
                    (ServiceMethod::Table, false) => "table guess",
                };
                let tls_note = if tls { " [TLS]" } else { "" };
                let detail = match (product, version) {
                    (Some(p), Some(v)) => format!(" ({p} {v})"),
                    (Some(p), None) => format!(" ({p})"),
                    (None, Some(v)) => format!(" ({v})"),
                    (None, None) => String::new(),
                };
                writeln!(
                    out,
                    "  {badge} {addr}:{port} -> {name}{detail}{tls_note} [{method_str}]"
                )
                .ok();
                for s in scripts {
                    writeln!(out, "      [script:{}] {}", s.id, truncate(&s.output, 160)).ok();
                }
            } else {
                writeln!(out, "  {badge} {addr}:{port}").ok();
            }
        }
    } else if !report.scan.scope.network.is_empty() {
        writeln!(out).ok();
        writeln!(
            out,
            "{}",
            style_warn(if tr {
                "Uyarı: Açık TCP portu bulunmadı (hedef erişilemez/açılışta olabilir, güvenlik duvarı paket düşürüyor olabilir veya portlar quick ilk 1.000 dışındadır)."
            } else {
                "Warning: No open TCP ports found (target may be unreachable/booting, filtered by a firewall, or ports may be outside quick top-1000)."
            })
        )
        .ok();
    }

    let dns_records: Vec<_> = report
        .observations
        .iter()
        .filter_map(|o| match o {
            Observation::DnsResolution {
                hostname,
                selected_address,
                resolver,
                ..
            } => Some((hostname.as_str(), *selected_address, resolver.as_str())),
            _ => None,
        })
        .collect();
    if !dns_records.is_empty() {
        writeln!(out).ok();
        writeln!(
            out,
            "{}",
            if tr {
                "DNS Çözümlemeleri:"
            } else {
                "DNS Resolutions:"
            }
        )
        .ok();
        for (host, ip, resolver) in dns_records {
            writeln!(out, "  - {host} -> {ip} ({resolver})").ok();
        }
    }

    let soft404_matched_urls: std::collections::BTreeSet<&str> = report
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

    struct MergedWebEntry<'a> {
        url: &'a str,
        status: u16,
        location: Option<&'a str>,
        classification: &'a str,
        security_info: Option<&'a crate::model::HttpSecurityInfo>,
        is_dir: bool,
    }

    let mut soft404_probes = 0usize;
    let mut filtered_404_urls: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut web_map: std::collections::BTreeMap<&str, MergedWebEntry<'_>> =
        std::collections::BTreeMap::new();

    for obs in &report.observations {
        match obs {
            Observation::HttpResponse {
                url,
                status,
                location,
                classification,
                security_info,
                ..
            } => {
                if is_soft404_probe_url(url) {
                    soft404_probes += 1;
                    continue;
                }
                if !is_accessible_http(*status, classification) {
                    filtered_404_urls.insert(url.as_str());
                    continue;
                }
                let entry = web_map.entry(url.as_str()).or_insert(MergedWebEntry {
                    url: url.as_str(),
                    status: *status,
                    location: location.as_deref(),
                    classification: classification.as_str(),
                    security_info: security_info.as_ref(),
                    is_dir: false,
                });
                entry.status = *status;
                if location.is_some() {
                    entry.location = location.as_deref();
                }
                if !classification.is_empty() {
                    entry.classification = classification.as_str();
                }
                if security_info.is_some() {
                    entry.security_info = security_info.as_ref();
                }
            }
            Observation::DirectoryCandidate { url, status, .. } => {
                if is_soft404_probe_url(url) {
                    soft404_probes += 1;
                    continue;
                }
                if *status == 404 || soft404_matched_urls.contains(url.as_str()) {
                    filtered_404_urls.insert(url.as_str());
                    continue;
                }
                let non_root = is_non_root_url(url);
                let entry = web_map.entry(url.as_str()).or_insert(MergedWebEntry {
                    url: url.as_str(),
                    status: *status,
                    location: None,
                    classification: "",
                    security_info: None,
                    is_dir: true,
                });
                if non_root {
                    entry.is_dir = true;
                }
            }
            _ => {}
        }
    }

    let mut web_entries: Vec<MergedWebEntry<'_>> = web_map.into_values().collect();
    web_entries.sort_by_key(|e| {
        let rank = match e.status {
            200..=299 => 0,
            300..=399 => 1,
            401 | 403 => 2,
            400..=499 => 3,
            _ => 4,
        };
        (rank, e.url)
    });

    if !web_entries.is_empty() || !filtered_404_urls.is_empty() || soft404_probes > 0 {
        writeln!(out).ok();
        writeln!(
            out,
            "{}",
            style_title(if tr {
                "Erişilebilir HTTP Yolları ve Dizinler:"
            } else {
                "Accessible HTTP Paths and Directories:"
            })
        )
        .ok();
        if web_entries.is_empty() {
            writeln!(
                out,
                "  {}",
                style_dim(if tr {
                    "Erişilebilir HTTP yolu veya dizin bulunmadı."
                } else {
                    "No accessible HTTP paths or directories found."
                })
            )
            .ok();
        }
        let mut seen_sec_origins = std::collections::BTreeSet::new();
        for entry in web_entries {
            let status_tag = format!("[{}]", entry.status);
            let styled_status = match entry.status {
                200..=299 => style_ok(&status_tag),
                300..=399 | 401 | 403 => style_warn(&status_tag),
                _ => style_dim(&status_tag),
            };
            let kind = match (entry.is_dir, tr) {
                (true, true) => "DİZİN",
                (true, false) => "DIR",
                (false, _) => "HTTP",
            };
            let mut line = format!("  - {styled_status} [{kind}] {}", entry.url);
            if !entry.classification.is_empty() && entry.classification != "unclassified" {
                write!(
                    line,
                    " ({})",
                    classification_label(entry.classification, lang)
                )
                .ok();
            }
            if let Some(loc) = entry.location {
                write!(
                    line,
                    " -> {}: {loc}",
                    if tr {
                        "yönlendirme (izlenmedi)"
                    } else {
                        "redirect (not followed)"
                    }
                )
                .ok();
            }
            writeln!(out, "{line}").ok();
            if let Some(info) = entry.security_info {
                let origin = url::Url::parse(entry.url)
                    .map(|u| u.origin().ascii_serialization())
                    .unwrap_or_else(|_| entry.url.to_owned());
                if seen_sec_origins.insert(origin) {
                    if !info.technologies.is_empty() {
                        writeln!(
                            out,
                            "      {}: {}",
                            if tr { "Teknoloji" } else { "Tech" },
                            info.technologies.join(", ")
                        )
                        .ok();
                    }
                    if !info.missing_headers.is_empty() {
                        writeln!(
                            out,
                            "      {}: {}",
                            if tr {
                                "Eksik başlık"
                            } else {
                                "Missing headers"
                            },
                            info.missing_headers.join(", ")
                        )
                        .ok();
                    }
                    for c in &info.cookie_issues {
                        writeln!(out, "      {}: {c}", if tr { "Çerez" } else { "Cookie" }).ok();
                    }
                }
            }
        }
        if let Some(note) = format_filtered_web_note(filtered_404_urls.len(), soft404_probes, lang)
        {
            writeln!(out, "  {}", style_dim(&note)).ok();
        }
    }

    if !report.findings.is_empty() {
        writeln!(out).ok();
        writeln!(
            out,
            "{}",
            style_warn(if tr {
                "CVE Adayları (Nmap Sürüm/CPE — Doğrulama Gerekir):"
            } else {
                "CVE Candidates (Nmap Version/CPE — Verification Required):"
            })
        )
        .ok();
        for f in &report.findings {
            writeln!(out, "{}", format_finding_line(f, lang)).ok();
        }
    }

    let (mut ok, mut failed, mut skipped, mut cancelled, mut interrupted) = (0, 0, 0, 0, 0);
    let mut non_ok = Vec::new();
    for task in &report.tasks {
        match task.status {
            TaskStatus::Succeeded => ok += 1,
            TaskStatus::Failed => {
                failed += 1;
                non_ok.push(task);
            }
            TaskStatus::Skipped => {
                skipped += 1;
                non_ok.push(task);
            }
            TaskStatus::Cancelled => {
                cancelled += 1;
                non_ok.push(task);
            }
            TaskStatus::Interrupted => {
                interrupted += 1;
                non_ok.push(task);
            }
            _ => {}
        }
    }
    writeln!(out).ok();
    if tr {
        writeln!(
            out,
            "Görev Özeti: {} başarılı, {} başarısız, {} atlandı, {} iptal, {} kesildi",
            ok, failed, skipped, cancelled, interrupted
        )
        .ok();
    } else {
        writeln!(
            out,
            "Task Summary: {} succeeded, {} failed, {} skipped, {} cancelled, {} interrupted",
            ok, failed, skipped, cancelled, interrupted
        )
        .ok();
    }
    for task in non_ok {
        writeln!(
            out,
            "  - [{}] {} ({}): {}",
            task_status_label(&task.status, lang),
            task.module,
            task.target,
            task.detail.as_deref().unwrap_or("-")
        )
        .ok();
    }

    let truncated = report.evidence.iter().filter(|e| e.truncated).count();
    if tr {
        writeln!(
            out,
            "Kanıtlar: {} dosya ({truncated} kesilmiş)",
            report.evidence.len()
        )
        .ok();
        writeln!(
            out,
            "Ham JSON rapor için: mergen report {} --format json",
            report.scan.id
        )
        .ok();
    } else {
        writeln!(
            out,
            "Evidence: {} file(s) ({truncated} truncated)",
            report.evidence.len()
        )
        .ok();
        writeln!(
            out,
            "For raw JSON report: mergen report {} --format json",
            report.scan.id
        )
        .ok();
    }
    out
}

fn format_ip_list(scope: &Scope, lang: Lang) -> String {
    if scope.network.is_empty() {
        return "-".into();
    }
    let count = scope.network.len();
    let sample: Vec<_> = scope
        .network
        .iter()
        .take(4)
        .map(|ip| ip.to_string())
        .collect();
    if count <= 4 {
        sample.join(", ")
    } else if lang.is_tr() {
        format!("{} ... (toplam {count} IP)", sample.join(", "))
    } else {
        format!("{} ... ({count} total IPs)", sample.join(", "))
    }
}

fn format_web_list(scope: &Scope) -> String {
    if scope.web.is_empty() {
        return "-".into();
    }
    scope
        .web
        .iter()
        .map(web_target_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn truncate(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

pub fn severity_label(severity: Severity, lang: Lang) -> &'static str {
    match (severity, lang) {
        (Severity::Critical, Lang::Tr) => "KRİTİK",
        (Severity::High, Lang::Tr) => "YÜKSEK",
        (Severity::Medium, Lang::Tr) => "ORTA",
        (Severity::Low, Lang::Tr) => "DÜŞÜK",
        (Severity::Info, Lang::Tr) => "BİLGİ",
        (Severity::Critical, Lang::En) => "CRITICAL",
        (Severity::High, Lang::En) => "HIGH",
        (Severity::Medium, Lang::En) => "MEDIUM",
        (Severity::Low, Lang::En) => "LOW",
        (Severity::Info, Lang::En) => "INFO",
    }
}

pub fn finding_status_label(status: FindingStatus, lang: Lang) -> &'static str {
    match (status, lang) {
        (FindingStatus::Potential, Lang::Tr) => "potansiyel",
        (FindingStatus::NeedsVerification, Lang::Tr) => "doğrulama gerekir",
        (FindingStatus::Confirmed, Lang::Tr) => "doğrulandı",
        (FindingStatus::NotAffected, Lang::Tr) => "etkilenmiyor",
        (FindingStatus::Unknown, Lang::Tr) => "belirsiz",
        (FindingStatus::Potential, Lang::En) => "potential",
        (FindingStatus::NeedsVerification, Lang::En) => "needs verification",
        (FindingStatus::Confirmed, Lang::En) => "confirmed",
        (FindingStatus::NotAffected, Lang::En) => "not affected",
        (FindingStatus::Unknown, Lang::En) => "unknown",
    }
}

pub fn format_finding_line(f: &Finding, lang: Lang) -> String {
    let tr = lang.is_tr();
    let sev = severity_label(f.severity, lang);
    let sev_colored = match f.severity {
        Severity::Critical | Severity::High => style_err(&format!("[{sev}]")),
        Severity::Medium => style_warn(&format!("[{sev}]")),
        _ => style_dim(&format!("[{sev}]")),
    };
    let kev = if f.kev { " [KEV]" } else { "" };
    let cvss = f.cvss.map(|c| format!(" CVSS {c:.1}")).unwrap_or_default();
    let epss = f
        .epss
        .map(|e| format!(" EPSS {:.1}%", e * 100.0))
        .unwrap_or_default();
    let summary = if tr { &f.summary_tr } else { &f.summary_en };
    let backport = if let Some(note) = &f.backport_note {
        format!("\n      * {note}")
    } else if f.backport_possible {
        if tr {
            "\n      ! Dağıtım backport yaması olabilir; yalnız sürüm numarasına güvenmeyin.".into()
        } else {
            "\n      ! Distro backport patch may apply; do not rely on version string alone.".into()
        }
    } else {
        String::new()
    };
    let cpe = f
        .matched_cpe
        .as_deref()
        .map(|c| format!(" | {c}"))
        .unwrap_or_default();
    format!(
        "  - {sev_colored} {}{kev}{cvss}{epss} | {} ({}){cpe}\n      {} [{}]{backport}",
        f.id,
        f.target,
        f.service,
        summary,
        finding_status_label(f.status, lang)
    )
}

pub fn render_cve_status(status: &CatalogStatus, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    let db_mb = (status.nvd_db_size_bytes as f64) / (1024.0 * 1024.0);
    if tr {
        writeln!(out, "{}", style_title("MERGEN Çevrimdışı CVE Veritabanı")).ok();
        writeln!(out, "{}", style_dim("=================================")).ok();
        writeln!(
            out,
            "Gömülü katalog    : {} kayıt (güncelleme: {})",
            status.bundled_entries, status.bundled_updated_at
        )
        .ok();
        if status.nvd_db_exists {
            let last = status.nvd_last_updated.as_deref().unwrap_or("-");
            writeln!(
                out,
                "NVD SQLite DB     : {} CVE, {} CPE aralığı, {:.1} MiB ({} akış, son: {})",
                status.nvd_cve_count, status.nvd_range_count, db_mb, status.nvd_feeds_synced, last
            )
            .ok();
            writeln!(out, "                    {}", status.nvd_db_path.display()).ok();
        } else {
            writeln!(
                out,
                "NVD SQLite DB     : kurulu değil ({})",
                status.nvd_db_path.display()
            )
            .ok();
        }
        writeln!(
            out,
            "Yerel ek katalog  : {} kayıt ({})",
            status.local_catalog_entries,
            status.local_catalog_path.display()
        )
        .ok();
        writeln!(
            out,
            "CISA KEV listesi  : {} kayıt ({})",
            status.kev_entries,
            status.kev_path.display()
        )
        .ok();
        writeln!(out, "EPSS skorları     : {} kayıt", status.epss_count).ok();
        writeln!(out, "Debian Tracker    : {} kayıt", status.debian_fix_count).ok();
        writeln!(
            out,
            "Etkin toplam      : {} benzersiz CVE",
            status.effective_entries
        )
        .ok();
        writeln!(out).ok();
        writeln!(out, "Not: Taramalar sırasında internete çıkılmaz.").ok();
        writeln!(
            out,
            "     Güncellemek/kurmak için: mergen cve update [--since YIL | --full | --source kev|epss|debian]"
        )
        .ok();
        if status.nvd_db_exists
            || status.kev_entries > 0
            || status.local_catalog_entries > 0
            || status.epss_count > 0
            || status.debian_fix_count > 0
        {
            writeln!(out, "     Diskten kaldırmak için : mergen cve purge").ok();
        }
    } else {
        writeln!(out, "{}", style_title("MERGEN Offline CVE Database")).ok();
        writeln!(out, "{}", style_dim("===========================")).ok();
        writeln!(
            out,
            "Bundled catalog   : {} entries (updated: {})",
            status.bundled_entries, status.bundled_updated_at
        )
        .ok();
        if status.nvd_db_exists {
            let last = status.nvd_last_updated.as_deref().unwrap_or("-");
            writeln!(
                out,
                "NVD SQLite DB     : {} CVEs, {} CPE ranges, {:.1} MiB ({} feeds, last: {})",
                status.nvd_cve_count, status.nvd_range_count, db_mb, status.nvd_feeds_synced, last
            )
            .ok();
            writeln!(out, "                    {}", status.nvd_db_path.display()).ok();
        } else {
            writeln!(
                out,
                "NVD SQLite DB     : not installed ({})",
                status.nvd_db_path.display()
            )
            .ok();
        }
        writeln!(
            out,
            "Local overlay     : {} entries ({})",
            status.local_catalog_entries,
            status.local_catalog_path.display()
        )
        .ok();
        writeln!(
            out,
            "CISA KEV feed     : {} entries ({})",
            status.kev_entries,
            status.kev_path.display()
        )
        .ok();
        writeln!(out, "EPSS scores       : {} entries", status.epss_count).ok();
        writeln!(
            out,
            "Debian Tracker    : {} entries",
            status.debian_fix_count
        )
        .ok();
        writeln!(
            out,
            "Effective total   : {} unique CVEs",
            status.effective_entries
        )
        .ok();
        writeln!(out).ok();
        writeln!(out, "Note: Scans never query the network.").ok();
        writeln!(
            out,
            "      Install/update: mergen cve update [--since YEAR | --full | --source kev|epss|debian]"
        )
        .ok();
        if status.nvd_db_exists
            || status.kev_entries > 0
            || status.local_catalog_entries > 0
            || status.epss_count > 0
            || status.debian_fix_count > 0
        {
            writeln!(out, "      Remove DB     : mergen cve purge").ok();
        }
    }
    out
}

pub fn render_cve_update_plan(plan: &UpdatePlan, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if tr {
        writeln!(out, "{}", style_title("MERGEN CVE Güncelleme Planı")).ok();
        writeln!(out, "{}", style_dim("============================")).ok();
        if !plan.nvd_feeds.is_empty() {
            let years = match (plan.start_year, plan.end_year) {
                (Some(s), Some(e)) => format!("{s}..={e}"),
                _ => "-".into(),
            };
            writeln!(out, "NVD kaynağı       : {}", plan.base_url).ok();
            writeln!(out, "Yıl aralığı       : {years}").ok();
            writeln!(
                out,
                "NVD akış sayısı   : {} ({})",
                plan.nvd_feeds.len(),
                plan.nvd_feeds.join(", ")
            )
            .ok();
            writeln!(out, "SQLite hedef      : {}", plan.db_path.display()).ok();
        }
        if plan.include_kev {
            writeln!(out, "CISA KEV kaynağı  : {}", plan.kev_url).ok();
            writeln!(out, "KEV hedef         : {}", plan.kev_path.display()).ok();
        }
        if plan.include_epss {
            writeln!(out, "EPSS kaynağı      : {}", plan.epss_url).ok();
        }
        if plan.include_debian {
            writeln!(out, "Debian kaynağı    : {}", plan.debian_url).ok();
        }
        writeln!(
            out,
            "Not               : Değişmeyen akışlar SHA-256 kontrolüyle atlanır; geçici .gz dosyaları otomatik silinir."
        )
        .ok();
    } else {
        writeln!(out, "{}", style_title("MERGEN CVE Update Plan")).ok();
        writeln!(out, "{}", style_dim("=======================")).ok();
        if !plan.nvd_feeds.is_empty() {
            let years = match (plan.start_year, plan.end_year) {
                (Some(s), Some(e)) => format!("{s}..={e}"),
                _ => "-".into(),
            };
            writeln!(out, "NVD source        : {}", plan.base_url).ok();
            writeln!(out, "Year window       : {years}").ok();
            writeln!(
                out,
                "NVD feed count    : {} ({})",
                plan.nvd_feeds.len(),
                plan.nvd_feeds.join(", ")
            )
            .ok();
            writeln!(out, "SQLite target     : {}", plan.db_path.display()).ok();
        }
        if plan.include_kev {
            writeln!(out, "CISA KEV source   : {}", plan.kev_url).ok();
            writeln!(out, "KEV target        : {}", plan.kev_path.display()).ok();
        }
        if plan.include_epss {
            writeln!(out, "EPSS source       : {}", plan.epss_url).ok();
        }
        if plan.include_debian {
            writeln!(out, "Debian source     : {}", plan.debian_url).ok();
        }
        writeln!(
            out,
            "Note              : Unchanged feeds are skipped via SHA-256; temporary .gz files are removed automatically."
        )
        .ok();
    }
    out
}

pub fn render_cve_update_summary(summary: &UpdateSummary, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    let db_mb = (summary.db_size_bytes as f64) / (1024.0 * 1024.0);
    if tr {
        writeln!(out, "{}", style_ok("CVE veritabanı güncellendi")).ok();
        for f in &summary.feeds {
            if f.status == "skipped" {
                writeln!(out, "  - {:<24} güncel (atlandı)", f.feed_name).ok();
            } else {
                writeln!(
                    out,
                    "  - {:<24} {} CVE, {} aralık, {} reddedilen",
                    f.feed_name, f.cves_indexed, f.ranges_indexed, f.cves_rejected
                )
                .ok();
            }
        }
        if let Some(kev) = summary.kev_entries {
            writeln!(
                out,
                "  - CISA KEV                 {kev} kayıt ({} DB eşleşmesi)",
                summary.kev_matched_in_db
            )
            .ok();
        }
        if let Some(epss) = summary.epss_entries {
            writeln!(out, "  - EPSS                     {epss} skor").ok();
        }
        if let Some(deb) = summary.debian_fix_entries {
            writeln!(out, "  - Debian Tracker           {deb} kayıt").ok();
        }
        writeln!(
            out,
            "  SQLite DB : {} CVE, {} CPE aralığı, {:.1} MiB ({})",
            summary.db_cve_count,
            summary.db_range_count,
            db_mb,
            summary.db_path.display()
        )
        .ok();
    } else {
        writeln!(out, "{}", style_ok("CVE database updated")).ok();
        for f in &summary.feeds {
            if f.status == "skipped" {
                writeln!(out, "  - {:<24} up to date (skipped)", f.feed_name).ok();
            } else {
                writeln!(
                    out,
                    "  - {:<24} {} CVEs, {} ranges, {} rejected",
                    f.feed_name, f.cves_indexed, f.ranges_indexed, f.cves_rejected
                )
                .ok();
            }
        }
        if let Some(kev) = summary.kev_entries {
            writeln!(
                out,
                "  - CISA KEV                 {kev} entries ({} DB matches)",
                summary.kev_matched_in_db
            )
            .ok();
        }
        if let Some(epss) = summary.epss_entries {
            writeln!(out, "  - EPSS                     {epss} scores").ok();
        }
        if let Some(deb) = summary.debian_fix_entries {
            writeln!(out, "  - Debian Tracker           {deb} entries").ok();
        }
        writeln!(
            out,
            "  SQLite DB : {} CVEs, {} CPE ranges, {:.1} MiB ({})",
            summary.db_cve_count,
            summary.db_range_count,
            db_mb,
            summary.db_path.display()
        )
        .ok();
    }
    out
}

pub fn render_scan_diff(d: &ScanDiff, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    writeln!(
        out,
        "{}",
        style_title(&if tr {
            format!("Tarama Fark Raporu: {} -> {}", d.old_scan_id, d.new_scan_id)
        } else {
            format!("Scan Diff Report: {} -> {}", d.old_scan_id, d.new_scan_id)
        })
    )
    .ok();
    writeln!(
        out,
        "{}",
        style_dim("========================================")
    )
    .ok();
    if !d.has_changes {
        writeln!(
            out,
            "{}",
            if tr {
                "İki tarama arasında fark bulunamadı."
            } else {
                "No differences found between the two scans."
            }
        )
        .ok();
        return out;
    }
    if !d.added_ports.is_empty() || !d.removed_ports.is_empty() {
        writeln!(out, "\n{}:", if tr { "TCP Portları" } else { "TCP Ports" }).ok();
        for p in &d.added_ports {
            writeln!(out, "  {} {p}", style_ok("+")).ok();
        }
        for p in &d.removed_ports {
            writeln!(out, "  {} {p}", style_err("-")).ok();
        }
    }
    if !d.added_services.is_empty()
        || !d.removed_services.is_empty()
        || !d.changed_services.is_empty()
    {
        writeln!(out, "\n{}:", if tr { "Servisler" } else { "Services" }).ok();
        for s in &d.added_services {
            writeln!(
                out,
                "  {} {} -> {} [{}]",
                style_ok("+"),
                s.target,
                s.service,
                s.method
            )
            .ok();
        }
        for c in &d.changed_services {
            writeln!(
                out,
                "  {} {} : {} => {}",
                style_warn("~"),
                c.target,
                c.old_service,
                c.new_service
            )
            .ok();
        }
        for s in &d.removed_services {
            writeln!(
                out,
                "  {} {} -> {} [{}]",
                style_err("-"),
                s.target,
                s.service,
                s.method
            )
            .ok();
        }
    }
    if !d.added_directories.is_empty() || !d.removed_directories.is_empty() {
        writeln!(
            out,
            "\n{}:",
            if tr {
                "Dizin Adayları"
            } else {
                "Directory Candidates"
            }
        )
        .ok();
        for u in &d.added_directories {
            writeln!(out, "  {} {u}", style_ok("+")).ok();
        }
        for u in &d.removed_directories {
            writeln!(out, "  {} {u}", style_err("-")).ok();
        }
    }
    if !d.added_findings.is_empty() || !d.removed_findings.is_empty() {
        writeln!(
            out,
            "\n{}:",
            if tr {
                "CVE Adayları"
            } else {
                "CVE Candidates"
            }
        )
        .ok();
        for f in &d.added_findings {
            let kev = if f.kev { " [KEV]" } else { "" };
            writeln!(
                out,
                "  {} {}{kev} ({}) @ {} [{}]",
                style_err("+"),
                f.id,
                f.severity,
                f.target,
                f.service
            )
            .ok();
        }
        for f in &d.removed_findings {
            writeln!(
                out,
                "  {} {} ({}) @ {} [{}]",
                style_ok("-"),
                f.id,
                f.severity,
                f.target,
                f.service
            )
            .ok();
        }
    }
    out
}

pub fn render_presets_list(list: &[Preset], lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if list.is_empty() {
        writeln!(
            out,
            "{}",
            if tr {
                "Kayıtlı tarama şablonu yok. Eklemek için: mergen presets save <ad> <hedef>"
            } else {
                "No saved presets. Add one with: mergen presets save <name> <target>"
            }
        )
        .ok();
        return out;
    }
    writeln!(
        out,
        "{}",
        style_title(if tr {
            "Kayıtlı Tarama Şablonları"
        } else {
            "Saved Scan Presets"
        })
    )
    .ok();
    for p in list {
        let mut flags = Vec::new();
        if p.insecure_tls {
            flags.push("insecure-tls");
        }
        if p.passive_scripts {
            flags.push("passive-scripts");
        }
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(", "))
        };
        let ports_str = if p.ports.is_empty() {
            String::new()
        } else {
            format!(
                " ports={}",
                p.ports
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        writeln!(
            out,
            "  - {:<18} {:?}  {}{ports_str}{flag_str}",
            p.name, p.profile, p.target
        )
        .ok();
    }
    out
}

pub fn render_cve_purge(summary: &PurgeSummary, lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    let mb = (summary.freed_bytes as f64) / (1024.0 * 1024.0);
    if summary.removed_files.is_empty() {
        writeln!(
            out,
            "{}",
            if tr {
                "Silinecek yerel NVD SQLite veya CVE ek dosyası bulunamadı."
            } else {
                "No local NVD SQLite or CVE overlay files found to remove."
            }
        )
        .ok();
        return out;
    }
    if tr {
        writeln!(
            out,
            "{} ({} dosya, {:.2} MiB boşaltıldı)",
            style_ok("Yerel CVE veritabanı temizlendi"),
            summary.removed_files.len(),
            mb
        )
        .ok();
    } else {
        writeln!(
            out,
            "{} ({} files, {:.2} MiB freed)",
            style_ok("Local CVE database purged"),
            summary.removed_files.len(),
            mb
        )
        .ok();
    }
    for p in &summary.removed_files {
        writeln!(out, "  - {}", p.display()).ok();
    }
    out
}

pub fn render_cve_lookup(query: &str, findings: &[Finding], lang: Lang) -> String {
    let mut out = String::new();
    let tr = lang.is_tr();
    if findings.is_empty() {
        writeln!(
            out,
            "{}",
            if tr {
                format!("'{query}' için çevrimdışı CVE kataloğunda eşleşme bulunamadı.")
            } else {
                format!("No matches found in the offline CVE catalog for '{query}'.")
            }
        )
        .ok();
        return out;
    }
    writeln!(
        out,
        "{}",
        style_title(&if tr {
            format!(
                "CVE Adayları — {query} ({} eşleşme, doğrulama gerekir)",
                findings.len()
            )
        } else {
            format!(
                "CVE Candidates — {query} ({} match(es), verification required)",
                findings.len()
            )
        })
    )
    .ok();
    for f in findings {
        writeln!(out, "{}", format_finding_line(f, lang)).ok();
    }
    out
}

pub fn render_cve_import(summary: &ImportSummary, lang: Lang) -> String {
    let mut out = String::new();
    if lang.is_tr() {
        writeln!(out, "{}", style_ok("CVE verisi içe aktarıldı")).ok();
        writeln!(out, "  Tür    : {}", summary.kind).ok();
        writeln!(out, "  Kayıt  : {}", summary.entries).ok();
        writeln!(out, "  Konum  : {}", summary.destination.display()).ok();
        writeln!(out, "  SHA256 : {}", summary.sha256).ok();
    } else {
        writeln!(out, "{}", style_ok("CVE data imported")).ok();
        writeln!(out, "  Kind   : {}", summary.kind).ok();
        writeln!(out, "  Count  : {}", summary.entries).ok();
        writeln!(out, "  Path   : {}", summary.destination.display()).ok();
        writeln!(out, "  SHA256 : {}", summary.sha256).ok();
    }
    out
}

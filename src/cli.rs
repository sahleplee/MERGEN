use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use mergen::{
    cve, diff,
    display::{self, Lang},
    doctor,
    model::Profile,
    presets::{self, Preset},
    report::{export_json, write_json},
    report_export,
    scan::{self, ScanOptions},
    scope::Scope,
    setup::{self, SetupOptions},
    store::Store,
    tui,
};
use serde_json::json;
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    num::NonZeroU16,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

type CliError = (u8, String);

#[derive(Parser)]
#[command(
    version,
    about = "MERGEN — Yetkili güvenlik değerlendirmeleri için yerel laboratuvar pilotu (tam ekran için: mergen tui)"
)]
struct Cli {
    /// Yerel tarama geçmişi dizinini geçersiz kılar.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Makinece okunabilir JSON çıktısı üretir.
    #[arg(long, global = true)]
    json: bool,
    /// Terminal çıktı dili (varsayılan: tr; MERGEN_LANG ile de ayarlanabilir).
    #[arg(long, global = true, value_enum)]
    lang: Option<Lang>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Etkileşimli tam ekran terminal arayüzünü (TUI) başlatır.
    Tui,
    /// Çevrimdışı CVE aday veritabanını yönetir ve sorgular.
    Cve {
        #[command(subcommand)]
        command: CveCommand,
    },
    /// Sistem, araç sürümleri, Bubblewrap izolasyonu ve veri dizini izinlerini salt okunur denetler.
    Doctor,
    /// Uyumlu Kali APT bağımlılıklarını planlar ve onayınızla kurar.
    Setup {
        /// Etkileşimsiz onay verir; yalnız mevcut uyumlu planı uygular.
        #[arg(long)]
        yes: bool,
        /// Kurulum yapmadan planı ve indirme boyutlarını gösterir.
        #[arg(long)]
        dry_run: bool,
    },
    /// Belirlenen kapsam içinde keşif taraması çalıştırır veya planı önizler.
    Scan {
        /// Kapsam allow listesine eklenecek hedef (IPv4, CIDR, hostname veya HTTP(S) URL).
        #[arg(required_unless_present_any = ["scope", "preset", "resume"])]
        target: Option<String>,
        /// Çoklu hedef ve hariç tutma kurallarını içeren TOML kapsam dosyası.
        #[arg(long)]
        scope: Option<PathBuf>,
        /// Kayıtlı bir tarama şablonunu (`mergen presets`) kullanır.
        #[arg(long)]
        preset: Option<String>,
        /// Yarıda kalan veya kısmi biten bir taramayı tamamlanan hedefleri atlayarak sürdürür.
        #[arg(long)]
        resume: Option<String>,
        /// Tarama profili: quick (ilk 1.000 port) veya standard (tüm TCP + dizin keşfi).
        #[arg(long, value_enum)]
        profile: Option<Profile>,
        /// Etkileşimsiz onay verir; kapsamı genişletmez.
        #[arg(long)]
        yes: bool,
        /// Araç çalıştırmadan ve ağ bağlantısı kurmadan planı gösterir.
        #[arg(long)]
        dry_run: bool,
        /// Kendinden imzalı laboratuvar TLS sertifikaları için doğrulamayı kapatır.
        #[arg(long)]
        insecure_tls: bool,
        /// Yalnız pasif/bilgi amaçlı Nmap betiklerini çalıştırır (http-title, ssl-cert, ssh2-enum-algos).
        #[arg(long)]
        passive_scripts: bool,
        /// RustScan TCP keşif port kümesini değiştirir (virgülle ayrılmış).
        #[arg(long, value_delimiter = ',')]
        ports: Vec<NonZeroU16>,
        /// standard profilde kullanılacak yerel UTF-8 wordlist dosyası (en çok 1 MiB).
        #[arg(long)]
        wordlist: Option<PathBuf>,
        /// Saniyedeki HTTP istek sınırı (1..=50, varsayılan: 20).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=50))]
        http_rate: Option<u32>,
        /// RustScan paralel bağlantı batch boyutu (64..=4500, varsayılan: 1500).
        #[arg(long, value_parser = clap::value_parser!(u16).range(64..=4500))]
        batch_size: Option<u16>,
        /// Görev/origin süre sınırı üst limiti (saniye, 1..=1800).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1800))]
        task_timeout: Option<u32>,
    },
    /// Kayıtlı tarama şablonlarını (preset) yönetir.
    Presets {
        #[command(subcommand)]
        command: PresetsCommand,
    },
    /// Kayıtlı tarama geçmişini listeler veya bir taramanın özetini gösterir.
    Scans {
        #[command(subcommand)]
        command: ScansCommand,
    },
    /// Saklanan tarama raporunu JSON, metin, HTML veya Markdown olarak dışa aktarır.
    Report {
        /// Gösterilecek veya dışa aktarılacak tarama ID'si.
        scan_id: String,
        /// Rapor biçimi (varsayılan: json, Schema 1).
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        /// Çıktı dosyası yolu (mevcut dosyanın üzerine yazılmaz).
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CveSourceArg {
    All,
    Nvd,
    Kev,
    Epss,
    Debian,
}

#[derive(Subcommand)]
enum CveCommand {
    /// Gömülü/yerel CVE ve isteğe bağlı NVD SQLite veritabanı durumunu gösterir.
    Status,
    /// Çevrimdışı CVE veritabanında ürün adı, CPE veya CVE ID sorgular.
    Lookup {
        /// Ürün adı (ör: openssh, apache), CPE 2.2/2.3 veya CVE ID (ör: CVE-2021-41773).
        query: String,
        /// İsteğe bağlı sürüm (ör: 8.2p1, 2.4.49).
        version: Option<String>,
        /// Gösterilecek en fazla kayıt sayısı (0 = sınırsız; sürüm verilmediğinde varsayılan 50).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Yerel MERGEN kataloğu, CISA KEV veya NVD JSON 2.0 (.json / .json.gz) dosyasını içe aktarır.
    Import {
        /// İçe aktarılacak JSON veya .json.gz dosyası yolu.
        file: PathBuf,
    },
    /// NVD JSON 2.0 ve/veya CISA KEV verilerini açık onayla indirip yerel SQLite DB'ye kurar/günceller.
    Update {
        /// Güncellenecek kaynak: all, nvd veya kev.
        #[arg(long, value_enum, default_value = "all")]
        source: CveSourceArg,
        /// NVD başlangıç yılı (varsayılan: son 5 yıl, en düşük: 2002).
        #[arg(long, conflicts_with = "full")]
        since: Option<u16>,
        /// 2002'den bugüne tüm NVD yıllık akışlarını indirir.
        #[arg(long)]
        full: bool,
        /// İndirme yapmadan planlanan akışları ve hedef yolları gösterir.
        #[arg(long)]
        dry_run: bool,
        /// Etkileşimsiz onay verir.
        #[arg(long)]
        yes: bool,
    },
    /// İsteğe bağlı indirilen NVD SQLite ve yerel CVE dosyalarını diskten siler.
    Purge {
        /// Etkileşimsiz onay verir.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum PresetsCommand {
    /// Kayıtlı tarama şablonlarını listeler.
    List,
    /// Yeni bir tarama şablonu kaydeder (aynı isim varsa günceller).
    Save {
        /// Şablon adı (harf, rakam, '.', '_', '-').
        name: String,
        /// Hedef (IPv4, CIDR, hostname veya HTTP(S) URL).
        target: String,
        #[arg(long, value_enum, default_value = "standard")]
        profile: Profile,
        #[arg(long, value_delimiter = ',')]
        ports: Vec<NonZeroU16>,
        #[arg(long)]
        wordlist: Option<PathBuf>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=50))]
        http_rate: Option<u32>,
        #[arg(long, value_parser = clap::value_parser!(u16).range(64..=4500))]
        batch_size: Option<u16>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1800))]
        task_timeout: Option<u32>,
        #[arg(long)]
        insecure_tls: bool,
        #[arg(long)]
        passive_scripts: bool,
    },
    /// Kayıtlı bir tarama şablonunu siler.
    Delete {
        /// Silinecek şablon adı.
        name: String,
    },
}

#[derive(Subcommand)]
enum ScansCommand {
    /// Kayıtlı taramaları listeler.
    List,
    /// Belirtilen taramanın özetini ve bulgularını gösterir.
    Show {
        /// Gösterilecek tarama ID'si.
        scan_id: String,
    },
    /// İki tarama arasındaki port, servis, dizin ve CVE farklarını gösterir.
    Diff {
        /// Eski (referans) tarama ID'si.
        old_scan_id: String,
        /// Yeni tarama ID'si.
        new_scan_id: String,
    },
    /// Kayıtlı bir taramayı (veya --all ile tüm geçmişi) ve kanıt klasörünü siler.
    Delete {
        /// Silinecek tarama ID'si.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        scan_id: Option<String>,
        /// Tüm kayıtlı taramaları siler.
        #[arg(long)]
        all: bool,
        /// Onay sormadan doğrudan siler.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Json,
    Text,
    Html,
    #[value(alias = "markdown")]
    Md,
}

pub fn run_cli() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            let message: String = message
                .chars()
                .map(|character| {
                    if character.is_control() {
                        ' '
                    } else {
                        character
                    }
                })
                .collect();
            eprintln!("mergen: {message}");
            ExitCode::from(code)
        }
    }
}

fn run(
    Cli {
        command,
        data_dir,
        json,
        lang,
    }: Cli,
) -> Result<(), CliError> {
    let lang = lang.unwrap_or_else(|| match env::var("MERGEN_LANG").as_deref() {
        Ok("en" | "EN") => Lang::En,
        _ => Lang::Tr,
    });
    lang.set_active();
    let tr = lang.is_tr();
    let Some(command) = command else {
        if io::stdin().is_terminal() && io::stdout().is_terminal() {
            let data_directory = history_directory(data_dir, lang)?;
            return tui::run(data_directory, lang);
        }
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        eprintln!();
        return Err((
            2,
            if tr {
                "etkileşimsiz ortamda bir alt komut belirtin (ör: mergen --help)".into()
            } else {
                "specify a subcommand in non-interactive mode (e.g. mergen --help)".into()
            },
        ));
    };
    match command {
        Command::Tui => {
            let data_directory = history_directory(data_dir, lang)?;
            tui::run(data_directory, lang)
        }
        Command::Cve { command } => {
            let data_directory = history_directory(data_dir, lang)?;
            match command {
                CveCommand::Status => {
                    let st = cve::status(&data_directory);
                    if json {
                        let mut stdout = io::stdout().lock();
                        serde_json::to_writer_pretty(&mut stdout, &st).map_err(runtime)?;
                        writeln!(stdout).map_err(runtime)
                    } else {
                        print!("{}", display::render_cve_status(&st, lang));
                        Ok(())
                    }
                }
                CveCommand::Lookup {
                    query,
                    version,
                    limit,
                } => {
                    let effective_limit = match limit {
                        Some(0) => None,
                        Some(n) => Some(n),
                        None if version.is_none() => Some(50),
                        None => None,
                    };
                    let findings = cve::lookup_limited(
                        &query,
                        version.as_deref(),
                        Some(&data_directory),
                        effective_limit,
                    );
                    if json {
                        let mut stdout = io::stdout().lock();
                        serde_json::to_writer_pretty(&mut stdout, &findings).map_err(runtime)?;
                        writeln!(stdout).map_err(runtime)
                    } else {
                        print!("{}", display::render_cve_lookup(&query, &findings, lang));
                        Ok(())
                    }
                }
                CveCommand::Import { file } => {
                    let summary = cve::import_file(&file, &data_directory).map_err(|e| (2, e))?;
                    if json {
                        let mut stdout = io::stdout().lock();
                        serde_json::to_writer_pretty(&mut stdout, &summary).map_err(runtime)?;
                        writeln!(stdout).map_err(runtime)
                    } else {
                        print!("{}", display::render_cve_import(&summary, lang));
                        Ok(())
                    }
                }
                CveCommand::Update {
                    source,
                    since,
                    full,
                    dry_run,
                    yes,
                } => {
                    let opts = cve::UpdateOptions {
                        source: match source {
                            CveSourceArg::All => cve::UpdateSource::All,
                            CveSourceArg::Nvd => cve::UpdateSource::Nvd,
                            CveSourceArg::Kev => cve::UpdateSource::Kev,
                            CveSourceArg::Epss => cve::UpdateSource::Epss,
                            CveSourceArg::Debian => cve::UpdateSource::Debian,
                        },
                        since_year: since,
                        full,
                    };
                    let plan = cve::plan_update(&data_directory, &opts).map_err(|e| (2, e))?;
                    if dry_run {
                        if json {
                            let mut stdout = io::stdout().lock();
                            serde_json::to_writer_pretty(&mut stdout, &plan).map_err(runtime)?;
                            writeln!(stdout).map_err(runtime)
                        } else {
                            print!("{}", display::render_cve_update_plan(&plan, lang));
                            Ok(())
                        }
                    } else {
                        if !yes {
                            if !io::stdin().is_terminal() {
                                return Err((
                                    2,
                                    if tr {
                                        "etkileşimsiz CVE güncellemesi için --yes gerekir".into()
                                    } else {
                                        "non-interactive CVE update requires --yes".into()
                                    },
                                ));
                            }
                            print!("{}", display::render_cve_update_plan(&plan, lang));
                            print!(
                                "{}",
                                if tr {
                                    "Bu CVE akışları indirilip yerel veritabanına kurulsun mu? [e/H] "
                                } else {
                                    "Download and install these CVE feeds locally? [y/N] "
                                }
                            );
                            io::stdout().flush().map_err(runtime)?;
                            let mut answer = String::new();
                            io::stdin().read_line(&mut answer).map_err(runtime)?;
                            if !matches!(
                                answer.trim(),
                                "e" | "E" | "evet" | "EVET" | "y" | "Y" | "yes" | "YES"
                            ) {
                                return Err((
                                    130,
                                    if tr {
                                        "CVE güncellemesi iptal edildi".into()
                                    } else {
                                        "CVE update declined".into()
                                    },
                                ));
                            }
                        }
                        let summary = cve::run_update(&data_directory, &opts, |msg| {
                            if !json {
                                eprintln!("{msg}");
                            }
                        })
                        .map_err(|e| (1, e))?;
                        if json {
                            let mut stdout = io::stdout().lock();
                            serde_json::to_writer_pretty(&mut stdout, &summary).map_err(runtime)?;
                            writeln!(stdout).map_err(runtime)
                        } else {
                            print!("{}", display::render_cve_update_summary(&summary, lang));
                            Ok(())
                        }
                    }
                }
                CveCommand::Purge { yes } => {
                    if !yes {
                        if !io::stdin().is_terminal() {
                            return Err((
                                2,
                                if tr {
                                    "etkileşimsiz silme için --yes gerekir".into()
                                } else {
                                    "non-interactive purge requires --yes".into()
                                },
                            ));
                        }
                        print!(
                            "{}",
                            if tr {
                                format!(
                                    "{} altındaki yerel NVD SQLite ve CVE ek dosyaları silinsin mi? [e/H] ",
                                    data_directory.display()
                                )
                            } else {
                                format!(
                                    "Delete local NVD SQLite and CVE overlay files under {}? [y/N] ",
                                    data_directory.display()
                                )
                            }
                        );
                        io::stdout().flush().map_err(runtime)?;
                        let mut answer = String::new();
                        io::stdin().read_line(&mut answer).map_err(runtime)?;
                        if !matches!(
                            answer.trim(),
                            "e" | "E" | "evet" | "EVET" | "y" | "Y" | "yes" | "YES"
                        ) {
                            return Err((
                                130,
                                if tr {
                                    "CVE temizleme iptal edildi".into()
                                } else {
                                    "CVE purge declined".into()
                                },
                            ));
                        }
                    }
                    let summary = cve::purge(&data_directory).map_err(|e| (1, e))?;
                    if json {
                        let mut stdout = io::stdout().lock();
                        serde_json::to_writer_pretty(&mut stdout, &summary).map_err(runtime)?;
                        writeln!(stdout).map_err(runtime)
                    } else {
                        print!("{}", display::render_cve_purge(&summary, lang));
                        Ok(())
                    }
                }
            }
        }
        Command::Scan {
            target,
            scope,
            preset,
            resume,
            profile,
            dry_run,
            insecure_tls,
            passive_scripts,
            mut ports,
            wordlist,
            http_rate,
            batch_size,
            task_timeout,
            yes,
        } => {
            let loaded_preset = if let Some(preset_name) = preset.as_deref() {
                let data_directory = history_directory(data_dir.clone(), lang)?;
                Some(
                    presets::get(&data_directory, preset_name)
                        .map_err(|e| (2, e))?
                        .ok_or_else(|| {
                            (
                                2,
                                if tr {
                                    format!("'{preset_name}' şablonu bulunamadı")
                                } else {
                                    format!("preset '{preset_name}' was not found")
                                },
                            )
                        })?,
                )
            } else {
                None
            };

            let resume_report = if let Some(ref resume_id) = resume {
                let store = open_history(data_dir.clone(), lang)?;
                let rep = store.load(resume_id).map_err(runtime)?.ok_or_else(|| {
                    (
                        2,
                        if tr {
                            format!("{resume_id:?} tarama ID'si bulunamadı")
                        } else {
                            format!("scan ID {resume_id:?} was not found")
                        },
                    )
                })?;
                if matches!(rep.scan.status, mergen::model::ScanStatus::Completed) {
                    return Err((
                        2,
                        if tr {
                            format!("{resume_id:?} taraması zaten tamamlandı")
                        } else {
                            format!("scan {resume_id:?} is already completed")
                        },
                    ));
                }
                Some(rep)
            } else {
                None
            };

            let effective_profile = profile
                .or_else(|| loaded_preset.as_ref().map(|p| p.profile))
                .or_else(|| resume_report.as_ref().map(|r| r.scan.profile))
                .unwrap_or(Profile::Standard);
            let effective_insecure_tls = insecure_tls
                || loaded_preset.as_ref().is_some_and(|p| p.insecure_tls)
                || resume_report.as_ref().is_some_and(|r| r.scan.insecure_tls);
            let effective_passive_scripts =
                passive_scripts || loaded_preset.as_ref().is_some_and(|p| p.passive_scripts);
            let effective_wordlist =
                wordlist.or_else(|| loaded_preset.as_ref().and_then(|p| p.wordlist.clone()));
            let effective_http_rate = http_rate
                .or_else(|| loaded_preset.as_ref().and_then(|p| p.http_rate))
                .or_else(|| {
                    resume_report
                        .as_ref()
                        .map(|r| r.scan.limits.http_requests_per_second)
                });
            let effective_batch_size = batch_size
                .or_else(|| loaded_preset.as_ref().and_then(|p| p.batch_size))
                .unwrap_or(mergen::adapters::rustscan::DEFAULT_BATCH_SIZE);
            let effective_task_timeout = task_timeout
                .or_else(|| loaded_preset.as_ref().and_then(|p| p.task_timeout))
                .or_else(|| {
                    resume_report
                        .as_ref()
                        .map(|r| r.scan.limits.port_discovery_seconds)
                });

            if ports.is_empty()
                && let Some(p) = &loaded_preset
            {
                ports = p.ports.iter().filter_map(|&n| NonZeroU16::new(n)).collect();
            }

            let scope = if let Some(rep) = &resume_report {
                rep.scan.scope.clone()
            } else {
                let effective_target = target
                    .as_deref()
                    .or_else(|| loaded_preset.as_ref().map(|p| p.target.as_str()));
                let scope_toml = scope.map(fs::read_to_string).transpose().map_err(|error| {
                    (
                        2,
                        if tr {
                            format!("kapsam dosyası okunamadı: {error}")
                        } else {
                            format!("cannot read scope file: {error}")
                        },
                    )
                })?;
                Scope::parse(effective_target, scope_toml.as_deref())
                    .map_err(|error| (2, error.to_string()))?
            };
            ports.sort_unstable();
            ports.dedup();
            if let Some(path) = &effective_wordlist {
                let is_file = fs::metadata(path).is_ok_and(|metadata| metadata.is_file());
                if !is_file {
                    return Err((
                        2,
                        if tr {
                            "wordlist yerel bir dosyayı göstermelidir".into()
                        } else {
                            "wordlist must refer to a local file".into()
                        },
                    ));
                }
            }
            let mut limits = effective_profile.limits();
            limits.rustscan_connections = effective_batch_size;
            if let Some(rate) = effective_http_rate {
                limits.http_requests_per_second = rate;
            }
            if let Some(timeout) = effective_task_timeout {
                limits.port_discovery_seconds = limits.port_discovery_seconds.min(timeout);
                limits.service_detection_seconds = limits.service_detection_seconds.min(timeout);
                limits.directory_seconds = limits.directory_seconds.min(timeout);
            }
            if !dry_run {
                let data_directory = history_directory(data_dir, lang)?;
                let options = ScanOptions {
                    scope,
                    profile: effective_profile,
                    ports: ports.iter().map(|port| port.get()).collect(),
                    timeout: std::time::Duration::from_secs(u64::from(
                        effective_task_timeout.unwrap_or(limits.port_discovery_seconds),
                    )),
                    insecure_tls: effective_insecure_tls,
                    passive_scripts: effective_passive_scripts,
                    resume_scan_id: resume,
                    http_rate: limits.http_requests_per_second,
                    batch_size: effective_batch_size,
                    wordlist: effective_wordlist.clone(),
                    data_directory: data_directory.clone(),
                };
                scan::validate(&options).map_err(|error| (2, error))?;
                print!(
                    "{}",
                    display::render_scan_confirmation(
                        &options.scope,
                        effective_profile,
                        options.timeout.as_secs().min(1800),
                        options.http_rate,
                        effective_insecure_tls,
                        options.wordlist.as_deref(),
                        lang,
                    )
                );
                if !yes {
                    if !io::stdin().is_terminal() {
                        return Err((
                            2,
                            if tr {
                                "etkileşimsiz taramalar için --yes bayrağı gerekir".into()
                            } else {
                                "non-interactive scans require --yes".into()
                            },
                        ));
                    }
                    print!(
                        "{}",
                        if tr {
                            "Bu tarama başlatılsın mı? [e/H] "
                        } else {
                            "Start this scan? [y/N] "
                        }
                    );
                    io::stdout().flush().map_err(runtime)?;
                    let mut answer = String::new();
                    io::stdin().read_line(&mut answer).map_err(runtime)?;
                    if !matches!(
                        answer.trim(),
                        "e" | "E" | "evet" | "EVET" | "y" | "Y" | "yes" | "YES"
                    ) {
                        return Err((
                            130,
                            if tr {
                                "tarama kullanıcı tarafından iptal edildi".into()
                            } else {
                                "scan declined".into()
                            },
                        ));
                    }
                }
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(runtime)?;
                return match rt.block_on(scan::execute(options)) {
                    Ok(0) => Ok(()),
                    Ok(code) => Err((
                        code,
                        if tr {
                            "tarama tam başarıyla bitmedi".into()
                        } else {
                            "scan ended with a non-success status".into()
                        },
                    )),
                    Err(error) => Err(error),
                };
            }
            let effective_ports = scan::discovery_ports(
                effective_profile,
                &ports.iter().map(|port| port.get()).collect(),
            );
            if !json {
                print!(
                    "{}",
                    display::render_dry_run(
                        &scope,
                        effective_profile,
                        &limits,
                        effective_ports.len(),
                        effective_insecure_tls,
                        effective_wordlist.as_deref(),
                        lang,
                    )
                );
                return Ok(());
            }
            let execution_available = (!scope.network.is_empty() || ports.is_empty())
                && (!matches!(effective_profile, Profile::Quick) || effective_wordlist.is_none());
            let mut available_modules = Vec::new();
            if !scope.network.is_empty() {
                available_modules.extend(["rustscan_port_discovery", "nmap_service_detection"]);
            }
            available_modules.extend(["dns_preparation", "http_verification"]);
            if matches!(effective_profile, Profile::Standard) {
                available_modules.push("directory_discovery");
            }
            let preview_argv: Vec<_> = scope
                .network
                .iter()
                .map(|target| scan::preview_args(*target, &effective_ports, effective_batch_size))
                .collect();
            let preview = json!({
                "stage": "P3 scoped discovery",
                "scope": scope,
                "profile": effective_profile,
                "limits": limits,
                "port_override": ports,
                "wordlist_override": effective_wordlist,
                "insecure_tls": effective_insecure_tls,
                "passive_scripts": effective_passive_scripts,
                "discovery_port_count": effective_ports.len(),
                "active_network_tasks": 1,
                "execution_available": execution_available,
                "available_modules": available_modules,
                "execution_limit": "IPv4 discovery and probed-service HTTP verification; explicit URL/hostname scope grants only web requests, never TCP discovery",
                "runtime_checks": "Tool versions, DNS IPv4 pins and required isolation are checked only after confirmation; dry-run makes no connections",
                "argv_preview": preview_argv,
                "planned_stages": {
                    "port_discovery": !scope.network.is_empty(),
                    "service_detection": "requires discovered TCP ports",
                    "http_verification": "explicit web targets or HTTP(S) services supported by Nmap probed evidence",
                    "directory_discovery": matches!(effective_profile, Profile::Standard),
                    "ferox_startup": "one normal base GET plus two additional startup control GETs per task; subsequent words use selected rate",
                    "http_budget": "one origin deadline, native request pacing, one-second barriers before and after Ferox, depth at most two subdirectory levels",
                },
            });
            println!("{preview:#}");
            Ok(())
        }
        Command::Doctor => {
            let data_directory = history_directory(data_dir, lang)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(runtime)?;
            let report = rt.block_on(doctor::run(&data_directory)).map_err(runtime)?;
            if json {
                let mut stdout = io::stdout().lock();
                serde_json::to_writer_pretty(&mut stdout, &report).map_err(runtime)?;
                writeln!(stdout).map_err(runtime)?;
            } else {
                print!("{}", display::render_doctor(&report, lang));
            }
            if report.ok {
                Ok(())
            } else {
                Err((
                    2,
                    if tr {
                        "doctor eksik veya geçersiz önkoşullar tespit etti".into()
                    } else {
                        "doctor found missing or invalid prerequisites".into()
                    },
                ))
            }
        }
        Command::Setup { yes, dry_run } => {
            let data_directory = history_directory(data_dir, lang)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(runtime)?;
            match rt.block_on(setup::execute(SetupOptions {
                data_directory,
                yes,
                dry_run,
                json,
                lang,
            })) {
                Ok(0) => Ok(()),
                Ok(code) => Err((
                    code,
                    if tr {
                        "kurulum temiz biçimde tamamlanmadı".into()
                    } else {
                        "setup did not complete cleanly".into()
                    },
                )),
                Err(error) => Err(error),
            }
        }
        Command::Presets { command } => {
            let data_directory = history_directory(data_dir, lang)?;
            match command {
                PresetsCommand::List => {
                    let list = presets::list(&data_directory).map_err(|e| (1, e))?;
                    if json {
                        let mut stdout = io::stdout().lock();
                        serde_json::to_writer_pretty(&mut stdout, &list).map_err(runtime)?;
                        writeln!(stdout).map_err(runtime)
                    } else {
                        print!("{}", display::render_presets_list(&list, lang));
                        Ok(())
                    }
                }
                PresetsCommand::Save {
                    name,
                    target,
                    profile,
                    ports,
                    wordlist,
                    http_rate,
                    batch_size,
                    task_timeout,
                    insecure_tls,
                    passive_scripts,
                } => {
                    let preset = Preset {
                        name: name.clone(),
                        target,
                        profile,
                        ports: ports.into_iter().map(|p| p.get()).collect(),
                        wordlist,
                        http_rate,
                        batch_size,
                        task_timeout,
                        insecure_tls,
                        passive_scripts,
                    };
                    presets::save(&data_directory, preset.clone()).map_err(|e| (2, e))?;
                    if json {
                        let mut stdout = io::stdout().lock();
                        serde_json::to_writer_pretty(&mut stdout, &preset).map_err(runtime)?;
                        writeln!(stdout).map_err(runtime)
                    } else {
                        println!(
                            "{}",
                            if tr {
                                format!("Şablon kaydedildi: {name}")
                            } else {
                                format!("Preset saved: {name}")
                            }
                        );
                        Ok(())
                    }
                }
                PresetsCommand::Delete { name } => {
                    let removed = presets::delete(&data_directory, &name).map_err(|e| (2, e))?;
                    if !removed {
                        return Err((
                            2,
                            if tr {
                                format!("'{name}' şablonu bulunamadı")
                            } else {
                                format!("preset '{name}' was not found")
                            },
                        ));
                    }
                    if json {
                        println!("{}", json!({ "deleted": name }));
                    } else {
                        println!(
                            "{}",
                            if tr {
                                format!("Şablon silindi: {name}")
                            } else {
                                format!("Preset deleted: {name}")
                            }
                        );
                    }
                    Ok(())
                }
            }
        }
        Command::Scans {
            command: ScansCommand::List,
        } => {
            let store = open_history(data_dir, lang)?;
            let scans = store.list().map_err(runtime)?;
            if json {
                let mut stdout = io::stdout().lock();
                serde_json::to_writer_pretty(&mut stdout, &scans).map_err(runtime)?;
                writeln!(stdout).map_err(runtime)
            } else {
                print!("{}", display::render_scans_list(&scans, lang));
                Ok(())
            }
        }
        Command::Scans {
            command: ScansCommand::Show { scan_id },
        } => show_report(
            data_dir,
            &scan_id,
            None,
            if json { Format::Json } else { Format::Text },
            lang,
        ),
        Command::Scans {
            command:
                ScansCommand::Diff {
                    old_scan_id,
                    new_scan_id,
                },
        } => {
            let store = open_history(data_dir, lang)?;
            let old_rep = store.load(&old_scan_id).map_err(runtime)?.ok_or_else(|| {
                (
                    2,
                    if tr {
                        format!("{old_scan_id:?} tarama ID'si bulunamadı")
                    } else {
                        format!("scan ID {old_scan_id:?} was not found")
                    },
                )
            })?;
            let new_rep = store.load(&new_scan_id).map_err(runtime)?.ok_or_else(|| {
                (
                    2,
                    if tr {
                        format!("{new_scan_id:?} tarama ID'si bulunamadı")
                    } else {
                        format!("scan ID {new_scan_id:?} was not found")
                    },
                )
            })?;
            let d = diff::diff_reports(&old_rep, &new_rep);
            if json {
                let mut stdout = io::stdout().lock();
                serde_json::to_writer_pretty(&mut stdout, &d).map_err(runtime)?;
                writeln!(stdout).map_err(runtime)
            } else {
                print!("{}", display::render_scan_diff(&d, lang));
                Ok(())
            }
        }
        Command::Scans {
            command: ScansCommand::Delete { scan_id, all, yes },
        } => {
            let directory = history_directory(data_dir.clone(), lang)?;
            if !directory.exists() {
                if all {
                    if json {
                        println!("{}", json!({ "deleted": Vec::<String>::new(), "count": 0 }));
                    } else {
                        println!(
                            "{}",
                            if tr {
                                "Silinecek kayıtlı tarama yok."
                            } else {
                                "No saved scans to delete."
                            }
                        );
                    }
                    return Ok(());
                }
                let id = scan_id.unwrap_or_default();
                return Err((
                    1,
                    if tr {
                        format!("{id:?} tarama ID'si bulunamadı")
                    } else {
                        format!("scan ID {id:?} was not found")
                    },
                ));
            }
            let mut store = open_history(data_dir, lang)?;
            if all {
                let scans = store.list().map_err(runtime)?;
                if scans.is_empty() {
                    if json {
                        println!("{}", json!({ "deleted": Vec::<String>::new(), "count": 0 }));
                    } else {
                        println!(
                            "{}",
                            if tr {
                                "Silinecek kayıtlı tarama yok."
                            } else {
                                "No saved scans to delete."
                            }
                        );
                    }
                    return Ok(());
                }
                if !yes {
                    if !io::stdin().is_terminal() {
                        return Err((
                            2,
                            if tr {
                                "etkileşimsiz silme için --yes gerekir".into()
                            } else {
                                "non-interactive deletion requires --yes".into()
                            },
                        ));
                    }
                    print!(
                        "{}",
                        if tr {
                            format!(
                                "{} adet kayıtlı tarama ve kanıt klasörleri kalıcı olarak silinsin mi? [e/H] ",
                                scans.len()
                            )
                        } else {
                            format!(
                                "Permanently delete {} saved scan(s) and their evidence directories? [y/N] ",
                                scans.len()
                            )
                        }
                    );
                    io::stdout().flush().map_err(runtime)?;
                    let mut answer = String::new();
                    io::stdin().read_line(&mut answer).map_err(runtime)?;
                    if !matches!(
                        answer.trim(),
                        "e" | "E" | "evet" | "EVET" | "y" | "Y" | "yes" | "YES"
                    ) {
                        return Err((
                            130,
                            if tr {
                                "tarama silme iptal edildi".into()
                            } else {
                                "scan deletion declined".into()
                            },
                        ));
                    }
                }
                let deleted = store.delete_all().map_err(runtime)?;
                if json {
                    let count = deleted.len();
                    println!("{}", json!({ "deleted": deleted, "count": count }));
                } else {
                    println!(
                        "{}",
                        if tr {
                            format!("{} tarama ve kanıt klasörleri silindi.", deleted.len())
                        } else {
                            format!(
                                "Deleted {} scan(s) and their evidence directories.",
                                deleted.len()
                            )
                        }
                    );
                }
                Ok(())
            } else {
                let id = scan_id.ok_or_else(|| {
                    (
                        2,
                        if tr {
                            "tarama ID'si veya --all gereklidir".into()
                        } else {
                            "scan ID or --all is required".into()
                        },
                    )
                })?;
                if store.load(&id).map_err(runtime)?.is_none() {
                    return Err((
                        1,
                        if tr {
                            format!("{id:?} tarama ID'si bulunamadı")
                        } else {
                            format!("scan ID {id:?} was not found")
                        },
                    ));
                }
                if !yes {
                    if !io::stdin().is_terminal() {
                        return Err((
                            2,
                            if tr {
                                "etkileşimsiz silme için --yes gerekir".into()
                            } else {
                                "non-interactive deletion requires --yes".into()
                            },
                        ));
                    }
                    print!(
                        "{}",
                        if tr {
                            format!(
                                "{id} taraması ve kanıt klasörü kalıcı olarak silinsin mi? [e/H] "
                            )
                        } else {
                            format!(
                                "Permanently delete scan {id} and its evidence directory? [y/N] "
                            )
                        }
                    );
                    io::stdout().flush().map_err(runtime)?;
                    let mut answer = String::new();
                    io::stdin().read_line(&mut answer).map_err(runtime)?;
                    if !matches!(
                        answer.trim(),
                        "e" | "E" | "evet" | "EVET" | "y" | "Y" | "yes" | "YES"
                    ) {
                        return Err((
                            130,
                            if tr {
                                "tarama silme iptal edildi".into()
                            } else {
                                "scan deletion declined".into()
                            },
                        ));
                    }
                }
                store.delete(&id).map_err(|e| (2, e.to_string()))?;
                if json {
                    println!("{}", json!({ "deleted": [id], "count": 1 }));
                } else {
                    println!(
                        "{}",
                        if tr {
                            format!("Tarama silindi: {id}")
                        } else {
                            format!("Deleted scan: {id}")
                        }
                    );
                }
                Ok(())
            }
        }
        Command::Report {
            scan_id,
            format,
            output,
        } => show_report(
            data_dir,
            &scan_id,
            output.as_deref(),
            if json { Format::Json } else { format },
            lang,
        ),
    }
}

fn runtime(error: impl std::fmt::Display) -> CliError {
    (1, error.to_string())
}

fn show_report(
    data_dir: Option<PathBuf>,
    scan_id: &str,
    output: Option<&Path>,
    format: Format,
    lang: Lang,
) -> Result<(), CliError> {
    let tr = lang.is_tr();
    if scan_id.trim().is_empty() || scan_id.chars().any(char::is_control) {
        return Err((
            2,
            if tr {
                "geçersiz tarama ID'si".into()
            } else {
                "invalid scan ID".into()
            },
        ));
    }
    let store = open_history(data_dir, lang)?;
    let report = store.load(scan_id).map_err(runtime)?.ok_or_else(|| {
        (
            2,
            if tr {
                format!("{scan_id:?} tarama ID'si bulunamadı")
            } else {
                format!("scan ID {scan_id:?} was not found")
            },
        )
    })?;
    match format {
        Format::Json => match output {
            Some(path) => export_json(&report, path),
            None => write_json(&report, io::stdout().lock()),
        }
        .map_err(runtime),
        Format::Text => {
            let text = display::render_report_text(&report, lang);
            match output {
                Some(path) => report_export::export_text_noclobber(&text, path).map_err(runtime),
                None => io::stdout()
                    .lock()
                    .write_all(text.as_bytes())
                    .map_err(runtime),
            }
        }
        Format::Html => {
            let html = report_export::render_html(&report, lang);
            match output {
                Some(path) => report_export::export_text_noclobber(&html, path).map_err(runtime),
                None => io::stdout()
                    .lock()
                    .write_all(html.as_bytes())
                    .map_err(runtime),
            }
        }
        Format::Md => {
            let md = report_export::render_markdown(&report, lang);
            match output {
                Some(path) => report_export::export_text_noclobber(&md, path).map_err(runtime),
                None => io::stdout()
                    .lock()
                    .write_all(md.as_bytes())
                    .map_err(runtime),
            }
        }
    }
}

fn open_history(data_dir: Option<PathBuf>, lang: Lang) -> Result<Store, CliError> {
    let directory = history_directory(data_dir, lang)?;
    if let Some(parent) = directory
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(runtime)?;
    }
    let mut store = Store::open(&directory).map_err(|error| {
        (
            1,
            if lang.is_tr() {
                format!("tarama geçmişi açılamadı: {error}")
            } else {
                format!("cannot open scan history: {error}")
            },
        )
    })?;
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(runtime)?;
    store.recover_interrupted(&now).map_err(runtime)?;
    Ok(store)
}

fn history_directory(data_dir: Option<PathBuf>, lang: Lang) -> Result<PathBuf, CliError> {
    let tr = lang.is_tr();
    let directory = match data_dir {
        Some(path) => path,
        None => match env::var_os("XDG_DATA_HOME").filter(|path| !path.is_empty()) {
            Some(path) => absolute_env_path(path, "XDG_DATA_HOME", lang)?.join("mergen"),
            None => {
                let home = env::var_os("HOME").ok_or_else(|| {
                    (
                        2,
                        if tr {
                            "HOME, XDG_DATA_HOME veya --data-dir ayarlanmalıdır".into()
                        } else {
                            "set HOME, XDG_DATA_HOME, or --data-dir".into()
                        },
                    )
                })?;
                absolute_env_path(home, "HOME", lang)?.join(".local/share/mergen")
            }
        },
    };
    Ok(directory)
}

fn absolute_env_path(
    path: std::ffi::OsString,
    name: &str,
    lang: Lang,
) -> Result<PathBuf, CliError> {
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err((
            2,
            if lang.is_tr() {
                format!("{name} mutlak bir yol olmalıdır")
            } else {
                format!("{name} must be an absolute path")
            },
        ));
    }
    Ok(path)
}

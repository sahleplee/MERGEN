#![cfg(unix)]

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use mergen::{
    display::Lang,
    doctor::{
        CheckStatus, DataDirCheck, DoctorReport, IsolationCheck, PlatformCheck, ToolCheck,
        WordlistCheck,
    },
    model::{
        Finding, FindingStatus, Observation, Profile, REPORT_SCHEMA_VERSION, Report, Scan,
        ScanStatus, ServiceMethod, Severity, Task, TaskStatus,
    },
    scan::ScanEvent,
    scope::Scope,
    tui::{App, AppAction, Modal, Tab},
};
use ratatui::{Terminal, backend::TestBackend};
use std::{
    net::Ipv4Addr,
    num::NonZeroU16,
    path::PathBuf,
    process::{Command, Stdio},
};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn sample_doctor() -> DoctorReport {
    DoctorReport {
        schema_version: 1,
        ok: true,
        platform: PlatformCheck {
            ok: true,
            os: "linux".into(),
            arch: "x86_64".into(),
            distro: Some("Kali GNU/Linux Rolling".into()),
            detail: "ok".into(),
        },
        tools: vec![ToolCheck {
            name: "rustscan".into(),
            ok: true,
            path: Some(PathBuf::from("/usr/bin/rustscan")),
            canonical_path: Some(PathBuf::from("/usr/bin/rustscan")),
            version: Some("2.3.0".into()),
            sha256: Some("abc".into()),
            detail: "ok".into(),
        }],
        isolation: IsolationCheck {
            ok: true,
            detail: "ok".into(),
        },
        wordlist: WordlistCheck {
            ok: true,
            entries: 10,
            wordlist_sha256: "aaa".into(),
            license_sha256: "bbb".into(),
            detail: "ok".into(),
        },
        ca_bundle: CheckStatus {
            ok: true,
            path: "/etc/ssl/certs/ca-certificates.crt".into(),
            detail: "ok".into(),
        },
        data_directory: DataDirCheck {
            ok: true,
            path: PathBuf::from("/tmp/mergen-test-data"),
            exists: false,
            mode: None,
            detail: "ok".into(),
        },
    }
}

fn sample_report() -> Report {
    Report {
        schema_version: REPORT_SCHEMA_VERSION,
        scan: Scan {
            id: "scan-tui01".into(),
            modules: vec!["rustscan_port_discovery".into()],
            scope: Scope::parse(Some("127.0.0.1"), None).unwrap(),
            profile: Profile::Standard,
            limits: Profile::Standard.limits(),
            insecure_tls: false,
            status: ScanStatus::Completed,
            started_at: "2026-12-24T12:00:00Z".into(),
            finished_at: Some("2026-12-24T12:00:10Z".into()),
        },
        tasks: vec![Task {
            id: "task-1".into(),
            module: "rustscan_port_discovery".into(),
            target: "127.0.0.1".into(),
            dependencies: vec![],
            reason: "discover".into(),
            source_evidence_ids: vec![],
            status: TaskStatus::Succeeded,
            detail: None,
            started_at: Some("2026-12-24T12:00:00Z".into()),
            finished_at: Some("2026-12-24T12:00:02Z".into()),
            execution: None,
        }],
        observations: vec![Observation::Service {
            address: Ipv4Addr::LOCALHOST,
            port: NonZeroU16::new(18080).unwrap(),
            name: "http".into(),
            method: ServiceMethod::Probed,
            tls: false,
            product: Some("Apache httpd".into()),
            version: Some("2.4.49".into()),
            extrainfo: None,
            cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
            scripts: vec![],
            evidence_id: "ev-1".into(),
        }],
        evidence: vec![],
        findings: vec![Finding {
            id: "CVE-2021-41773".into(),
            target: "127.0.0.1:18080".into(),
            service: "Apache httpd 2.4.49".into(),
            matched_cpe: Some("cpe:/a:apache:http_server:2.4.49".into()),
            severity: Severity::High,
            cvss: Some(7.5),
            epss: None,
            epss_percentile: None,
            kev: true,
            status: FindingStatus::NeedsVerification,
            backport_possible: true,
            backport_note: None,
            summary_tr: "Path traversal testi".into(),
            summary_en: "Path traversal test".into(),
            reference: None,
            source_evidence_ids: vec!["ev-1".into()],
        }],
    }
}

#[test]
fn tui_rejects_non_interactive_stdin_with_exit_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("tui")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{:?}", output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("TTY") || stderr.to_lowercase().contains("etkileşimli"),
        "{stderr}"
    );
}

#[test]
fn tui_renders_all_tabs_and_modals_in_turkish_and_english() {
    let mut terminal = Terminal::new(TestBackend::new(120, 36)).unwrap();
    let mut app = App::new(PathBuf::from("/tmp/mergen-test-data"), Lang::Tr);
    app.doctor = Some(sample_doctor());
    let report = sample_report();
    app.history.scans.push(Scan {
        id: report.scan.id.clone(),
        modules: report.scan.modules.clone(),
        scope: report.scan.scope.clone(),
        profile: report.scan.profile,
        limits: Profile::Standard.limits(),
        insecure_tls: false,
        status: ScanStatus::Completed,
        started_at: report.scan.started_at.clone(),
        finished_at: report.scan.finished_at.clone(),
    });
    app.history.loaded_report = Some(report);

    // Default tab must be NewScan (1: Yeni Tarama).
    assert_eq!(app.tab, Tab::NewScan);

    // Tab 4: System (Turkish)
    app.tab = Tab::System;
    terminal.draw(|f| app.draw(f)).unwrap();
    let sys_tr = buffer_text(&terminal);
    for needle in [
        "MERGEN",
        "Yeni Tarama",
        "Canlı Akış",
        "Geçmiş",
        "Sistem",
        "HAZIR",
        "rustscan",
        "Bubblewrap",
    ] {
        assert!(sys_tr.contains(needle), "missing {needle} in:\n{sys_tr}");
    }

    // Tab 2: NewScan
    app.tab = Tab::NewScan;
    app.form.target = "127.0.0.1".into();
    terminal.draw(|f| app.draw(f)).unwrap();
    let new_tr = buffer_text(&terminal);
    assert!(new_tr.contains("Kapsam geçerli"), "{new_tr}");

    // Confirm modal
    app.modal = Modal::ConfirmScan;
    terminal.draw(|f| app.draw(f)).unwrap();
    let confirm_tr = buffer_text(&terminal);
    assert!(confirm_tr.contains("Tarama Onayı"), "{confirm_tr}");
    app.modal = Modal::None;

    // Help modal
    app.modal = Modal::Help;
    terminal.draw(|f| app.draw(f)).unwrap();
    let help_tr = buffer_text(&terminal);
    assert!(help_tr.contains("Klavye Kısayolları"), "{help_tr}");
    app.modal = Modal::None;

    // Tab 3: LiveScan
    app.tab = Tab::LiveScan;
    terminal.draw(|f| app.draw(f)).unwrap();
    assert!(buffer_text(&terminal).contains("Tarama Durumu"));

    // Tab 3: History (and CVE Adayları sub-tab)
    app.tab = Tab::History;
    terminal.draw(|f| app.draw(f)).unwrap();
    let hist_tr = buffer_text(&terminal);
    assert!(hist_tr.contains("scan-tui01"), "{hist_tr}");
    assert!(hist_tr.contains("Özet"), "{hist_tr}");
    assert!(hist_tr.contains("CVE Adayları"), "{hist_tr}");
    app.history.sub_tab = 3;
    terminal.draw(|f| app.draw(f)).unwrap();
    let cve_tr = buffer_text(&terminal);
    assert!(cve_tr.contains("CVE-2021-41773"), "{cve_tr}");
    assert!(cve_tr.contains("YÜKSEK"), "{cve_tr}");
    assert!(cve_tr.contains("backport"), "{cve_tr}");

    // Toggle language to English with 'l'
    app.handle_key(key(KeyCode::Char('l')));
    assert_eq!(app.lang, Lang::En);
    app.tab = Tab::System;
    terminal.draw(|f| app.draw(f)).unwrap();
    let sys_en = buffer_text(&terminal);
    for needle in ["System", "New Scan", "Live", "History", "READY"] {
        assert!(sys_en.contains(needle), "missing {needle} in:\n{sys_en}");
    }
}

#[test]
fn tui_form_validation_confirm_and_live_events() {
    let mut app = App::new(PathBuf::from("/tmp/mergen-test-data"), Lang::Tr);
    app.tab = Tab::NewScan;

    // Edit target field to invalid input first.
    app.handle_key(key(KeyCode::Enter));
    assert!(app.form.editing);
    for ch in "invalid::target".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(!app.form.editing);
    assert!(app.form.validate(&app.data_dir, app.lang).is_err());

    // Clear and enter valid target 127.0.0.1.
    app.form.target = "127.0.0.1".into();
    assert!(app.form.validate(&app.data_dir, app.lang).is_ok());

    // Toggle profile (field 1): standard -> quick -> standard.
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Char(' ')));
    assert!(matches!(app.form.profile, Profile::Quick));
    app.handle_key(key(KeyCode::Char(' ')));
    assert!(matches!(app.form.profile, Profile::Standard));

    // Open confirm modal with 's', cancel with Esc, reopen and confirm with Enter.
    app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(app.modal, Modal::ConfirmScan);
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.modal, Modal::None);
    app.handle_key(key(KeyCode::Char('s')));
    let action = app.handle_key(key(KeyCode::Enter));
    assert!(matches!(action, Some(mergen::tui::AppAction::StartScan(_))));
    assert_eq!(app.tab, Tab::LiveScan);

    // Feed live ScanEvents and verify state updates cleanly.
    app.live.running = true;
    app.live.apply_event(
        ScanEvent::TaskStarted {
            label: "127.0.0.1-rustscan".into(),
            module: "rustscan_port_discovery".into(),
            target: "127.0.0.1".into(),
        },
        Lang::Tr,
    );
    assert_eq!(app.live.tasks.len(), 1);
    app.live.apply_event(
        ScanEvent::TaskFinished {
            label: "127.0.0.1-rustscan".into(),
            elapsed_secs: 1.5,
            observations: 2,
            code: 0,
        },
        Lang::Tr,
    );
    assert_eq!(app.live.last_observations, 2);
    app.live.apply_event(
        ScanEvent::Finished {
            scan_id: "scan-live1".into(),
            status_label: "tamamlandı".into(),
            observations: 2,
            evidence: 4,
            code: 0,
        },
        Lang::Tr,
    );
    assert!(!app.live.running);
    assert_eq!(app.live.last_scan_id.as_deref(), Some("scan-live1"));
}

#[test]
fn tui_cve_tab_search_and_diff_modal_render() {
    let mut terminal = Terminal::new(TestBackend::new(120, 36)).unwrap();
    let mut app = App::new(PathBuf::from("/tmp/mergen-test-data"), Lang::Tr);

    // Switch to 5: CVE tab and search openssh 8.2p1.
    app.handle_key(key(KeyCode::Char('5')));
    assert_eq!(app.tab, Tab::Cve);
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "openssh 8.2p1".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(!app.cve_view.results.is_empty());
    terminal.draw(|f| app.draw(f)).unwrap();
    let cve_screen = buffer_text(&terminal);
    assert!(cve_screen.contains("CVE-2023-38408"), "{cve_screen}");
    assert!(cve_screen.contains("Veritabanı Durumu"), "{cve_screen}");

    // Render diff modal.
    app.history.diff_result = Some(mergen::diff::ScanDiff {
        old_scan_id: "scan-a".into(),
        new_scan_id: "scan-b".into(),
        has_changes: true,
        added_ports: vec!["127.0.0.1:8080".into()],
        removed_ports: vec![],
        added_services: vec![],
        removed_services: vec![],
        changed_services: vec![],
        added_directories: vec![],
        removed_directories: vec![],
        added_findings: vec![],
        removed_findings: vec![],
    });
    app.modal = Modal::Diff;
    terminal.draw(|f| app.draw(f)).unwrap();
    let diff_screen = buffer_text(&terminal);
    assert!(diff_screen.contains("127.0.0.1:8080"), "{diff_screen}");
    assert!(!diff_screen.contains('\x1b'), "raw ANSI leak in diff modal");
}

#[test]
fn tui_deduplicates_ports_hides_soft404_probes_and_has_zero_ansi_leaks() {
    let mut terminal = Terminal::new(TestBackend::new(120, 42)).unwrap();
    let mut app = App::new(PathBuf::from("/tmp/mergen-test-data"), Lang::Tr);
    let report = Report {
        schema_version: REPORT_SCHEMA_VERSION,
        scan: Scan {
            id: "scan-ux01".into(),
            modules: vec!["rustscan_port_discovery".into()],
            scope: Scope::parse(Some("10.114.132.194"), None).unwrap(),
            profile: Profile::Standard,
            limits: Profile::Standard.limits(),
            insecure_tls: false,
            status: ScanStatus::Completed,
            started_at: "2026-12-24T20:59:31Z".into(),
            finished_at: Some("2026-12-24T21:01:18Z".into()),
        },
        tasks: vec![],
        observations: vec![
            Observation::OpenTcpPort {
                address: "10.114.132.194".parse().unwrap(),
                port: NonZeroU16::new(22).unwrap(),
                evidence_id: "ev-rs".into(),
            },
            Observation::OpenTcpPort {
                address: "10.114.132.194".parse().unwrap(),
                port: NonZeroU16::new(22).unwrap(),
                evidence_id: "ev-nm".into(),
            },
            Observation::Service {
                address: "10.114.132.194".parse().unwrap(),
                port: NonZeroU16::new(22).unwrap(),
                name: "ssh".into(),
                method: ServiceMethod::Probed,
                tls: false,
                product: Some("OpenSSH".into()),
                version: Some("9.6p1".into()),
                extrainfo: None,
                cpes: vec![],
                scripts: vec![],
                evidence_id: "ev-nm".into(),
            },
            Observation::HttpResponse {
                url: "http://10.114.132.194:31337/".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 200,
                location: None,
                body_sha256: Some("abc".into()),
                body_complete: true,
                classification: "distinct".into(),
                reference_evidence_ids: vec![],
                security_info: None,
                evidence_id: "ev-h1".into(),
            },
            Observation::HttpResponse {
                url: "http://10.114.132.194:31337/__mergen_missing_scan-ux01_4_0".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 404,
                location: None,
                body_sha256: Some("def".into()),
                body_complete: true,
                classification: "unclassified".into(),
                reference_evidence_ids: vec![],
                security_info: None,
                evidence_id: "ev-h2".into(),
            },
            Observation::DirectoryCandidate {
                url: "http://10.114.132.194:31337/".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 200,
                evidence_id: "ev-d0".into(),
            },
            Observation::DirectoryCandidate {
                url: "http://10.114.132.194:31337/admin/".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 200,
                evidence_id: "ev-d1".into(),
            },
            Observation::HttpResponse {
                url: "http://10.114.132.194:31337/admin/".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 200,
                location: None,
                body_sha256: Some("ghi".into()),
                body_complete: true,
                classification: "distinct".into(),
                reference_evidence_ids: vec![],
                security_info: None,
                evidence_id: "ev-h3".into(),
            },
            Observation::DirectoryCandidate {
                url: "http://10.114.132.194:31337/missing-dir".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 404,
                evidence_id: "ev-d2".into(),
            },
            Observation::HttpResponse {
                url: "http://10.114.132.194:31337/missing-dir".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 404,
                location: None,
                body_sha256: Some("jkl".into()),
                body_complete: true,
                classification: "matched".into(),
                reference_evidence_ids: vec![],
                security_info: None,
                evidence_id: "ev-h4".into(),
            },
            Observation::HttpResponse {
                url: "http://10.114.132.194:31337/soft-fake".into(),
                address: "10.114.132.194".parse().unwrap(),
                status: 200,
                location: None,
                body_sha256: Some("mno".into()),
                body_complete: true,
                classification: "matched".into(),
                reference_evidence_ids: vec![],
                security_info: None,
                evidence_id: "ev-h5".into(),
            },
        ],
        evidence: vec![],
        findings: vec![],
    };
    app.history.scans.push(Scan {
        id: report.scan.id.clone(),
        modules: report.scan.modules.clone(),
        scope: report.scan.scope.clone(),
        profile: report.scan.profile,
        limits: Profile::Standard.limits(),
        insecure_tls: false,
        status: ScanStatus::Completed,
        started_at: report.scan.started_at.clone(),
        finished_at: report.scan.finished_at.clone(),
    });
    app.history.loaded_report = Some(report);
    app.tab = Tab::History;

    for sub in 0..5 {
        app.history.sub_tab = sub;
        terminal.draw(|f| app.draw(f)).unwrap();
        let screen = buffer_text(&terminal);
        assert!(
            !screen.contains('\x1b') && !screen.contains("[1;36m") && !screen.contains("[0m"),
            "raw ANSI leak in History sub-tab {sub}:\n{screen}"
        );
        if sub == 0 {
            assert_eq!(
                screen.matches("10.114.132.194:22").count(),
                1,
                "port 22 duplicated in summary:\n{screen}"
            );
            assert!(
                !screen.contains("__mergen_missing_"),
                "internal soft-404 probe leaked into summary:\n{screen}"
            );
            assert!(
                !screen.contains("missing-dir") && !screen.contains("soft-fake"),
                "404/soft-404 URL leaked into summary:\n{screen}"
            );
            assert!(
                screen.contains("Filtrelenen 404 / soft-404: 2 yol (+ 1 kalibrasyon"),
                "{screen}"
            );
            assert_eq!(
                screen.matches("http://10.114.132.194:31337/admin/").count(),
                1,
                "/admin/ duplicated in summary:\n{screen}"
            );
        }
        if sub == 2 {
            assert!(
                !screen.contains("__mergen_missing_"),
                "internal soft-404 probe leaked into HTTP tab:\n{screen}"
            );
            assert!(
                !screen.contains("[404]") && !screen.contains("missing-dir"),
                "404 path leaked into HTTP tab:\n{screen}"
            );
            assert!(
                !screen.contains("soft-fake") && !screen.contains("soft-404 eşleşti"),
                "soft-404 matched path leaked into HTTP tab:\n{screen}"
            );
            assert_eq!(
                screen.matches("http://10.114.132.194:31337/admin/").count(),
                1,
                "/admin/ duplicated in HTTP tab:\n{screen}"
            );
            assert!(screen.contains("DİZİN"), "{screen}");
            assert!(
                screen.contains("Filtrelenen 404 / soft-404: 2 yol (+ 1 kalibrasyon"),
                "{screen}"
            );
        }
    }

    // Pressing 'x' on History opens ConfirmDeleteScan modal; Enter emits DeleteScan(id).
    app.tab = Tab::History;
    assert!(app.handle_key(key(KeyCode::Char('x'))).is_none());
    assert_eq!(app.modal, Modal::ConfirmDeleteScan("scan-ux01".into()));
    terminal.draw(|f| app.draw(f)).unwrap();
    let del_modal = buffer_text(&terminal);
    assert!(del_modal.contains("Taramayı Sil"), "{del_modal}");
    assert!(del_modal.contains("scan-ux01"), "{del_modal}");
    let action = app.handle_key(key(KeyCode::Enter));
    assert!(matches!(action, Some(AppAction::DeleteScan(ref id)) if id == "scan-ux01"));
    assert_eq!(app.modal, Modal::None);

    // Pressing 'x' again and Esc cancels cleanly.
    assert!(app.handle_key(key(KeyCode::Char('x'))).is_none());
    assert_eq!(app.modal, Modal::ConfirmDeleteScan("scan-ux01".into()));
    assert!(app.handle_key(key(KeyCode::Esc)).is_none());
    assert_eq!(app.modal, Modal::None);

    // ConfirmScan modal must also emit zero raw ANSI sequences.
    app.tab = Tab::NewScan;
    app.form.target = "10.114.132.194".into();
    app.modal = Modal::ConfirmScan;
    terminal.draw(|f| app.draw(f)).unwrap();
    let confirm = buffer_text(&terminal);
    assert!(
        !confirm.contains('\x1b') && !confirm.contains("[1;36m"),
        "raw ANSI leak in ConfirmScan:\n{confirm}"
    );
}

use crate::{
    cve::{self, CatalogStatus, UpdateOptions, UpdateSource},
    diff::{self, ScanDiff},
    display::{self, Lang},
    doctor::{self, DoctorReport},
    model::{
        Finding, FindingStatus, HttpSecurityInfo, Observation, Profile, Report, Scan, ScanStatus,
        ScriptOutput, ServiceMethod, Severity, TaskStatus,
    },
    presets::{self, Preset},
    report::export_json,
    report_export,
    scan::{self, ScanEvent, ScanOptions},
    scope::{Scope, WebTarget},
    store::Store,
};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Tabs, Wrap},
};
use std::{
    collections::BTreeSet,
    io::{self, IsTerminal},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::{mpsc, watch};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const FORM_FIELDS: usize = 9;
const HTTP_RATE_STEPS: &[u32] = &[5, 10, 20, 30, 50];
const BATCH_SIZE_STEPS: &[u16] = &[256, 500, 1000, 1500, 2500, 4000];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    NewScan,
    LiveScan,
    History,
    System,
    Cve,
}

impl Tab {
    pub fn index(self) -> usize {
        match self {
            Self::NewScan => 0,
            Self::LiveScan => 1,
            Self::History => 2,
            Self::System => 3,
            Self::Cve => 4,
        }
    }

    fn from_index(index: usize) -> Self {
        match index % 5 {
            0 => Self::NewScan,
            1 => Self::LiveScan,
            2 => Self::History,
            3 => Self::System,
            _ => Self::Cve,
        }
    }

    fn next(self) -> Self {
        Self::from_index(self.index() + 1)
    }

    fn prev(self) -> Self {
        Self::from_index((self.index() + 4) % 5)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Modal {
    None,
    Help,
    ConfirmScan,
    Diff,
    ConfirmCveUpdate,
    ConfirmCvePurge,
    ConfirmDeleteScan(String),
}

#[derive(Clone, Debug)]
pub enum AppAction {
    RefreshDoctor,
    StartScan(ScanOptions),
    CancelScan,
    RefreshHistory,
    LoadReport(String),
    ExportJson(String, PathBuf),
    ExportHtml(String, PathBuf),
    ExportMarkdown(String, PathBuf),
    ComputeDiff(String, String),
    SavePreset(Preset),
    StartCveUpdate,
    RunCvePurge,
    DeleteScan(String),
}

pub struct ScanForm {
    pub target: String,
    pub profile: Profile,
    pub ports: String,
    pub wordlist: String,
    pub http_rate: u32,
    pub batch_size: u16,
    pub task_timeout: String,
    pub insecure_tls: bool,
    pub passive_scripts: bool,
    pub focused: usize,
    pub editing: bool,
    pub preset_index: usize,
    pub preset_msg: Option<String>,
}

impl Default for ScanForm {
    fn default() -> Self {
        Self {
            target: String::new(),
            profile: Profile::Standard,
            ports: String::new(),
            wordlist: String::new(),
            http_rate: 20,
            batch_size: crate::adapters::rustscan::DEFAULT_BATCH_SIZE,
            task_timeout: "1800".into(),
            insecure_tls: false,
            passive_scripts: false,
            focused: 0,
            editing: false,
            preset_index: 0,
            preset_msg: None,
        }
    }
}

impl ScanForm {
    fn is_text_field(index: usize) -> bool {
        matches!(index, 0 | 2 | 3 | 5)
    }

    pub fn validate(&self, data_dir: &Path, lang: Lang) -> Result<(Scope, ScanOptions), String> {
        let tr = lang.is_tr();
        let target = self.target.trim();
        if target.is_empty() {
            return Err(if tr {
                "Hedef boş olamaz (ör: 127.0.0.1 veya http://127.0.0.1:18080/app/)".into()
            } else {
                "Target cannot be empty (e.g. 127.0.0.1 or http://127.0.0.1:18080/app/)".into()
            });
        }
        let scope = Scope::parse(Some(target), None).map_err(|e| e.to_string())?;
        let mut ports = BTreeSet::new();
        let ports_text = self.ports.trim();
        if !ports_text.is_empty() {
            for part in ports_text.split(',') {
                let p: u16 = part.trim().parse().map_err(|_| {
                    if tr {
                        format!("Geçersiz TCP port: {part}")
                    } else {
                        format!("Invalid TCP port: {part}")
                    }
                })?;
                if p == 0 {
                    return Err(if tr {
                        "Port 0 geçerli değildir".into()
                    } else {
                        "Port 0 is not allowed".into()
                    });
                }
                ports.insert(p);
            }
        }
        let timeout_secs: u64 = self.task_timeout.trim().parse().map_err(|_| {
            if tr {
                "Süre sınırı 1..=1800 arası tam sayı olmalıdır".to_owned()
            } else {
                "Timeout must be an integer between 1 and 1800".to_owned()
            }
        })?;
        if !(1..=1800).contains(&timeout_secs) {
            return Err(if tr {
                "Süre sınırı 1..=1800 saniye aralığında olmalıdır".into()
            } else {
                "Timeout must be between 1 and 1800 seconds".into()
            });
        }
        let wordlist = {
            let wl = self.wordlist.trim();
            if wl.is_empty() {
                None
            } else {
                Some(PathBuf::from(wl))
            }
        };
        let options = ScanOptions {
            scope: scope.clone(),
            profile: self.profile,
            ports,
            timeout: Duration::from_secs(timeout_secs),
            insecure_tls: self.insecure_tls,
            passive_scripts: self.passive_scripts,
            resume_scan_id: None,
            http_rate: self.http_rate,
            batch_size: self.batch_size,
            wordlist,
            data_directory: data_dir.to_path_buf(),
        };
        scan::validate(&options)?;
        Ok((scope, options))
    }

    fn active_text_mut(&mut self) -> Option<&mut String> {
        match self.focused {
            0 => Some(&mut self.target),
            2 => Some(&mut self.ports),
            3 => Some(&mut self.wordlist),
            5 => Some(&mut self.task_timeout),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LiveTaskRow {
    pub label: String,
    pub module: String,
    pub status: String,
    pub elapsed: Option<f64>,
    pub observations: usize,
    pub code: Option<u8>,
}

#[derive(Default)]
pub struct LiveState {
    pub running: bool,
    pub started_at: Option<Instant>,
    pub target_label: String,
    pub profile: Profile,
    pub tasks: Vec<LiveTaskRow>,
    pub logs: Vec<String>,
    pub scroll: u16,
    pub last_scan_id: Option<String>,
    pub last_status: Option<String>,
    pub last_observations: usize,
    pub last_evidence: usize,
    pub last_error: Option<String>,
    pub cancel_tx: Option<watch::Sender<bool>>,
}

impl LiveState {
    pub fn apply_event(&mut self, event: ScanEvent, lang: Lang) {
        let tr = lang.is_tr();
        match event {
            ScanEvent::TaskStarted {
                label,
                module,
                target,
            } => {
                self.tasks.push(LiveTaskRow {
                    label: label.clone(),
                    module,
                    status: if tr { "çalışıyor" } else { "running" }.into(),
                    elapsed: None,
                    observations: self.last_observations,
                    code: None,
                });
                self.logs.push(if tr {
                    format!("[ÇALIŞIYOR] {label} ({target})")
                } else {
                    format!("[RUNNING]   {label} ({target})")
                });
            }
            ScanEvent::TaskFinished {
                label,
                elapsed_secs,
                observations,
                code,
            } => {
                self.last_observations = observations;
                let status = if code == 0 {
                    if tr { "tamam" } else { "done" }
                } else if code == 130 {
                    if tr { "iptal" } else { "cancelled" }
                } else if tr {
                    "hata"
                } else {
                    "failed"
                };
                if let Some(row) = self.tasks.iter_mut().rev().find(|r| r.label == label) {
                    row.status = status.into();
                    row.elapsed = Some(elapsed_secs);
                    row.observations = observations;
                    row.code = Some(code);
                }
                self.logs.push(if tr {
                    format!("[{status}] {label} ({elapsed_secs:.1} sn, {observations} gözlem)")
                } else {
                    format!("[{status}] {label} ({elapsed_secs:.1}s, {observations} observations)")
                });
            }
            ScanEvent::TaskSkipped { label, reason } => {
                if let Some(row) = self.tasks.iter_mut().rev().find(|r| r.label == label) {
                    row.status = if tr { "atlandı" } else { "skipped" }.into();
                } else {
                    self.tasks.push(LiveTaskRow {
                        label: label.clone(),
                        module: "-".into(),
                        status: if tr { "atlandı" } else { "skipped" }.into(),
                        elapsed: None,
                        observations: self.last_observations,
                        code: Some(3),
                    });
                }
                self.logs.push(if tr {
                    format!("[ATLANDI] {label} ({reason})")
                } else {
                    format!("[SKIPPED] {label} ({reason})")
                });
            }
            ScanEvent::Finished {
                scan_id,
                status_label,
                observations,
                evidence,
                code,
            } => {
                self.running = false;
                self.cancel_tx = None;
                self.last_scan_id = Some(scan_id.clone());
                self.last_status = Some(status_label.clone());
                self.last_observations = observations;
                self.last_evidence = evidence;
                self.logs.push(if tr {
                    format!(
                        "[BİTTİ] {scan_id} — {status_label} (çıkış {code}, {observations} gözlem, {evidence} kanıt)"
                    )
                } else {
                    format!(
                        "[DONE]  {scan_id} — {status_label} (exit {code}, {observations} observations, {evidence} evidence)"
                    )
                });
            }
        }
    }
}

#[derive(Default)]
pub struct HistoryState {
    pub scans: Vec<Scan>,
    pub selected: usize,
    pub loaded_report: Option<Report>,
    pub sub_tab: usize,
    pub detail_scroll: u16,
    pub status_msg: Option<String>,
    pub diff_baseline: Option<String>,
    pub diff_result: Option<ScanDiff>,
}

#[derive(Default)]
pub struct CveViewState {
    pub query: String,
    pub editing: bool,
    pub results: Vec<Finding>,
    pub selected: usize,
    pub updating: bool,
    pub logs: Vec<String>,
    pub status_msg: Option<String>,
}

pub struct App {
    pub data_dir: PathBuf,
    pub lang: Lang,
    pub tab: Tab,
    pub modal: Modal,
    pub should_quit: bool,
    pub tick: u64,
    pub doctor: Option<DoctorReport>,
    pub doctor_loading: bool,
    pub doctor_error: Option<String>,
    pub cve_status: CatalogStatus,
    pub presets: Vec<Preset>,
    pub form: ScanForm,
    pub live: LiveState,
    pub history: HistoryState,
    pub cve_view: CveViewState,
}

impl App {
    pub fn new(data_dir: PathBuf, lang: Lang) -> Self {
        let cve_status = cve::status(&data_dir);
        let presets = presets::list(&data_dir).unwrap_or_default();
        Self {
            data_dir,
            lang,
            tab: Tab::NewScan,
            modal: Modal::None,
            should_quit: false,
            tick: 0,
            doctor: None,
            doctor_loading: false,
            doctor_error: None,
            cve_status,
            presets,
            form: ScanForm::default(),
            live: LiveState::default(),
            history: HistoryState::default(),
            cve_view: CveViewState::default(),
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Option<AppAction> {
        if key.kind != KeyEventKind::Press {
            return None;
        }
        // Always handle Ctrl+C cleanly.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if self.live.running {
                return Some(AppAction::CancelScan);
            }
            self.should_quit = true;
            return None;
        }

        match self.modal {
            Modal::Help | Modal::Diff => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('?') | KeyCode::Enter | KeyCode::Char('q')
                ) {
                    self.modal = Modal::None;
                }
                return None;
            }
            Modal::ConfirmCveUpdate => {
                match key.code {
                    KeyCode::Enter
                    | KeyCode::Char('e')
                    | KeyCode::Char('E')
                    | KeyCode::Char('y')
                    | KeyCode::Char('Y') => {
                        self.modal = Modal::None;
                        return Some(AppAction::StartCveUpdate);
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                        self.modal = Modal::None;
                    }
                    _ => {}
                }
                return None;
            }
            Modal::ConfirmCvePurge => {
                match key.code {
                    KeyCode::Enter
                    | KeyCode::Char('e')
                    | KeyCode::Char('E')
                    | KeyCode::Char('y')
                    | KeyCode::Char('Y') => {
                        self.modal = Modal::None;
                        return Some(AppAction::RunCvePurge);
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                        self.modal = Modal::None;
                    }
                    _ => {}
                }
                return None;
            }
            Modal::ConfirmScan => {
                match key.code {
                    KeyCode::Enter
                    | KeyCode::Char('e')
                    | KeyCode::Char('E')
                    | KeyCode::Char('y')
                    | KeyCode::Char('Y') => {
                        self.modal = Modal::None;
                        match self.form.validate(&self.data_dir, self.lang) {
                            Ok((_, options)) => {
                                self.tab = Tab::LiveScan;
                                return Some(AppAction::StartScan(options));
                            }
                            Err(err) => {
                                self.live.last_error = Some(err);
                            }
                        }
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('q') => {
                        self.modal = Modal::None;
                    }
                    _ => {}
                }
                return None;
            }
            Modal::ConfirmDeleteScan(ref id) => {
                match key.code {
                    KeyCode::Enter
                    | KeyCode::Char('e')
                    | KeyCode::Char('E')
                    | KeyCode::Char('y')
                    | KeyCode::Char('Y') => {
                        let scan_id = id.clone();
                        self.modal = Modal::None;
                        return Some(AppAction::DeleteScan(scan_id));
                    }
                    KeyCode::Esc
                    | KeyCode::Char('n')
                    | KeyCode::Char('N')
                    | KeyCode::Char('h')
                    | KeyCode::Char('H')
                    | KeyCode::Char('q') => {
                        self.modal = Modal::None;
                    }
                    _ => {}
                }
                return None;
            }
            Modal::None => {}
        }

        // Inline text editing on NewScan tab consumes normal typing keys.
        if self.tab == Tab::NewScan && self.form.editing {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.form.editing = false;
                }
                KeyCode::Backspace => {
                    if let Some(field) = self.form.active_text_mut() {
                        field.pop();
                    }
                }
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    if let Some(field) = self.form.active_text_mut() {
                        field.push(ch);
                    }
                }
                _ => {}
            }
            return None;
        }

        if self.tab == Tab::Cve && self.cve_view.editing {
            match key.code {
                KeyCode::Esc => {
                    self.cve_view.editing = false;
                }
                KeyCode::Enter => {
                    self.cve_view.editing = false;
                    self.run_cve_search();
                }
                KeyCode::Backspace => {
                    self.cve_view.query.pop();
                }
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.cve_view.query.push(ch);
                }
                _ => {}
            }
            return None;
        }

        // Global navigation keys (when not editing text).
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => {
                if self.live.running {
                    return Some(AppAction::CancelScan);
                }
                self.should_quit = true;
                return None;
            }
            KeyCode::Char('?') => {
                self.modal = Modal::Help;
                return None;
            }
            KeyCode::Char('l') | KeyCode::Char('L') => {
                self.lang = if self.lang.is_tr() {
                    Lang::En
                } else {
                    Lang::Tr
                };
                self.lang.set_active();
                return None;
            }
            KeyCode::Char('1') | KeyCode::F(1) => {
                self.tab = Tab::NewScan;
                return None;
            }
            KeyCode::Char('2') | KeyCode::F(2) => {
                self.tab = Tab::LiveScan;
                return None;
            }
            KeyCode::Char('3') | KeyCode::F(3) => {
                self.tab = Tab::History;
                return Some(AppAction::RefreshHistory);
            }
            KeyCode::Char('4') | KeyCode::F(4) => {
                self.tab = Tab::System;
                return None;
            }
            KeyCode::Char('5') | KeyCode::F(5) => {
                self.tab = Tab::Cve;
                return None;
            }
            KeyCode::Tab => {
                self.tab = self.tab.next();
                if self.tab == Tab::History {
                    return Some(AppAction::RefreshHistory);
                }
                return None;
            }
            KeyCode::BackTab => {
                self.tab = self.tab.prev();
                if self.tab == Tab::History {
                    return Some(AppAction::RefreshHistory);
                }
                return None;
            }
            _ => {}
        }

        // Per-tab key handling.
        match self.tab {
            Tab::System => {
                if matches!(key.code, KeyCode::Char('r') | KeyCode::Char('R')) {
                    return Some(AppAction::RefreshDoctor);
                }
            }
            Tab::NewScan => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.form.focused = (self.form.focused + FORM_FIELDS - 1) % FORM_FIELDS;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.form.focused = (self.form.focused + 1) % FORM_FIELDS;
                }
                KeyCode::Char(' ') => self.toggle_form_field(true),
                KeyCode::Left => self.toggle_form_field(false),
                KeyCode::Right => self.toggle_form_field(true),
                KeyCode::Enter => {
                    if self.form.focused == 6 {
                        if self.form.validate(&self.data_dir, self.lang).is_ok() {
                            self.modal = Modal::ConfirmScan;
                        }
                    } else if ScanForm::is_text_field(self.form.focused) {
                        self.form.editing = true;
                    } else {
                        self.toggle_form_field(true);
                    }
                }
                KeyCode::Char('s') | KeyCode::Char('S')
                    if self.form.validate(&self.data_dir, self.lang).is_ok() =>
                {
                    self.modal = Modal::ConfirmScan;
                }
                KeyCode::Char('p') | KeyCode::Char('P') if !self.presets.is_empty() => {
                    let idx = self.form.preset_index % self.presets.len();
                    let p = self.presets[idx].clone();
                    self.form.target = p.target;
                    self.form.profile = p.profile;
                    self.form.ports = p
                        .ports
                        .iter()
                        .map(|n| n.to_string())
                        .collect::<Vec<_>>()
                        .join(",");
                    self.form.wordlist = p
                        .wordlist
                        .map(|w| w.display().to_string())
                        .unwrap_or_default();
                    if let Some(r) = p.http_rate {
                        self.form.http_rate = r;
                    }
                    if let Some(b) = p.batch_size {
                        self.form.batch_size = b;
                    }
                    if let Some(t) = p.task_timeout {
                        self.form.task_timeout = t.to_string();
                    }
                    self.form.insecure_tls = p.insecure_tls;
                    self.form.passive_scripts = p.passive_scripts;
                    self.form.preset_index = (idx + 1) % self.presets.len();
                    self.form.preset_msg = Some(format!(
                        "{}: {}",
                        if self.lang.is_tr() {
                            "Şablon yüklendi"
                        } else {
                            "Loaded preset"
                        },
                        p.name
                    ));
                }
                KeyCode::Char('w') | KeyCode::Char('W')
                    if self.form.validate(&self.data_dir, self.lang).is_ok() =>
                {
                    let name = format!("tui-{}", self.presets.len() + 1);
                    let ports: Vec<u16> = self
                        .form
                        .ports
                        .split(',')
                        .filter_map(|s| s.trim().parse::<u16>().ok())
                        .filter(|&p| p > 0)
                        .collect();
                    let wl = self.form.wordlist.trim();
                    let preset = Preset {
                        name,
                        target: self.form.target.trim().to_owned(),
                        profile: self.form.profile,
                        ports,
                        wordlist: (!wl.is_empty()).then(|| PathBuf::from(wl)),
                        http_rate: Some(self.form.http_rate),
                        batch_size: Some(self.form.batch_size),
                        task_timeout: self.form.task_timeout.trim().parse().ok(),
                        insecure_tls: self.form.insecure_tls,
                        passive_scripts: self.form.passive_scripts,
                    };
                    return Some(AppAction::SavePreset(preset));
                }
                _ => {}
            },
            Tab::Cve => match key.code {
                KeyCode::Char('/') | KeyCode::Enter => {
                    self.cve_view.editing = true;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.cve_view.selected = self.cve_view.selected.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') if !self.cve_view.results.is_empty() => {
                    self.cve_view.selected =
                        (self.cve_view.selected + 1).min(self.cve_view.results.len() - 1);
                }
                KeyCode::Char('u') | KeyCode::Char('U') if !self.cve_view.updating => {
                    self.modal = Modal::ConfirmCveUpdate;
                }
                KeyCode::Char('x') | KeyCode::Char('X') if !self.cve_view.updating => {
                    self.modal = Modal::ConfirmCvePurge;
                }
                _ => {}
            },
            Tab::LiveScan => match key.code {
                KeyCode::Char('c') | KeyCode::Char('C') if self.live.running => {
                    return Some(AppAction::CancelScan);
                }
                KeyCode::Enter if !self.live.running && self.live.last_scan_id.is_some() => {
                    let id = self.live.last_scan_id.clone().unwrap_or_default();
                    self.tab = Tab::History;
                    return Some(AppAction::LoadReport(id));
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.live.scroll = self.live.scroll.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.live.scroll = self.live.scroll.saturating_add(1);
                }
                _ => {}
            },
            Tab::History => match key.code {
                KeyCode::Char('r') | KeyCode::Char('R') => {
                    return Some(AppAction::RefreshHistory);
                }
                KeyCode::Up | KeyCode::Char('k') if !self.history.scans.is_empty() => {
                    self.history.selected = self.history.selected.saturating_sub(1);
                    self.history.detail_scroll = 0;
                    let id = self.history.scans[self.history.selected].id.clone();
                    return Some(AppAction::LoadReport(id));
                }
                KeyCode::Down | KeyCode::Char('j') if !self.history.scans.is_empty() => {
                    self.history.selected =
                        (self.history.selected + 1).min(self.history.scans.len() - 1);
                    self.history.detail_scroll = 0;
                    let id = self.history.scans[self.history.selected].id.clone();
                    return Some(AppAction::LoadReport(id));
                }
                KeyCode::Left | KeyCode::Char('[') => {
                    self.history.sub_tab = (self.history.sub_tab + 4) % 5;
                    self.history.detail_scroll = 0;
                }
                KeyCode::Right | KeyCode::Char(']') => {
                    self.history.sub_tab = (self.history.sub_tab + 1) % 5;
                    self.history.detail_scroll = 0;
                }
                KeyCode::PageDown | KeyCode::Char('J') => {
                    self.history.detail_scroll = self.history.detail_scroll.saturating_add(5);
                }
                KeyCode::PageUp | KeyCode::Char('K') => {
                    self.history.detail_scroll = self.history.detail_scroll.saturating_sub(5);
                }
                KeyCode::Char('e') | KeyCode::Char('E') if !self.history.scans.is_empty() => {
                    let id = self.history.scans[self.history.selected].id.clone();
                    let path = PathBuf::from(format!("mergen-{id}.json"));
                    return Some(AppAction::ExportJson(id, path));
                }
                KeyCode::Char('h') | KeyCode::Char('H') if !self.history.scans.is_empty() => {
                    let id = self.history.scans[self.history.selected].id.clone();
                    let path = PathBuf::from(format!("mergen-{id}.html"));
                    return Some(AppAction::ExportHtml(id, path));
                }
                KeyCode::Char('m') | KeyCode::Char('M') if !self.history.scans.is_empty() => {
                    let id = self.history.scans[self.history.selected].id.clone();
                    let path = PathBuf::from(format!("mergen-{id}.md"));
                    return Some(AppAction::ExportMarkdown(id, path));
                }
                KeyCode::Char('n') | KeyCode::Char('N') if !self.history.scans.is_empty() => {
                    let scan = &self.history.scans[self.history.selected];
                    let target = if let Some(ip) = scan.scope.network.first() {
                        ip.to_string()
                    } else if let Some(web) = scan.scope.web.first() {
                        match web {
                            WebTarget::Url(u) => u.clone(),
                            WebTarget::Hostname(h) => h.clone(),
                        }
                    } else {
                        String::new()
                    };
                    self.form.target = target;
                    self.form.profile = scan.profile;
                    self.form.http_rate = scan.limits.http_requests_per_second;
                    self.form.batch_size = scan.limits.rustscan_connections.clamp(
                        crate::adapters::rustscan::MIN_BATCH_SIZE,
                        crate::adapters::rustscan::MAX_BATCH_SIZE,
                    );
                    self.form.task_timeout = scan.limits.port_discovery_seconds.to_string();
                    self.form.insecure_tls = scan.insecure_tls;
                    self.form.preset_msg = Some(format!(
                        "{}: {}",
                        if self.lang.is_tr() {
                            "Geçmişten yüklendi"
                        } else {
                            "Loaded from history"
                        },
                        scan.id
                    ));
                    self.tab = Tab::NewScan;
                }
                KeyCode::Char('b') | KeyCode::Char('B') if !self.history.scans.is_empty() => {
                    let id = self.history.scans[self.history.selected].id.clone();
                    self.history.diff_baseline = Some(id.clone());
                    self.history.status_msg = Some(format!(
                        "{}: {id}",
                        if self.lang.is_tr() {
                            "Fark bazı"
                        } else {
                            "Diff baseline"
                        }
                    ));
                }
                KeyCode::Char('d') | KeyCode::Char('D') if self.history.scans.len() >= 2 => {
                    let new_id = self.history.scans[self.history.selected].id.clone();
                    let old_id = self.history.diff_baseline.clone().unwrap_or_else(|| {
                        let idx = (self.history.selected + 1).min(self.history.scans.len() - 1);
                        if idx == self.history.selected {
                            self.history.scans[0].id.clone()
                        } else {
                            self.history.scans[idx].id.clone()
                        }
                    });
                    return Some(AppAction::ComputeDiff(old_id, new_id));
                }
                KeyCode::Char('x') | KeyCode::Char('X') | KeyCode::Delete
                    if !self.history.scans.is_empty() =>
                {
                    if self.live.running {
                        self.history.status_msg = Some(
                            if self.lang.is_tr() {
                                "Aktif tarama sürerken geçmiş silinemez"
                            } else {
                                "Cannot delete history while a scan is running"
                            }
                            .into(),
                        );
                    } else {
                        let id = self.history.scans[self.history.selected].id.clone();
                        self.modal = Modal::ConfirmDeleteScan(id);
                    }
                }
                _ => {}
            },
        }
        None
    }

    pub fn run_cve_search(&mut self) {
        let q = self.cve_view.query.trim().to_owned();
        if q.is_empty() {
            self.cve_view.results.clear();
            self.cve_view.selected = 0;
            return;
        }
        let mut parts = q.split_whitespace();
        let first = parts.next().unwrap_or("");
        let ver = parts.next();
        self.cve_view.results = cve::lookup_limited(first, ver, Some(&self.data_dir), Some(50));
        self.cve_view.selected = 0;
        self.cve_view.status_msg = Some(format!(
            "{} {}",
            self.cve_view.results.len(),
            if self.lang.is_tr() {
                "eşleşme"
            } else {
                "match(es)"
            }
        ));
    }

    fn toggle_form_field(&mut self, forward: bool) {
        match self.form.focused {
            1 => {
                self.form.profile = match self.form.profile {
                    Profile::Quick => Profile::Standard,
                    Profile::Standard => Profile::Quick,
                };
            }
            4 => {
                let idx = HTTP_RATE_STEPS
                    .iter()
                    .position(|&r| r == self.form.http_rate)
                    .unwrap_or(2);
                let next = if forward {
                    (idx + 1) % HTTP_RATE_STEPS.len()
                } else {
                    (idx + HTTP_RATE_STEPS.len() - 1) % HTTP_RATE_STEPS.len()
                };
                self.form.http_rate = HTTP_RATE_STEPS[next];
            }
            6 => {
                self.form.insecure_tls = !self.form.insecure_tls;
            }
            7 => {
                self.form.passive_scripts = !self.form.passive_scripts;
            }
            8 => {
                let idx = BATCH_SIZE_STEPS
                    .iter()
                    .position(|&b| b == self.form.batch_size)
                    .unwrap_or(3);
                let next = if forward {
                    (idx + 1) % BATCH_SIZE_STEPS.len()
                } else {
                    (idx + BATCH_SIZE_STEPS.len() - 1) % BATCH_SIZE_STEPS.len()
                };
                self.form.batch_size = BATCH_SIZE_STEPS[next];
            }
            _ => {}
        }
    }

    pub fn draw(&self, frame: &mut Frame) {
        let area = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(1),
            ])
            .split(area);

        self.draw_header(frame, chunks[0]);
        match self.tab {
            Tab::System => self.draw_system(frame, chunks[1]),
            Tab::NewScan => self.draw_new_scan(frame, chunks[1]),
            Tab::LiveScan => self.draw_live_scan(frame, chunks[1]),
            Tab::History => self.draw_history(frame, chunks[1]),
            Tab::Cve => self.draw_cve(frame, chunks[1]),
        }
        self.draw_footer(frame, chunks[2]);

        match &self.modal {
            Modal::None => {}
            Modal::Help => self.draw_help_modal(frame, area),
            Modal::ConfirmScan => self.draw_confirm_modal(frame, area),
            Modal::Diff => self.draw_diff_modal(frame, area),
            Modal::ConfirmCveUpdate => self.draw_cve_confirm_modal(frame, area, false),
            Modal::ConfirmCvePurge => self.draw_cve_confirm_modal(frame, area, true),
            Modal::ConfirmDeleteScan(id) => self.draw_delete_scan_modal(frame, area, id),
        }
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let titles = if tr {
            vec![
                "1: Yeni Tarama",
                "2: Canlı Akış",
                "3: Geçmiş",
                "4: Sistem",
                "5: CVE",
            ]
        } else {
            vec![
                "1: New Scan",
                "2: Live",
                "3: History",
                "4: System",
                "5: CVE",
            ]
        };
        let status_badge = if self.live.running {
            let sp = SPINNER[(self.tick as usize) % SPINNER.len()];
            Span::styled(
                format!(" {sp} {} ", if tr { "TARAMA" } else { "SCANNING" }),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )
        } else if self.doctor_loading {
            let sp = SPINNER[(self.tick as usize) % SPINNER.len()];
            Span::styled(
                format!(" {sp} {} ", if tr { "TR" } else { "EN" }),
                Style::default().fg(Color::Cyan),
            )
        } else if let Some(doc) = &self.doctor {
            if doc.ok {
                Span::styled(
                    format!(
                        " {} [{}] ",
                        if tr { "HAZIR" } else { "READY" },
                        if tr { "TR" } else { "EN" }
                    ),
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    format!(
                        " {} [{}] ",
                        if tr { "EKSİK" } else { "MISSING" },
                        if tr { "TR" } else { "EN" }
                    ),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )
            }
        } else {
            Span::styled(
                format!(" [{}] ", if tr { "TR" } else { "EN" }),
                Style::default().fg(Color::Cyan),
            )
        };
        let title_line = Line::from(vec![
            Span::styled(
                " MERGEN v0.1.0 ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("│"),
            status_badge,
        ]);
        let tabs = Tabs::new(titles)
            .select(self.tab.index())
            .block(Block::default().borders(Borders::ALL).title(title_line))
            .style(Style::default().fg(Color::Gray))
            .highlight_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )
            .divider(" │ ");
        frame.render_widget(tabs, area);
    }

    fn draw_system(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);

        if self.doctor_loading {
            let sp = SPINNER[(self.tick as usize) % SPINNER.len()];
            let p = Paragraph::new(format!(
                "\n  {sp} {}",
                if tr {
                    "Önkoşullar ve Bubblewrap izolasyonu denetleniyor..."
                } else {
                    "Checking prerequisites and Bubblewrap isolation..."
                }
            ))
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Sistem Kontrolü "
            } else {
                " System Check "
            }))
            .style(Style::default().fg(Color::Yellow));
            frame.render_widget(p, area);
            return;
        }

        if let Some(err) = &self.doctor_error {
            let p = Paragraph::new(err.as_str())
                .block(Block::default().borders(Borders::ALL).title(" Hata "))
                .style(Style::default().fg(Color::Red))
                .wrap(Wrap { trim: false });
            frame.render_widget(p, area);
            return;
        }

        let Some(report) = &self.doctor else {
            let p = Paragraph::new(if tr {
                "Henüz kontrol yapılmadı. [r] ile yenileyin."
            } else {
                "No check performed yet. Press [r] to refresh."
            })
            .block(Block::default().borders(Borders::ALL));
            frame.render_widget(p, area);
            return;
        };

        let rows: Vec<Row> = report
            .tools
            .iter()
            .map(|t| {
                let (badge, color) = if t.ok {
                    (if tr { "TAMAM" } else { "OK" }, Color::Green)
                } else {
                    (if tr { "HATA" } else { "FAIL" }, Color::Red)
                };
                Row::new(vec![
                    Cell::from(badge)
                        .style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
                    Cell::from(t.name.as_str()),
                    Cell::from(t.version.as_deref().unwrap_or("-")),
                    Cell::from(
                        t.path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "-".into()),
                    ),
                ])
            })
            .collect();
        let header = Row::new(if tr {
            vec!["Durum", "Araç", "Sürüm", "Yol"]
        } else {
            vec!["Status", "Tool", "Version", "Path"]
        })
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
        let table = Table::new(
            rows,
            [
                Constraint::Length(8),
                Constraint::Length(12),
                Constraint::Length(18),
                Constraint::Min(12),
            ],
        )
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(if tr {
            " Araç Envanteri "
        } else {
            " Tool Inventory "
        }));
        frame.render_widget(table, cols[0]);

        let status_span = if report.ok {
            Span::styled(
                if tr { "HAZIR" } else { "READY" },
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                if tr {
                    "EKSİK ÖNKOŞUL"
                } else {
                    "MISSING PREREQUISITES"
                },
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )
        };
        let yes_no = |ok: bool| {
            if ok {
                Span::styled(
                    if tr { "TAMAM" } else { "OK" },
                    Style::default().fg(Color::Green),
                )
            } else {
                Span::styled(
                    if tr { "HATA" } else { "FAIL" },
                    Style::default().fg(Color::Red),
                )
            }
        };
        let lines = vec![
            Line::from(vec![
                Span::raw(if tr {
                    "Genel Durum : "
                } else {
                    "Overall     : "
                }),
                status_span,
            ]),
            Line::from(""),
            Line::from(vec![
                Span::raw("Platform    : "),
                Span::raw(format!(
                    "{}/{} ({})",
                    report.platform.os,
                    report.platform.arch,
                    report.platform.distro.as_deref().unwrap_or("-")
                )),
            ]),
            Line::from(vec![
                Span::raw("Bubblewrap  : "),
                yes_no(report.isolation.ok),
                Span::raw(if report.isolation.ok {
                    " (mount/namespace)"
                } else if tr {
                    " (hata)"
                } else {
                    " (fail)"
                }),
            ]),
            Line::from(vec![
                Span::raw("Wordlist    : "),
                yes_no(report.wordlist.ok),
                Span::raw(format!(
                    " ({} {})",
                    report.wordlist.entries,
                    if tr { "girdi" } else { "entries" }
                )),
            ]),
            Line::from(vec![
                Span::raw(if tr {
                    "CA Deposu   : "
                } else {
                    "CA Bundle   : "
                }),
                yes_no(report.ca_bundle.ok),
            ]),
            Line::from(vec![
                Span::raw(if tr {
                    "Veri Dizini : "
                } else {
                    "Data Dir    : "
                }),
                yes_no(report.data_directory.ok),
            ]),
            Line::from(Span::styled(
                format!("  {}", self.data_dir.display()),
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(""),
            Line::from(format!(
                "{}: {}",
                if tr {
                    "Kayıtlı tarama sayısı"
                } else {
                    "Saved scans"
                },
                self.history.scans.len()
            )),
            Line::from(vec![
                Span::raw("CVE DB      : "),
                Span::styled(
                    if self.cve_status.nvd_db_exists {
                        let mb = (self.cve_status.nvd_db_size_bytes as f64) / (1024.0 * 1024.0);
                        if tr {
                            format!(
                                "NVD SQLite: {} CVE ({mb:.1} MiB) + Gömülü: {}",
                                self.cve_status.nvd_cve_count, self.cve_status.bundled_entries
                            )
                        } else {
                            format!(
                                "NVD SQLite: {} CVEs ({mb:.1} MiB) + Bundled: {}",
                                self.cve_status.nvd_cve_count, self.cve_status.bundled_entries
                            )
                        }
                    } else if tr {
                        format!(
                            "Gömülü: {} (tam DB: [5: CVE] → [u])",
                            self.cve_status.bundled_entries
                        )
                    } else {
                        format!(
                            "Bundled: {} (full DB: [5: CVE] → [u])",
                            self.cve_status.bundled_entries
                        )
                    },
                    if self.cve_status.nvd_db_exists {
                        Style::default().fg(Color::Green)
                    } else {
                        Style::default().fg(Color::Yellow)
                    },
                ),
            ]),
            Line::from(vec![
                Span::raw("KEV/EPSS/Deb: "),
                Span::styled(
                    format!(
                        "{} / {} / {}",
                        self.cve_status.kev_entries,
                        self.cve_status.epss_count,
                        self.cve_status.debian_fix_count
                    ),
                    Style::default().fg(Color::Cyan),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                if tr {
                    "[r] Kontrolleri Yenile"
                } else {
                    "[r] Refresh Checks"
                },
                Style::default().fg(Color::DarkGray),
            )),
        ];
        let info = Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Ortam ve Güvenlik "
            } else {
                " Environment & Security "
            }))
            .wrap(Wrap { trim: false });
        frame.render_widget(info, cols[1]);
    }

    fn draw_new_scan(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);

        let labels: [&str; FORM_FIELDS] = if tr {
            [
                "Hedef (IP/CIDR/URL)",
                "Profil",
                "Portlar (opsiyonel)",
                "Wordlist (opsiyonel)",
                "HTTP Hızı (1-50/sn)",
                "Süre Sınırı (sn)",
                "TLS Doğrulama",
                "Pasif Nmap Betikleri",
                "Port Hızı (Batch)",
            ]
        } else {
            [
                "Target (IP/CIDR/URL)",
                "Profile",
                "Ports (optional)",
                "Wordlist (optional)",
                "HTTP Rate (1-50/s)",
                "Timeout (secs)",
                "TLS Verification",
                "Passive Nmap Scripts",
                "Port Speed (Batch)",
            ]
        };

        let values = [
            if self.form.target.is_empty() {
                if tr {
                    "(yazmak için Enter)"
                } else {
                    "(Enter to edit)"
                }
                .to_owned()
            } else {
                self.form.target.clone()
            },
            match self.form.profile {
                Profile::Quick => "quick (top 1000)".into(),
                Profile::Standard => "standard (1-65535 + Ferox)".into(),
            },
            if self.form.ports.is_empty() {
                "-".into()
            } else {
                self.form.ports.clone()
            },
            if self.form.wordlist.is_empty() {
                if tr {
                    "gömülü liste (347 girdi)"
                } else {
                    "bundled list (347 entries)"
                }
                .into()
            } else {
                self.form.wordlist.clone()
            },
            format!("{}/sn", self.form.http_rate),
            self.form.task_timeout.clone(),
            if self.form.insecure_tls {
                if tr {
                    "KAPALI (--insecure-tls)"
                } else {
                    "OFF (--insecure-tls)"
                }
                .into()
            } else if tr {
                "AÇIK (varsayılan)".into()
            } else {
                "ON (default)".into()
            },
            if self.form.passive_scripts {
                if tr {
                    "AÇIK (http-title, ssl-cert, ssh2)"
                } else {
                    "ON (http-title, ssl-cert, ssh2)"
                }
                .into()
            } else if tr {
                "KAPALI (varsayılan)".into()
            } else {
                "OFF (default)".into()
            },
            format!("{} (ulimit 5000)", self.form.batch_size),
        ];

        let mut lines = Vec::new();
        for i in 0..FORM_FIELDS {
            let active = i == self.form.focused;
            let cursor = if active && self.form.editing {
                "▌"
            } else {
                ""
            };
            let prefix = if active { "▶ " } else { "  " };
            let style = if active && self.form.editing {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else if active {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(
                format!("{prefix}{:<22}: {}{cursor}", labels[i], values[i]),
                style,
            )));
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            if tr {
                format!(
                    "[↑/↓] Alan  [Enter] Düzenle  [p] Şablon ({})  [w] Kaydet  [s] Başlat",
                    self.presets.len()
                )
            } else {
                format!(
                    "[↑/↓] Field [Enter] Edit     [p] Preset ({})  [w] Save    [s] Start",
                    self.presets.len()
                )
            },
            Style::default().fg(Color::DarkGray),
        )));
        if let Some(msg) = &self.form.preset_msg {
            lines.push(Line::from(Span::styled(
                msg.as_str(),
                Style::default().fg(Color::Green),
            )));
        }

        let form_block = Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Yeni Tarama Formu "
            } else {
                " New Scan Form "
            }))
            .wrap(Wrap { trim: false });
        frame.render_widget(form_block, cols[0]);

        let preview_lines = match self.form.validate(&self.data_dir, self.lang) {
            Ok((scope, options)) => {
                let mut l = vec![
                    Line::from(Span::styled(
                        if tr { "Kapsam geçerli" } else { "Scope valid" },
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from(format!(
                        "{}: {}",
                        if tr { "IPv4 sayısı" } else { "IPv4 count" },
                        scope.network.len()
                    )),
                    Line::from(format!(
                        "{}: {}",
                        if tr { "Web hedefi" } else { "Web targets" },
                        scope.web.len()
                    )),
                    Line::from(format!(
                        "{}: {} sn",
                        if tr {
                            "Origin bütçesi"
                        } else {
                            "Origin budget"
                        },
                        options.timeout.as_secs().min(1800)
                    )),
                    Line::from(""),
                    Line::from(if tr { "Aşamalar:" } else { "Stages:" }),
                ];
                if !scope.network.is_empty() {
                    l.push(Line::from("  • RustScan TCP keşfi"));
                    l.push(Line::from("  • Nmap hafif servis tespiti"));
                }
                l.push(Line::from(if tr {
                    "  • DNS pin & HTTP doğrulama"
                } else {
                    "  • DNS pin & HTTP verification"
                }));
                if matches!(options.profile, Profile::Standard) {
                    l.push(Line::from(if tr {
                        "  • İzole Feroxbuster (2 kontrol GET + hız sınırı)"
                    } else {
                        "  • Isolated Feroxbuster (2 control GETs + rate limit)"
                    }));
                }
                l
            }
            Err(err) => vec![
                Line::from(Span::styled(
                    if tr {
                        "Kapsam / ayar hatası:"
                    } else {
                        "Scope / option error:"
                    },
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(err, Style::default().fg(Color::Red))),
            ],
        };
        let preview = Paragraph::new(preview_lines)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Canlı Kapsam Önizlemesi "
            } else {
                " Live Scope Preview "
            }))
            .wrap(Wrap { trim: false });
        frame.render_widget(preview, cols[1]);
    }

    fn draw_live_scan(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(8)])
            .split(area);

        let elapsed = self
            .live
            .started_at
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        let summary_text = if self.live.running {
            let sp = SPINNER[(self.tick as usize) % SPINNER.len()];
            format!(
                " {sp} {} | {} | {:02}:{:02} | {} {} | [c] {}",
                self.live.target_label,
                if matches!(self.live.profile, Profile::Standard) {
                    "standard"
                } else {
                    "quick"
                },
                elapsed / 60,
                elapsed % 60,
                self.live.last_observations,
                if tr { "gözlem" } else { "obs" },
                if tr { "İptal" } else { "Cancel" }
            )
        } else if let Some(id) = &self.live.last_scan_id {
            let st = self.live.last_status.as_deref().unwrap_or("-");
            format!(
                " {id} — {st} | {} {} | {} {} | [Enter] {}",
                self.live.last_observations,
                if tr { "gözlem" } else { "obs" },
                self.live.last_evidence,
                if tr { "kanıt" } else { "evidence" },
                if tr { "Raporu Aç" } else { "Open Report" }
            )
        } else if tr {
            " Aktif tarama yok. Başlatmak için [1: Yeni Tarama] sekmesine geçin.".into()
        } else {
            " No active scan. Switch to [1: New Scan] to launch one.".into()
        };
        let bar_color = if self.live.running {
            Color::Yellow
        } else if self.live.last_error.is_some() {
            Color::Red
        } else if self.live.last_scan_id.is_some() {
            Color::Green
        } else {
            Color::Gray
        };
        let bar = Paragraph::new(Line::from(Span::styled(
            summary_text,
            Style::default().fg(bar_color).add_modifier(Modifier::BOLD),
        )))
        .block(Block::default().borders(Borders::ALL).title(if tr {
            " Tarama Durumu "
        } else {
            " Scan Status "
        }));
        frame.render_widget(bar, rows[0]);

        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(rows[1]);

        let task_rows: Vec<Row> = self
            .live
            .tasks
            .iter()
            .map(|t| {
                let color = match t.code {
                    Some(0) => Color::Green,
                    Some(130) | Some(3) => Color::Yellow,
                    Some(_) => Color::Red,
                    None => Color::Cyan,
                };
                Row::new(vec![
                    Cell::from(t.status.as_str()).style(Style::default().fg(color)),
                    Cell::from(t.label.as_str()),
                    Cell::from(
                        t.elapsed
                            .map(|s| format!("{s:.1}s"))
                            .unwrap_or_else(|| "-".into()),
                    ),
                    Cell::from(t.observations.to_string()),
                ])
            })
            .collect();
        let header = Row::new(if tr {
            vec!["Durum", "Görev", "Süre", "Gözlem"]
        } else {
            vec!["Status", "Task", "Time", "Obs"]
        })
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
        let table = Table::new(
            task_rows,
            [
                Constraint::Length(10),
                Constraint::Min(14),
                Constraint::Length(7),
                Constraint::Length(7),
            ],
        )
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(if tr {
            " Görevler "
        } else {
            " Tasks "
        }));
        frame.render_widget(table, cols[0]);

        let log_lines: Vec<Line> = self
            .live
            .logs
            .iter()
            .map(|s| {
                let color = if s.contains("[TAMAM]") || s.contains("[OK]") {
                    Color::Green
                } else if s.contains("[ÇALIŞIYOR]") || s.contains("[RUNNING]") {
                    Color::Yellow
                } else if s.contains("[HATA]") || s.contains("[FAIL]") {
                    Color::Red
                } else if s.contains("[ATLANDI]") || s.contains("[SKIPPED]") {
                    Color::Magenta
                } else if s.contains("[BİTTİ]") || s.contains("[DONE]") {
                    Color::Cyan
                } else {
                    Color::Gray
                };
                Line::from(Span::styled(s.as_str(), Style::default().fg(color)))
            })
            .collect();
        let logs = Paragraph::new(log_lines)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Olay Günlüğü "
            } else {
                " Event Log "
            }))
            .wrap(Wrap { trim: false })
            .scroll((self.live.scroll, 0));
        frame.render_widget(logs, cols[1]);
    }

    fn draw_history(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(35), Constraint::Percentage(65)])
            .split(area);

        let items: Vec<ListItem> = self
            .history
            .scans
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let target = s
                    .scope
                    .network
                    .iter()
                    .next()
                    .map(|ip| ip.to_string())
                    .or_else(|| {
                        s.scope.web.iter().next().map(|w| match w {
                            WebTarget::Hostname(h) | WebTarget::Url(h) => h.clone(),
                        })
                    })
                    .unwrap_or_else(|| "-".into());
                let dot_color = match s.status {
                    ScanStatus::Completed => Color::Green,
                    ScanStatus::Partial | ScanStatus::Cancelled | ScanStatus::Interrupted => {
                        Color::Yellow
                    }
                    ScanStatus::Failed => Color::Red,
                    ScanStatus::Running => Color::Cyan,
                };
                let selected = i == self.history.selected;
                let style = if selected {
                    Style::default()
                        .bg(Color::DarkGray)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(Line::from(vec![
                    Span::styled("● ", Style::default().fg(dot_color)),
                    Span::raw(format!("{} ({target})", s.id)),
                ]))
                .style(style)
            })
            .collect();
        let list_title = if let Some(msg) = &self.history.status_msg {
            format!(" {} [{msg}] ", if tr { "Geçmiş" } else { "History" })
        } else if tr {
            " Kayıtlı Taramalar ".into()
        } else {
            " Saved Scans ".into()
        };
        let list = List::new(items).block(Block::default().borders(Borders::ALL).title(list_title));
        frame.render_widget(list, cols[0]);

        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(5)])
            .split(cols[1]);

        let sub_titles = if tr {
            vec![
                "Özet",
                "Port & Servis",
                "HTTP & Dizin",
                "CVE Adayları",
                "Görev & Kanıt",
            ]
        } else {
            vec![
                "Summary",
                "Ports & Services",
                "HTTP & Dirs",
                "CVE Candidates",
                "Tasks & Evidence",
            ]
        };
        let sub_tabs = Tabs::new(sub_titles)
            .select(self.history.sub_tab)
            .block(Block::default().borders(Borders::ALL))
            .highlight_style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
            .divider(" │ ");
        frame.render_widget(sub_tabs, right[0]);

        let detail_lines: Vec<Line<'static>> = match &self.history.loaded_report {
            Some(rep) => self.format_history_lines(rep),
            None => vec![Line::from(Span::styled(
                if tr {
                    "Kayıtlı tarama seçilmedi veya geçmiş boş."
                } else {
                    "No scan selected or history is empty."
                },
                Style::default().fg(Color::DarkGray),
            ))],
        };
        let detail = Paragraph::new(detail_lines)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Detaylar  [←/→] Sekme  [e] JSON  [h] HTML  [m] MD  [n] Tekrar  [d] Fark  [x] Sil "
            } else {
                " Details   [←/→] Tab    [e] JSON  [h] HTML  [m] MD  [n] Re-run  [d] Diff  [x] Delete "
            }))
            .wrap(Wrap { trim: false })
            .scroll((self.history.detail_scroll, 0));
        frame.render_widget(detail, right[1]);
    }

    fn format_history_lines(&self, rep: &Report) -> Vec<Line<'static>> {
        let tr = self.lang.is_tr();
        let port_services = unique_port_services(rep);
        let (web_entries, filtered_404_count, soft404_count) = accessible_web_entries(rep);
        let mut lines: Vec<Line<'static>> = Vec::new();

        match self.history.sub_tab {
            0 => {
                // Header card
                let st_color = match rep.scan.status {
                    ScanStatus::Completed => Color::Green,
                    ScanStatus::Partial | ScanStatus::Cancelled | ScanStatus::Interrupted => {
                        Color::Yellow
                    }
                    ScanStatus::Failed => Color::Red,
                    ScanStatus::Running => Color::Cyan,
                };
                lines.push(Line::from(vec![
                    Span::styled(
                        if tr {
                            "MERGEN Tarama Raporu"
                        } else {
                            "MERGEN Scan Report"
                        },
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("  •  "),
                    Span::styled(
                        rep.scan.id.clone(),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("  "),
                    Span::styled(
                        format!(
                            "[{}]",
                            display::scan_status_label(&rep.scan.status, self.lang)
                                .to_ascii_uppercase()
                        ),
                        Style::default().fg(st_color).add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: {}  |  {}: {:?}  |  TLS: {}",
                        if tr { "Hedef" } else { "Target" },
                        format_scope_targets(&rep.scan.scope),
                        if tr { "Profil" } else { "Profile" },
                        rep.scan.profile,
                        if rep.scan.insecure_tls {
                            if tr { "KAPALI" } else { "OFF" }
                        } else if tr {
                            "AÇIK"
                        } else {
                            "ON"
                        }
                    ),
                    Style::default().fg(Color::Gray),
                )));
                lines.push(Line::from(Span::styled(
                    format!(
                        "{} → {}",
                        rep.scan.started_at,
                        rep.scan.finished_at.as_deref().unwrap_or("-")
                    ),
                    Style::default().fg(Color::DarkGray),
                )));
                lines.push(Line::from(""));

                // Metric strip
                let active_cves = rep
                    .findings
                    .iter()
                    .filter(|f| f.status != FindingStatus::NotAffected)
                    .count();
                lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            "● {} {}",
                            port_services.len(),
                            if tr { "Açık Port" } else { "Open Ports" }
                        ),
                        Style::default()
                            .fg(if port_services.is_empty() {
                                Color::DarkGray
                            } else {
                                Color::Green
                            })
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("   "),
                    Span::styled(
                        format!(
                            "● {} {}",
                            web_entries.len(),
                            if tr { "Web / Dizin" } else { "Web / Dirs" }
                        ),
                        Style::default()
                            .fg(if web_entries.is_empty() {
                                Color::DarkGray
                            } else {
                                Color::Cyan
                            })
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("   "),
                    Span::styled(
                        format!(
                            "● {} {}",
                            active_cves,
                            if tr { "CVE Adayı" } else { "CVE Cand." }
                        ),
                        Style::default()
                            .fg(if active_cves > 0 {
                                Color::LightRed
                            } else {
                                Color::Green
                            })
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw("   "),
                    Span::styled(
                        format!(
                            "● {} {}",
                            rep.evidence.len(),
                            if tr { "Kanıt" } else { "Evidence" }
                        ),
                        Style::default().fg(Color::Gray),
                    ),
                ]));
                lines.push(Line::from(""));

                // Open ports & services (deduplicated)
                lines.push(Line::from(Span::styled(
                    if tr {
                        "Açık Portlar ve Servisler"
                    } else {
                        "Open Ports & Services"
                    },
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )));
                if port_services.is_empty() {
                    if !rep.scan.scope.network.is_empty() {
                        lines.push(Line::from(Span::styled(
                            if tr {
                                "  ! Açık TCP portu bulunmadı (hedef açılışta/erişilemez olabilir, firewall filtreliyor olabilir veya portlar quick ilk 1.000 dışındadır)."
                            } else {
                                "  ! No open TCP ports found (target may be booting/unreachable, filtered, or outside quick top-1000)."
                            },
                            Style::default().fg(Color::Yellow),
                        )));
                    } else {
                        lines.push(Line::from(Span::styled(
                            if tr {
                                "  (Sadece URL taraması — port keşfi yapılmadı)"
                            } else {
                                "  (URL-only scan — no port discovery run)"
                            },
                            Style::default().fg(Color::DarkGray),
                        )));
                    }
                } else {
                    for ps in &port_services {
                        lines.push(render_port_service_line(ps, tr, false));
                    }
                }
                lines.push(Line::from(""));

                // Accessible web / directory endpoints
                lines.push(Line::from(Span::styled(
                    if tr {
                        "Erişilebilir Web ve Dizin Yolları"
                    } else {
                        "Accessible Web & Directory Paths"
                    },
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )));
                if web_entries.is_empty() {
                    lines.push(Line::from(Span::styled(
                        if tr {
                            "  - Web yanıtı veya dizin adayı bulunmadı."
                        } else {
                            "  - No web responses or directory candidates found."
                        },
                        Style::default().fg(Color::DarkGray),
                    )));
                } else {
                    for entry in web_entries.iter().take(12) {
                        let mut spans = vec![
                            Span::raw("  "),
                            Span::styled(
                                format!("[{}]", entry.status),
                                Style::default()
                                    .fg(status_color(entry.status))
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(" "),
                            Span::styled(
                                format!("[{}] ", entry.kind_label(tr)),
                                Style::default().fg(Color::DarkGray),
                            ),
                            Span::styled(
                                entry.url.clone(),
                                Style::default().fg(if (200..300).contains(&entry.status) {
                                    Color::White
                                } else {
                                    Color::Gray
                                }),
                            ),
                        ];
                        if let Some(loc) = &entry.location {
                            spans.push(Span::styled(
                                format!(" → {loc}"),
                                Style::default().fg(Color::Yellow),
                            ));
                        }
                        if let Some(info) = &entry.security_info
                            && let Some(tech) = info.technologies.first()
                        {
                            spans.push(Span::styled(
                                format!("  ({tech})"),
                                Style::default().fg(Color::Cyan),
                            ));
                        }
                        lines.push(Line::from(spans));
                    }
                    if web_entries.len() > 12 {
                        lines.push(Line::from(Span::styled(
                            if tr {
                                format!(
                                    "  ... {} yol daha — tümünü görmek için [HTTP & Dizin] sekmesine geçin.",
                                    web_entries.len() - 12
                                )
                            } else {
                                format!(
                                    "  ... {} more — switch to [HTTP & Dirs] tab to view all.",
                                    web_entries.len() - 12
                                )
                            },
                            Style::default().fg(Color::DarkGray),
                        )));
                    }
                }
                if let Some(note) =
                    display::format_filtered_web_note(filtered_404_count, soft404_count, self.lang)
                {
                    lines.push(Line::from(Span::styled(
                        format!("  ({note})"),
                        Style::default().fg(Color::DarkGray),
                    )));
                }
                lines.push(Line::from(""));

                // CVE summary
                lines.push(Line::from(Span::styled(
                    if tr {
                        "CVE Adayları Özeti"
                    } else {
                        "CVE Candidates Summary"
                    },
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )));
                if rep.findings.is_empty() {
                    lines.push(Line::from(Span::styled(
                        if tr {
                            "  ● Eşleşen CVE adayı yok."
                        } else {
                            "  ● No matching CVE candidates."
                        },
                        Style::default().fg(Color::Green),
                    )));
                } else {
                    for f in rep.findings.iter().take(6) {
                        lines.push(render_cve_compact_line(f, self.lang));
                    }
                    if rep.findings.len() > 6 {
                        lines.push(Line::from(Span::styled(
                            if tr {
                                format!(
                                    "  ... {} aday daha — [CVE Adayları] sekmesine geçin.",
                                    rep.findings.len() - 6
                                )
                            } else {
                                format!(
                                    "  ... {} more — switch to [CVE Candidates] tab.",
                                    rep.findings.len() - 6
                                )
                            },
                            Style::default().fg(Color::DarkGray),
                        )));
                    }
                }
            }
            1 => {
                if port_services.is_empty() {
                    lines.push(Line::from(Span::styled(
                        if tr {
                            "Port veya servis gözlemi yok."
                        } else {
                            "No port or service observations."
                        },
                        Style::default().fg(Color::DarkGray),
                    )));
                } else {
                    lines.push(Line::from(Span::styled(
                        if tr {
                            format!("{} benzersiz açık TCP portu:", port_services.len())
                        } else {
                            format!("{} unique open TCP port(s):", port_services.len())
                        },
                        Style::default()
                            .fg(Color::Green)
                            .add_modifier(Modifier::BOLD),
                    )));
                    lines.push(Line::from(""));
                    for ps in &port_services {
                        lines.push(render_port_service_line(ps, tr, true));
                        for cpe in &ps.cpes {
                            lines.push(Line::from(Span::styled(
                                format!("      CPE: {cpe}"),
                                Style::default().fg(Color::DarkGray),
                            )));
                        }
                        for s in &ps.scripts {
                            lines.push(Line::from(vec![
                                Span::styled(
                                    format!("      [script:{}] ", s.id),
                                    Style::default()
                                        .fg(Color::Yellow)
                                        .add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(s.output.clone(), Style::default().fg(Color::Gray)),
                            ]));
                        }
                    }
                }
            }
            2 => {
                lines.push(Line::from(Span::styled(
                    if tr {
                        "Erişilebilir Yollar ve Dizinler"
                    } else {
                        "Accessible Paths & Directories"
                    },
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )));
                if web_entries.is_empty() {
                    lines.push(Line::from(Span::styled(
                        if tr {
                            "  Erişilebilir HTTP yolu veya dizin bulunmadı."
                        } else {
                            "  No accessible HTTP paths or directories found."
                        },
                        Style::default().fg(Color::DarkGray),
                    )));
                } else {
                    for entry in &web_entries {
                        let mut spans = vec![
                            Span::raw("  "),
                            Span::styled(
                                format!("[{}]", entry.status),
                                Style::default()
                                    .fg(status_color(entry.status))
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(" "),
                            Span::styled(
                                format!("{:<7}", entry.kind_label(tr)),
                                Style::default().fg(if entry.is_dir {
                                    Color::Cyan
                                } else {
                                    Color::Gray
                                }),
                            ),
                            Span::raw(" "),
                            Span::styled(
                                entry.url.clone(),
                                Style::default().fg(if (200..300).contains(&entry.status) {
                                    Color::White
                                } else {
                                    Color::Gray
                                }),
                            ),
                        ];
                        if let Some(loc) = &entry.location {
                            spans.push(Span::styled(
                                format!(" → {loc}"),
                                Style::default().fg(Color::Yellow),
                            ));
                        }
                        if !entry.classification.is_empty()
                            && entry.classification != "unclassified"
                        {
                            spans.push(Span::styled(
                                format!(
                                    "  ({})",
                                    display::classification_label(&entry.classification, self.lang)
                                ),
                                Style::default().fg(Color::DarkGray),
                            ));
                        }
                        lines.push(Line::from(spans));
                    }
                }

                // Security headers / tech / cookies deduplicated per origin
                let mut seen_origins = std::collections::BTreeSet::new();
                let mut sec_lines: Vec<Line<'static>> = Vec::new();
                for entry in &web_entries {
                    let Some(info) = &entry.security_info else {
                        continue;
                    };
                    let origin = origin_of(&entry.url);
                    if !seen_origins.insert(origin.clone()) {
                        continue;
                    }
                    sec_lines.push(Line::from(Span::styled(
                        format!("  {origin}"),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    )));
                    if !info.technologies.is_empty() {
                        sec_lines.push(Line::from(vec![
                            Span::styled(
                                format!("    {}: ", if tr { "Teknoloji" } else { "Tech" }),
                                Style::default().fg(Color::Cyan),
                            ),
                            Span::raw(info.technologies.join(", ")),
                        ]));
                    }
                    if !info.present_headers.is_empty() {
                        sec_lines.push(Line::from(vec![
                            Span::styled(
                                format!("    {}: ", if tr { "Mevcut" } else { "Present" }),
                                Style::default().fg(Color::Green),
                            ),
                            Span::raw(info.present_headers.join(", ")),
                        ]));
                    }
                    if !info.missing_headers.is_empty() {
                        sec_lines.push(Line::from(vec![
                            Span::styled(
                                format!(
                                    "    {}: ",
                                    if tr {
                                        "Eksik başlık"
                                    } else {
                                        "Missing headers"
                                    }
                                ),
                                Style::default().fg(Color::Yellow),
                            ),
                            Span::raw(info.missing_headers.join(", ")),
                        ]));
                    }
                    for c in &info.cookie_issues {
                        sec_lines.push(Line::from(vec![
                            Span::styled(
                                format!("    {}: ", if tr { "Çerez" } else { "Cookie" }),
                                Style::default().fg(Color::LightRed),
                            ),
                            Span::raw(c.clone()),
                        ]));
                    }
                }
                if !sec_lines.is_empty() {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        if tr {
                            "Güvenlik Başlıkları, Teknoloji ve Çerezler"
                        } else {
                            "Security Headers, Technologies & Cookies"
                        },
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )));
                    lines.extend(sec_lines);
                }
                if let Some(note) =
                    display::format_filtered_web_note(filtered_404_count, soft404_count, self.lang)
                {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        note,
                        Style::default().fg(Color::DarkGray),
                    )));
                }
            }
            3 => {
                if rep.findings.is_empty() {
                    lines.push(Line::from(Span::styled(
                        if tr {
                            "● Doğrulanmış (probed) servis sürümü/CPE üzerinden eşleşen CVE adayı bulunmadı."
                        } else {
                            "● No CVE candidates matched probed service versions/CPEs."
                        },
                        Style::default().fg(Color::Green),
                    )));
                    lines.push(Line::from(Span::styled(
                        if tr {
                            "Not: Port tablosu tahminleri (table) CVE eşleştirmesinde kullanılmaz."
                        } else {
                            "Note: Port-table guesses (table) are excluded from CVE matching."
                        },
                        Style::default().fg(Color::DarkGray),
                    )));
                } else {
                    for f in &rep.findings {
                        lines.push(render_cve_compact_line(f, self.lang));
                        let summary = if tr { &f.summary_tr } else { &f.summary_en };
                        lines.push(Line::from(Span::styled(
                            format!("    {summary}"),
                            Style::default().fg(Color::Gray),
                        )));
                        if let Some(note) = &f.backport_note {
                            let c = if f.status == FindingStatus::NotAffected {
                                Color::Green
                            } else {
                                Color::Yellow
                            };
                            lines.push(Line::from(Span::styled(
                                format!("    * {note}"),
                                Style::default().fg(c),
                            )));
                        } else if f.backport_possible {
                            lines.push(Line::from(Span::styled(
                                if tr {
                                    "    ! Dağıtım backport yaması olabilir; doğrulama gerekir."
                                } else {
                                    "    ! Distro backport patch may apply; verification required."
                                },
                                Style::default().fg(Color::Yellow),
                            )));
                        }
                        if let Some(r) = &f.reference {
                            lines.push(Line::from(Span::styled(
                                format!("    Ref: {r}"),
                                Style::default().fg(Color::DarkGray),
                            )));
                        }
                        lines.push(Line::from(""));
                    }
                }
            }
            _ => {
                lines.push(Line::from(Span::styled(
                    if tr { "Görevler" } else { "Tasks" },
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )));
                for t in &rep.tasks {
                    let color = match t.status {
                        TaskStatus::Succeeded => Color::Green,
                        TaskStatus::Failed | TaskStatus::Interrupted => Color::Red,
                        TaskStatus::Skipped | TaskStatus::Cancelled => Color::Yellow,
                        TaskStatus::Running | TaskStatus::Pending => Color::Cyan,
                    };
                    lines.push(Line::from(vec![
                        Span::styled(
                            format!("  [{}] ", display::task_status_label(&t.status, self.lang)),
                            Style::default().fg(color).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(format!("{} ", t.module), Style::default().fg(Color::White)),
                        Span::styled(
                            format!("({})", t.target),
                            Style::default().fg(Color::DarkGray),
                        ),
                    ]));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: {}",
                        if tr {
                            "Kanıt Dosyaları"
                        } else {
                            "Evidence Files"
                        },
                        rep.evidence.len()
                    ),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )));
                for e in &rep.evidence {
                    let hash = e
                        .sha256
                        .as_deref()
                        .map(|h| &h[..h.len().min(16)])
                        .unwrap_or("-");
                    lines.push(Line::from(vec![
                        Span::raw(format!("  {} ", e.path.display())),
                        Span::styled(
                            format!("[sha256:{hash}...]"),
                            Style::default().fg(Color::DarkGray),
                        ),
                    ]));
                }
            }
        }
        lines
    }

    fn draw_cve(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        let left = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(6),
                Constraint::Length(7),
            ])
            .split(cols[0]);

        let cursor = if self.cve_view.editing { "▌" } else { "" };
        let q_text = if self.cve_view.query.is_empty() && !self.cve_view.editing {
            if tr {
                "Ara: ürün [sürüm], CPE veya CVE-ID ('/' veya Enter)"
            } else {
                "Search: product [ver], CPE or CVE-ID ('/' or Enter)"
            }
            .to_owned()
        } else {
            format!("{}{cursor}", self.cve_view.query)
        };
        let search_box = Paragraph::new(q_text).block(
            Block::default()
                .borders(Borders::ALL)
                .title(if tr { " CVE Sorgu " } else { " CVE Query " })
                .border_style(if self.cve_view.editing {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::Cyan)
                }),
        );
        frame.render_widget(search_box, left[0]);

        let items: Vec<ListItem> = self
            .cve_view
            .results
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let sev = display::severity_label(f.severity, self.lang);
                let kev = if f.kev { " [KEV]" } else { "" };
                let epss = f
                    .epss
                    .map(|e| format!(" {:.1}%", e * 100.0))
                    .unwrap_or_default();
                let selected = i == self.cve_view.selected;
                let line = if selected {
                    Line::from(Span::styled(
                        format!("[{sev}] {}{kev}{epss}", f.id),
                        Style::default()
                            .fg(Color::Black)
                            .bg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ))
                } else {
                    let mut spans = vec![
                        Span::styled(
                            format!("[{sev}]"),
                            Style::default()
                                .fg(severity_color(f.severity))
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw(format!(" {}", f.id)),
                    ];
                    if f.kev {
                        spans.push(Span::styled(
                            " [KEV]",
                            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                        ));
                    }
                    if !epss.is_empty() {
                        spans.push(Span::styled(epss, Style::default().fg(Color::Yellow)));
                    }
                    Line::from(spans)
                };
                ListItem::new(line)
            })
            .collect();
        let results_list =
            List::new(items).block(Block::default().borders(Borders::ALL).title(format!(
                " {} ({}) ",
                if tr { "Sonuçlar" } else { "Results" },
                self.cve_view.results.len()
            )));
        frame.render_widget(results_list, left[1]);

        let log_lines: Vec<Line> = if self.cve_view.logs.is_empty() {
            vec![Line::from(Span::styled(
                if tr {
                    "[u] NVD+KEV+EPSS+Debian Güncelle   [x] Yerel DB Sil"
                } else {
                    "[u] Update NVD+KEV+EPSS+Debian     [x] Purge Local DB"
                },
                Style::default().fg(Color::DarkGray),
            ))]
        } else {
            let start = self.cve_view.logs.len().saturating_sub(5);
            self.cve_view.logs[start..]
                .iter()
                .map(|s| {
                    let color = if s.starts_with("[ ok ]") {
                        Color::Green
                    } else if s.starts_with("[down]") || s.starts_with("[idx ]") {
                        Color::Yellow
                    } else if s.starts_with("[err ]") {
                        Color::Red
                    } else {
                        Color::DarkGray
                    };
                    Line::from(Span::styled(s.as_str(), Style::default().fg(color)))
                })
                .collect()
        };
        let log_box = Paragraph::new(log_lines)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Güncelleme Günlüğü "
            } else {
                " Update Log "
            }))
            .wrap(Wrap { trim: false });
        frame.render_widget(log_box, left[2]);

        let right = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(8), Constraint::Min(6)])
            .split(cols[1]);

        let st = &self.cve_status;
        let db_mb = (st.nvd_db_size_bytes as f64) / (1024.0 * 1024.0);
        let stats_text = if tr {
            format!(
                "Gömülü  : {} kayıt\nNVD DB  : {} CVE ({db_mb:.1} MiB)\nKEV     : {} kayıt\nEPSS    : {} skor\nDebian  : {} kayıt\nToplam  : {} benzersiz CVE",
                st.bundled_entries,
                st.nvd_cve_count,
                st.kev_entries,
                st.epss_count,
                st.debian_fix_count,
                st.effective_entries
            )
        } else {
            format!(
                "Bundled : {} entries\nNVD DB  : {} CVEs ({db_mb:.1} MiB)\nKEV     : {} entries\nEPSS    : {} scores\nDebian  : {} entries\nTotal   : {} unique CVEs",
                st.bundled_entries,
                st.nvd_cve_count,
                st.kev_entries,
                st.epss_count,
                st.debian_fix_count,
                st.effective_entries
            )
        };
        let stats_box =
            Paragraph::new(stats_text).block(Block::default().borders(Borders::ALL).title(if tr {
                " Veritabanı Durumu "
            } else {
                " Database Status "
            }));
        frame.render_widget(stats_box, right[0]);

        let detail_lines: Vec<Line<'static>> =
            if let Some(f) = self.cve_view.results.get(self.cve_view.selected) {
                let mut dl = vec![
                    Line::from(vec![
                        Span::styled(
                            f.id.clone(),
                            Style::default()
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::raw("  "),
                        Span::styled(
                            format!("[{}]", display::severity_label(f.severity, self.lang)),
                            Style::default()
                                .fg(severity_color(f.severity))
                                .add_modifier(Modifier::BOLD),
                        ),
                        if f.kev {
                            Span::styled(
                                " [KEV]",
                                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                            )
                        } else {
                            Span::raw("")
                        },
                    ]),
                    Line::from(vec![
                        Span::styled("CVSS: ", Style::default().fg(Color::DarkGray)),
                        Span::raw(
                            f.cvss
                                .map(|c| format!("{c:.1}"))
                                .unwrap_or_else(|| "-".into()),
                        ),
                        Span::raw("   "),
                        Span::styled("EPSS: ", Style::default().fg(Color::DarkGray)),
                        Span::styled(
                            f.epss
                                .map(|e| format!("{:.1}%", e * 100.0))
                                .unwrap_or_else(|| "-".into()),
                            Style::default().fg(Color::Yellow),
                        ),
                        Span::raw("   "),
                        Span::styled(
                            format!("{}: ", if tr { "Durum" } else { "Status" }),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::styled(
                            display::finding_status_label(f.status, self.lang),
                            Style::default().fg(if f.status == FindingStatus::NotAffected {
                                Color::Green
                            } else {
                                Color::Cyan
                            }),
                        ),
                    ]),
                    Line::from(""),
                    Line::from(if tr {
                        f.summary_tr.clone()
                    } else {
                        f.summary_en.clone()
                    }),
                ];
                if let Some(bn) = &f.backport_note {
                    dl.push(Line::from(""));
                    dl.push(Line::from(Span::styled(
                        format!("* {bn}"),
                        Style::default().fg(if f.status == FindingStatus::NotAffected {
                            Color::Green
                        } else {
                            Color::Yellow
                        }),
                    )));
                }
                if let Some(r) = &f.reference {
                    dl.push(Line::from(""));
                    dl.push(Line::from(Span::styled(
                        format!("Ref: {r}"),
                        Style::default().fg(Color::Cyan),
                    )));
                }
                dl
            } else if let Some(msg) = &self.cve_view.status_msg {
                vec![Line::from(msg.clone())]
            } else {
                vec![Line::from(Span::styled(
                    if tr {
                        "Arama yaparak bir CVE seçin."
                    } else {
                        "Search to inspect a CVE record."
                    },
                    Style::default().fg(Color::DarkGray),
                ))]
            };
        let detail_box = Paragraph::new(detail_lines)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " CVE Detayı "
            } else {
                " CVE Detail "
            }))
            .wrap(Wrap { trim: false });
        frame.render_widget(detail_box, right[1]);
    }

    fn draw_diff_modal(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let popup = centered_rect(78, 70, area);
        frame.render_widget(Clear, popup);
        let lines: Vec<Line<'static>> = match &self.history.diff_result {
            Some(d) => {
                let mut dl = vec![Line::from(Span::styled(
                    format!("{}  →  {}", d.old_scan_id, d.new_scan_id),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ))];
                dl.push(Line::from(""));
                if !d.has_changes {
                    dl.push(Line::from(Span::styled(
                        if tr {
                            "● İki tarama arasında fark bulunamadı."
                        } else {
                            "● No differences found between the two scans."
                        },
                        Style::default().fg(Color::Green),
                    )));
                } else {
                    if !d.added_ports.is_empty() || !d.removed_ports.is_empty() {
                        dl.push(Line::from(Span::styled(
                            if tr { "TCP Portları:" } else { "TCP Ports:" },
                            Style::default().add_modifier(Modifier::BOLD),
                        )));
                        for p in &d.added_ports {
                            dl.push(Line::from(Span::styled(
                                format!("  + {p}"),
                                Style::default().fg(Color::Green),
                            )));
                        }
                        for p in &d.removed_ports {
                            dl.push(Line::from(Span::styled(
                                format!("  - {p}"),
                                Style::default().fg(Color::Red),
                            )));
                        }
                        dl.push(Line::from(""));
                    }
                    if !d.added_services.is_empty()
                        || !d.removed_services.is_empty()
                        || !d.changed_services.is_empty()
                    {
                        dl.push(Line::from(Span::styled(
                            if tr { "Servisler:" } else { "Services:" },
                            Style::default().add_modifier(Modifier::BOLD),
                        )));
                        for s in &d.added_services {
                            dl.push(Line::from(Span::styled(
                                format!("  + {} -> {} [{}]", s.target, s.service, s.method),
                                Style::default().fg(Color::Green),
                            )));
                        }
                        for c in &d.changed_services {
                            dl.push(Line::from(Span::styled(
                                format!(
                                    "  ~ {} : {} => {}",
                                    c.target, c.old_service, c.new_service
                                ),
                                Style::default().fg(Color::Yellow),
                            )));
                        }
                        for s in &d.removed_services {
                            dl.push(Line::from(Span::styled(
                                format!("  - {} -> {} [{}]", s.target, s.service, s.method),
                                Style::default().fg(Color::Red),
                            )));
                        }
                        dl.push(Line::from(""));
                    }
                    if !d.added_directories.is_empty() || !d.removed_directories.is_empty() {
                        dl.push(Line::from(Span::styled(
                            if tr {
                                "Dizin Adayları:"
                            } else {
                                "Directories:"
                            },
                            Style::default().add_modifier(Modifier::BOLD),
                        )));
                        for u in &d.added_directories {
                            dl.push(Line::from(Span::styled(
                                format!("  + {u}"),
                                Style::default().fg(Color::Green),
                            )));
                        }
                        for u in &d.removed_directories {
                            dl.push(Line::from(Span::styled(
                                format!("  - {u}"),
                                Style::default().fg(Color::Red),
                            )));
                        }
                        dl.push(Line::from(""));
                    }
                    if !d.added_findings.is_empty() || !d.removed_findings.is_empty() {
                        dl.push(Line::from(Span::styled(
                            if tr {
                                "CVE Adayları:"
                            } else {
                                "CVE Candidates:"
                            },
                            Style::default().add_modifier(Modifier::BOLD),
                        )));
                        for f in &d.added_findings {
                            dl.push(Line::from(Span::styled(
                                format!("  + {} ({}) @ {}", f.id, f.severity, f.target),
                                Style::default().fg(Color::LightRed),
                            )));
                        }
                        for f in &d.removed_findings {
                            dl.push(Line::from(Span::styled(
                                format!("  - {} ({}) @ {}", f.id, f.severity, f.target),
                                Style::default().fg(Color::Green),
                            )));
                        }
                    }
                }
                dl
            }
            None => vec![Line::from(if tr {
                "Karşılaştırma sonucu yok."
            } else {
                "No diff result available."
            })],
        };
        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(if tr {
                        " Tarama Fark Analizi [Esc kapat] "
                    } else {
                        " Scan Diff [Esc close] "
                    })
                    .border_style(Style::default().fg(Color::Cyan)),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }

    fn draw_cve_confirm_modal(&self, frame: &mut Frame, area: Rect, purge: bool) {
        let tr = self.lang.is_tr();
        let popup = centered_rect(64, 34, area);
        frame.render_widget(Clear, popup);
        let body = if purge {
            if tr {
                "Yerel NVD SQLite DB (cve.sqlite3) ve tüm ek CVE dosyaları silinecek.\n\n[Enter / E] Sil     [Esc / H] İptal"
            } else {
                "Local NVD SQLite DB (cve.sqlite3) and CVE overlays will be removed.\n\n[Enter / Y] Purge   [Esc / N] Cancel"
            }
        } else if tr {
            "Son 5 yıl NVD 2.0, CISA KEV, EPSS ve Debian Security Tracker indirilecek.\n\n[Enter / E] Güncelle   [Esc / H] İptal"
        } else {
            "Last 5 years of NVD 2.0, CISA KEV, EPSS and Debian Security Tracker will be synced.\n\n[Enter / Y] Update     [Esc / N] Cancel"
        };
        let p = Paragraph::new(body)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(if purge {
                        if tr { " CVE DB Sil " } else { " Purge CVE DB " }
                    } else if tr {
                        " CVE DB Güncelle "
                    } else {
                        " Update CVE DB "
                    })
                    .border_style(Style::default().fg(Color::Yellow)),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }

    fn draw_delete_scan_modal(&self, frame: &mut Frame, area: Rect, scan_id: &str) {
        let tr = self.lang.is_tr();
        let popup = centered_rect(64, 34, area);
        frame.render_widget(Clear, popup);
        let body = if tr {
            format!(
                "{scan_id} taraması veritabanından ve kanıt klasöründen kalıcı olarak silinecek.\n\n[Enter / E] Sil     [Esc / H] İptal"
            )
        } else {
            format!(
                "Scan {scan_id} and its evidence directory will be permanently deleted.\n\n[Enter / Y] Delete  [Esc / N] Cancel"
            )
        };
        let p = Paragraph::new(body)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(if tr {
                        " Taramayı Sil "
                    } else {
                        " Delete Scan "
                    })
                    .border_style(Style::default().fg(Color::Red)),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let text = if tr {
            " [1-5/Tab] Sekme  [r] Yenile  [l] TR/EN  [?] Yardım  [q] Çıkış"
        } else {
            " [1-5/Tab] Tabs  [r] Refresh  [l] TR/EN  [?] Help  [q] Quit"
        };
        let footer = Paragraph::new(text).style(Style::default().fg(Color::DarkGray));
        frame.render_widget(footer, area);
    }

    fn draw_help_modal(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let popup = centered_rect(64, 58, area);
        frame.render_widget(Clear, popup);
        let text = if tr {
            "\
Klavye Kısayolları
------------------
1..5 / Tab    : Sekmeler arası geçiş
r             : Sistem kontrolünü / geçmişi yenile
l             : Dil değiştir (Türkçe / İngilizce)
↑ / ↓ (j / k) : Liste / form alanında gezin
← / → ([ / ]) : Seçenek değiştir / geçmiş alt sekmesi
Enter         : Metin alanı düzenle / rapor aç
s             : Geçerli form için tarama onayı aç
p / w         : Kayıtlı şablon yükle / kaydet (Yeni Tarama)
c             : Çalışan taramayı iptal et
e / h / m     : Seçili raporu JSON / HTML / Markdown aktar
n             : Seçili taramayı Yeni Tarama formuna yükle
b / d         : Fark bazı seç / iki taramayı karşılaştır
x / Delete    : Seçili taramayı sil (3: Geçmiş)
/ , u , x     : CVE ara / güncelle / temizle (5: CVE)
? / Esc       : Bu yardım penceresini aç/kapat
q / Ctrl+C    : Çıkış (tarama varsa önce iptal ister)"
        } else {
            "\
Keyboard Shortcuts
------------------
1..5 / Tab    : Switch tabs
r             : Refresh system check / history
l             : Toggle language (Turkish / English)
↑ / ↓ (j / k) : Move through list / form fields
← / → ([ / ]) : Toggle option / history sub-tab
Enter         : Edit text field / open report
s             : Open scan confirmation modal
p / w         : Cycle preset / save preset (New Scan)
c             : Cancel running scan
e / h / m     : Export selected report as JSON / HTML / MD
n             : Load selected scan into New Scan form
b / d         : Set diff baseline / compare two scans
x / Delete    : Delete selected scan (3: History)
/ , u , x     : CVE search / update / purge (5: CVE)
? / Esc       : Toggle this help modal
q / Ctrl+C    : Quit (cancels active scan first)"
        };
        let p = Paragraph::new(text)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(if tr { " Yardım " } else { " Help " })
                    .border_style(Style::default().fg(Color::Cyan)),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }

    fn draw_confirm_modal(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let popup = centered_rect(70, 52, area);
        frame.render_widget(Clear, popup);
        let lines: Vec<Line<'static>> = match self.form.validate(&self.data_dir, self.lang) {
            Ok((scope, options)) => {
                let mut ml = vec![
                    Line::from(Span::styled(
                        if tr {
                            "MERGEN Tarama Onay Özeti"
                        } else {
                            "MERGEN Scan Confirmation"
                        },
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from(vec![
                        Span::styled(
                            format!("{:<18}: ", if tr { "Hedefler" } else { "Targets" }),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::styled(
                            format_scope_targets(&scope),
                            Style::default()
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD),
                        ),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            format!("{:<18}: ", if tr { "Profil" } else { "Profile" }),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::raw(format!("{:?}", options.profile)),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            format!("{:<18}: ", if tr { "Süre Bütçesi" } else { "Timeout" }),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::raw(format!("{} sn", options.timeout.as_secs().min(1800))),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            format!("{:<18}: ", if tr { "HTTP Hızı" } else { "HTTP Rate" }),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::raw(format!("{}/sn", options.http_rate)),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            format!("{:<18}: ", "TLS"),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::styled(
                            if options.insecure_tls {
                                if tr {
                                    "KAPALI (--insecure-tls)"
                                } else {
                                    "OFF (--insecure-tls)"
                                }
                            } else if tr {
                                "AÇIK"
                            } else {
                                "ON"
                            },
                            Style::default().fg(if options.insecure_tls {
                                Color::Yellow
                            } else {
                                Color::Green
                            }),
                        ),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            format!(
                                "{:<18}: ",
                                if tr {
                                    "Pasif Betikler"
                                } else {
                                    "Passive Scripts"
                                }
                            ),
                            Style::default().fg(Color::DarkGray),
                        ),
                        Span::raw(if options.passive_scripts {
                            if tr { "AÇIK" } else { "ON" }
                        } else if tr {
                            "KAPALI"
                        } else {
                            "OFF"
                        }),
                    ]),
                    Line::from(""),
                    Line::from(Span::styled(
                        if tr {
                            "Kapsam dışı yönlendirme/proxy kapalıdır. Taramada internete CVE sorgusu atılmaz."
                        } else {
                            "Redirects/proxies are disabled. No external CVE lookups occur during scans."
                        },
                        Style::default().fg(Color::DarkGray),
                    )),
                ];
                ml.push(Line::from(""));
                ml.push(Line::from(Span::styled(
                    if tr {
                        "[Enter / E] Taramayı Başlat     [Esc / H] İptal"
                    } else {
                        "[Enter / Y] Start Scan          [Esc / N] Cancel"
                    },
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )));
                ml
            }
            Err(err) => vec![Line::from(Span::styled(
                err,
                Style::default().fg(Color::Red),
            ))],
        };
        let p = Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(if tr {
                        " Tarama Onayı "
                    } else {
                        " Scan Confirmation "
                    })
                    .border_style(Style::default().fg(Color::Yellow)),
            )
            .wrap(Wrap { trim: false });
        frame.render_widget(p, popup);
    }
}

struct PortServiceSummary {
    address: std::net::Ipv4Addr,
    port: u16,
    name: Option<String>,
    method: Option<ServiceMethod>,
    tls: bool,
    product: Option<String>,
    version: Option<String>,
    cpes: Vec<String>,
    scripts: Vec<ScriptOutput>,
}

struct WebEntry {
    url: String,
    status: u16,
    location: Option<String>,
    classification: String,
    security_info: Option<HttpSecurityInfo>,
    is_dir: bool,
}

impl WebEntry {
    fn kind_label(&self, tr: bool) -> &'static str {
        if self.is_dir {
            if tr { "DİZİN" } else { "DIR" }
        } else {
            "HTTP"
        }
    }
}

fn status_color(status: u16) -> Color {
    match status {
        200..=299 => Color::Green,
        300..=399 => Color::Yellow,
        401 | 403 => Color::Magenta,
        400..=499 => Color::DarkGray,
        _ => Color::Red,
    }
}

fn severity_color(sev: Severity) -> Color {
    match sev {
        Severity::Critical => Color::Red,
        Severity::High => Color::LightRed,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Cyan,
        Severity::Info => Color::Gray,
    }
}

fn format_scope_targets(scope: &Scope) -> String {
    let mut parts: Vec<String> = scope.network.iter().map(|ip| ip.to_string()).collect();
    for w in &scope.web {
        match w {
            WebTarget::Url(u) | WebTarget::Hostname(u) => parts.push(u.clone()),
        }
    }
    if parts.is_empty() {
        "-".into()
    } else if parts.len() <= 3 {
        parts.join(", ")
    } else {
        format!("{}, ... (+{})", parts[..2].join(", "), parts.len() - 2)
    }
}

fn origin_of(url: &str) -> String {
    url::Url::parse(url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| url.to_owned())
}

fn unique_port_services(rep: &Report) -> Vec<PortServiceSummary> {
    let mut map: std::collections::BTreeMap<(std::net::Ipv4Addr, u16), PortServiceSummary> =
        std::collections::BTreeMap::new();
    for obs in &rep.observations {
        match obs {
            Observation::OpenTcpPort { address, port, .. } => {
                map.entry((*address, port.get()))
                    .or_insert_with(|| PortServiceSummary {
                        address: *address,
                        port: port.get(),
                        name: None,
                        method: None,
                        tls: false,
                        product: None,
                        version: None,
                        cpes: Vec::new(),
                        scripts: Vec::new(),
                    });
            }
            Observation::Service {
                address,
                port,
                name,
                method,
                tls,
                product,
                version,
                cpes,
                scripts,
                ..
            } => {
                let entry =
                    map.entry((*address, port.get()))
                        .or_insert_with(|| PortServiceSummary {
                            address: *address,
                            port: port.get(),
                            name: None,
                            method: None,
                            tls: false,
                            product: None,
                            version: None,
                            cpes: Vec::new(),
                            scripts: Vec::new(),
                        });
                let replace = !matches!(entry.method, Some(ServiceMethod::Probed))
                    || matches!(method, ServiceMethod::Probed);
                if replace {
                    entry.name = Some(name.clone());
                    entry.method = Some(match method {
                        ServiceMethod::Probed => ServiceMethod::Probed,
                        ServiceMethod::Table => ServiceMethod::Table,
                    });
                    entry.tls = *tls;
                    entry.product = product.clone();
                    entry.version = version.clone();
                    entry.cpes = cpes.clone();
                    entry.scripts = scripts.clone();
                }
            }
            _ => {}
        }
    }
    map.into_values().collect()
}

fn accessible_web_entries(rep: &Report) -> (Vec<WebEntry>, usize, usize) {
    let soft404_matched_urls: std::collections::BTreeSet<&str> = rep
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
    let mut soft404_probe_count = 0usize;
    let mut filtered_404_urls: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    let mut by_url: std::collections::BTreeMap<String, WebEntry> =
        std::collections::BTreeMap::new();
    for obs in &rep.observations {
        match obs {
            Observation::HttpResponse {
                url,
                status,
                location,
                classification,
                security_info,
                ..
            } => {
                if display::is_soft404_probe_url(url) {
                    soft404_probe_count += 1;
                    continue;
                }
                if !display::is_accessible_http(*status, classification) {
                    filtered_404_urls.insert(url.clone());
                    continue;
                }
                let entry = by_url.entry(url.clone()).or_insert_with(|| WebEntry {
                    url: url.clone(),
                    status: *status,
                    location: location.clone(),
                    classification: classification.clone(),
                    security_info: security_info.clone(),
                    is_dir: false,
                });
                entry.status = *status;
                if location.is_some() {
                    entry.location = location.clone();
                }
                if !classification.is_empty() {
                    entry.classification = classification.clone();
                }
                if security_info.is_some() {
                    entry.security_info = security_info.clone();
                }
            }
            Observation::DirectoryCandidate { url, status, .. } => {
                if display::is_soft404_probe_url(url) {
                    soft404_probe_count += 1;
                    continue;
                }
                if *status == 404 || soft404_matched_urls.contains(url.as_str()) {
                    filtered_404_urls.insert(url.clone());
                    continue;
                }
                let non_root = display::is_non_root_url(url);
                let entry = by_url.entry(url.clone()).or_insert_with(|| WebEntry {
                    url: url.clone(),
                    status: *status,
                    location: None,
                    classification: String::new(),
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
    let mut entries: Vec<WebEntry> = by_url.into_values().collect();
    entries.sort_by_key(|e| {
        let rank = match e.status {
            200..=299 => 0,
            300..=399 => 1,
            401 | 403 => 2,
            400..=499 => 3,
            _ => 4,
        };
        (rank, e.url.clone())
    });
    (entries, filtered_404_urls.len(), soft404_probe_count)
}

fn render_port_service_line(ps: &PortServiceSummary, tr: bool, verbose: bool) -> Line<'static> {
    let mut spans = vec![
        Span::raw("  "),
        Span::styled(
            if tr { "● AÇIK" } else { "● OPEN" },
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            format!("{}:{}", ps.address, ps.port),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some(name) = &ps.name {
        spans.push(Span::raw(" → "));
        spans.push(Span::styled(
            name.clone(),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
        let detail = match (ps.product.as_deref(), ps.version.as_deref()) {
            (Some(p), Some(v)) => format!(" ({p} {v})"),
            (Some(p), None) => format!(" ({p})"),
            (None, Some(v)) => format!(" ({v})"),
            (None, None) => String::new(),
        };
        if !detail.is_empty() {
            spans.push(Span::styled(detail, Style::default().fg(Color::Gray)));
        }
        if ps.tls {
            spans.push(Span::styled(
                " [TLS]",
                Style::default()
                    .fg(Color::Magenta)
                    .add_modifier(Modifier::BOLD),
            ));
        }
        if let Some(method) = &ps.method {
            let (label, color) = match (method, tr, verbose) {
                (ServiceMethod::Probed, true, true) => (" [aktif prob (probed)]", Color::Green),
                (ServiceMethod::Probed, false, true) => (" [probed]", Color::Green),
                (ServiceMethod::Probed, _, false) => (" [probed]", Color::Green),
                (ServiceMethod::Table, true, true) => (" [tablo tahmini (table)]", Color::DarkGray),
                (ServiceMethod::Table, _, _) => (" [table]", Color::DarkGray),
            };
            spans.push(Span::styled(label, Style::default().fg(color)));
        }
    }
    Line::from(spans)
}

fn render_cve_compact_line(f: &Finding, lang: Lang) -> Line<'static> {
    let patched = f.status == FindingStatus::NotAffected;
    let sev_text = if patched {
        if lang.is_tr() {
            "[YAMALI]".to_owned()
        } else {
            "[PATCHED]".to_owned()
        }
    } else {
        format!("[{}]", display::severity_label(f.severity, lang))
    };
    let sev_col = if patched {
        Color::Green
    } else {
        severity_color(f.severity)
    };
    let mut spans = vec![
        Span::raw("  "),
        Span::styled(
            sev_text,
            Style::default().fg(sev_col).add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            f.id.clone(),
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if f.kev {
        spans.push(Span::styled(
            " [KEV]",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ));
    }
    if let Some(cvss) = f.cvss {
        spans.push(Span::styled(
            format!(" CVSS {cvss:.1}"),
            Style::default().fg(Color::Gray),
        ));
    }
    if let Some(epss) = f.epss {
        spans.push(Span::styled(
            format!(" EPSS {:.1}%", epss * 100.0),
            Style::default().fg(Color::Yellow),
        ));
    }
    spans.push(Span::styled(
        format!("  {} ({})", f.target, f.service),
        Style::default().fg(Color::DarkGray),
    ));
    Line::from(spans)
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn load_history_list(data_dir: &Path, lang: Lang) -> Result<Vec<Scan>, String> {
    if !data_dir.exists() {
        return Ok(Vec::new());
    }
    let mut store = Store::open(data_dir).map_err(|e| {
        if lang.is_tr() {
            format!("geçmiş kilitli/açılamadı: {e}")
        } else {
            format!("history busy/unavailable: {e}")
        }
    })?;
    if let Ok(now) = OffsetDateTime::now_utc().format(&Rfc3339) {
        let _ = store.recover_interrupted(&now);
    }
    store.list().map_err(|e| e.to_string())
}

fn load_single_report(data_dir: &Path, scan_id: &str) -> Result<Option<Report>, String> {
    let store = Store::open(data_dir).map_err(|e| e.to_string())?;
    store.load(scan_id).map_err(|e| e.to_string())
}

fn refresh_history(app: &mut App) {
    if app.live.running {
        app.history.status_msg = Some(if app.lang.is_tr() {
            "tarama sürüyor".into()
        } else {
            "scan running".into()
        });
        return;
    }
    match load_history_list(&app.data_dir, app.lang) {
        Ok(scans) => {
            app.history.scans = scans;
            app.history.status_msg = None;
            if app.history.scans.is_empty() {
                app.history.selected = 0;
                app.history.loaded_report = None;
            } else {
                app.history.selected = app.history.selected.min(app.history.scans.len() - 1);
                let id = app.history.scans[app.history.selected].id.clone();
                if let Ok(rep) = load_single_report(&app.data_dir, &id) {
                    app.history.loaded_report = rep;
                }
            }
        }
        Err(err) => {
            app.history.status_msg = Some(err);
        }
    }
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
    }
}

pub fn run(data_dir: PathBuf, lang: Lang) -> Result<(), (u8, String)> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err((
            2,
            if lang.is_tr() {
                "TUI etkileşimli bir terminal (TTY) gerektirir".into()
            } else {
                "TUI requires an interactive terminal (TTY)".into()
            },
        ));
    }

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        prev_hook(info);
    }));

    let _guard = TerminalGuard::enter().map_err(|e| (1, e.to_string()))?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).map_err(|e| (1, e.to_string()))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| (1, e.to_string()))?;

    let mut app = App::new(data_dir.clone(), lang);
    refresh_history(&mut app);

    let (doc_tx, mut doc_rx) = mpsc::unbounded_channel::<Result<DoctorReport, String>>();
    let (scan_tx, mut scan_rx) = mpsc::unbounded_channel::<ScanEvent>();
    let (scan_done_tx, mut scan_done_rx) = mpsc::unbounded_channel::<Result<u8, (u8, String)>>();
    let (cve_log_tx, mut cve_log_rx) = mpsc::unbounded_channel::<String>();
    let (cve_done_tx, mut cve_done_rx) = mpsc::unbounded_channel::<Result<(), String>>();

    let spawn_doctor = |app: &mut App, tx: mpsc::UnboundedSender<Result<DoctorReport, String>>| {
        app.doctor_loading = true;
        app.doctor_error = None;
        let dir = app.data_dir.clone();
        rt.spawn(async move {
            let _ = tx.send(doctor::run(&dir).await);
        });
    };
    spawn_doctor(&mut app, doc_tx.clone());

    loop {
        while let Ok(res) = doc_rx.try_recv() {
            app.doctor_loading = false;
            match res {
                Ok(report) => {
                    app.doctor = Some(report);
                    app.doctor_error = None;
                }
                Err(err) => {
                    app.doctor_error = Some(err);
                }
            }
        }
        while let Ok(ev) = scan_rx.try_recv() {
            app.live.apply_event(ev, app.lang);
        }
        while let Ok(res) = scan_done_rx.try_recv() {
            app.live.running = false;
            app.live.cancel_tx = None;
            if let Err((code, msg)) = res {
                app.live.last_error = Some(msg.clone());
                app.live.logs.push(format!("[{code}] {msg}"));
            }
            refresh_history(&mut app);
        }
        while let Ok(msg) = cve_log_rx.try_recv() {
            app.cve_view.logs.push(msg);
        }
        while let Ok(res) = cve_done_rx.try_recv() {
            app.cve_view.updating = false;
            app.cve_status = cve::status(&app.data_dir);
            match res {
                Ok(()) => {
                    app.cve_view.logs.push(
                        if app.lang.is_tr() {
                            "[ ok ] Güncelleme tamamlandı"
                        } else {
                            "[ ok ] Update completed"
                        }
                        .into(),
                    );
                }
                Err(err) => {
                    app.cve_view.logs.push(format!("[err ] {err}"));
                }
            }
        }

        terminal
            .draw(|frame| app.draw(frame))
            .map_err(|e| (1, e.to_string()))?;

        if app.should_quit {
            break;
        }

        if event::poll(Duration::from_millis(80)).map_err(|e| (1, e.to_string()))?
            && let Event::Key(key) = event::read().map_err(|e| (1, e.to_string()))?
            && let Some(action) = app.handle_key(key)
        {
            match action {
                AppAction::RefreshDoctor => {
                    app.cve_status = cve::status(&app.data_dir);
                    if !app.doctor_loading {
                        spawn_doctor(&mut app, doc_tx.clone());
                    }
                }
                AppAction::StartScan(options) => {
                    if !app.live.running {
                        let (cancel_tx, cancel_rx) = watch::channel(false);
                        app.live = LiveState {
                            running: true,
                            started_at: Some(Instant::now()),
                            target_label: app.form.target.trim().to_owned(),
                            profile: options.profile,
                            cancel_tx: Some(cancel_tx),
                            ..LiveState::default()
                        };
                        let ev_tx = scan_tx.clone();
                        let done_tx = scan_done_tx.clone();
                        rt.spawn(async move {
                            let res = scan::execute_with_events(options, cancel_rx, ev_tx).await;
                            let _ = done_tx.send(res);
                        });
                    }
                }
                AppAction::CancelScan => {
                    if let Some(tx) = &app.live.cancel_tx {
                        let _ = tx.send(true);
                    }
                }
                AppAction::RefreshHistory => refresh_history(&mut app),
                AppAction::LoadReport(id) => {
                    if let Some(i) = app.history.scans.iter().position(|s| s.id == id) {
                        app.history.selected = i;
                    }
                    if let Ok(rep) = load_single_report(&app.data_dir, &id) {
                        app.history.loaded_report = rep;
                        app.history.status_msg = None;
                    }
                }
                AppAction::ExportJson(id, path) => {
                    match load_single_report(&app.data_dir, &id)
                        .and_then(|opt| opt.ok_or_else(|| "not found".to_owned()))
                        .and_then(|rep| export_json(&rep, &path).map_err(|e| e.to_string()))
                    {
                        Ok(()) => {
                            app.history.status_msg = Some(format!(
                                "{}: {}",
                                if app.lang.is_tr() {
                                    "kaydedildi"
                                } else {
                                    "saved"
                                },
                                path.display()
                            ));
                        }
                        Err(err) => {
                            app.history.status_msg = Some(err);
                        }
                    }
                }
                AppAction::ExportHtml(id, path) => {
                    match load_single_report(&app.data_dir, &id)
                        .and_then(|opt| opt.ok_or_else(|| "not found".to_owned()))
                        .and_then(|rep| {
                            let html = report_export::render_html(&rep, app.lang);
                            report_export::export_text_noclobber(&html, &path)
                                .map_err(|e| e.to_string())
                        }) {
                        Ok(()) => {
                            app.history.status_msg = Some(format!("HTML: {}", path.display()));
                        }
                        Err(err) => app.history.status_msg = Some(err),
                    }
                }
                AppAction::ExportMarkdown(id, path) => {
                    match load_single_report(&app.data_dir, &id)
                        .and_then(|opt| opt.ok_or_else(|| "not found".to_owned()))
                        .and_then(|rep| {
                            let md = report_export::render_markdown(&rep, app.lang);
                            report_export::export_text_noclobber(&md, &path)
                                .map_err(|e| e.to_string())
                        }) {
                        Ok(()) => {
                            app.history.status_msg = Some(format!("MD: {}", path.display()));
                        }
                        Err(err) => app.history.status_msg = Some(err),
                    }
                }
                AppAction::ComputeDiff(old_id, new_id) => {
                    if let (Ok(Some(old_r)), Ok(Some(new_r))) = (
                        load_single_report(&app.data_dir, &old_id),
                        load_single_report(&app.data_dir, &new_id),
                    ) {
                        app.history.diff_result = Some(diff::diff_reports(&old_r, &new_r));
                        app.modal = Modal::Diff;
                    }
                }
                AppAction::SavePreset(preset) => match presets::save(&app.data_dir, preset.clone())
                {
                    Ok(()) => {
                        app.presets = presets::list(&app.data_dir).unwrap_or_default();
                        app.form.preset_msg = Some(format!(
                            "{}: {}",
                            if app.lang.is_tr() {
                                "Şablon kaydedildi"
                            } else {
                                "Preset saved"
                            },
                            preset.name
                        ));
                    }
                    Err(err) => app.form.preset_msg = Some(err),
                },
                AppAction::StartCveUpdate => {
                    if !app.cve_view.updating {
                        app.cve_view.updating = true;
                        app.cve_view.logs.clear();
                        let dir = app.data_dir.clone();
                        let log_tx = cve_log_tx.clone();
                        let done_tx = cve_done_tx.clone();
                        rt.spawn_blocking(move || {
                            let opts = UpdateOptions {
                                source: UpdateSource::All,
                                since_year: None,
                                full: false,
                            };
                            let res = cve::run_update(&dir, &opts, |msg| {
                                let _ = log_tx.send(msg.to_owned());
                            })
                            .map(|_| ());
                            let _ = done_tx.send(res);
                        });
                    }
                }
                AppAction::RunCvePurge => match cve::purge(&app.data_dir) {
                    Ok(summary) => {
                        app.cve_status = cve::status(&app.data_dir);
                        app.cve_view.logs.push(format!(
                            "[ ok ] purged {} files ({} bytes)",
                            summary.removed_files.len(),
                            summary.freed_bytes
                        ));
                    }
                    Err(err) => app.cve_view.logs.push(format!("[err ] {err}")),
                },
                AppAction::DeleteScan(id) => {
                    let result = Store::open(&app.data_dir)
                        .and_then(|mut store| store.delete(&id))
                        .map_err(|e| e.to_string());
                    match result {
                        Ok(true) => {
                            if app.history.diff_baseline.as_deref() == Some(id.as_str()) {
                                app.history.diff_baseline = None;
                            }
                            refresh_history(&mut app);
                            app.history.status_msg = Some(format!(
                                "{}: {id}",
                                if app.lang.is_tr() {
                                    "silindi"
                                } else {
                                    "deleted"
                                }
                            ));
                        }
                        Ok(false) => {
                            app.history.status_msg = Some(format!(
                                "{}: {id}",
                                if app.lang.is_tr() {
                                    "bulunamadı"
                                } else {
                                    "not found"
                                }
                            ));
                        }
                        Err(err) => {
                            app.history.status_msg = Some(err);
                        }
                    }
                }
            }
        }
        app.tick = app.tick.wrapping_add(1);
    }

    Ok(())
}

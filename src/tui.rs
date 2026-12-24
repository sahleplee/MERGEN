use crate::{
    cve::{self, CatalogStatus},
    display::{self, Lang},
    doctor::{self, DoctorReport},
    model::{Observation, Profile, Report, Scan, ScanStatus, ServiceMethod},
    report::export_json,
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
const FORM_FIELDS: usize = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    NewScan,
    LiveScan,
    History,
    System,
}

impl Tab {
    pub fn index(self) -> usize {
        match self {
            Self::NewScan => 0,
            Self::LiveScan => 1,
            Self::History => 2,
            Self::System => 3,
        }
    }

    fn from_index(index: usize) -> Self {
        match index % 4 {
            0 => Self::NewScan,
            1 => Self::LiveScan,
            2 => Self::History,
            _ => Self::System,
        }
    }

    fn next(self) -> Self {
        Self::from_index(self.index() + 1)
    }

    fn prev(self) -> Self {
        Self::from_index((self.index() + 3) % 4)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Modal {
    None,
    Help,
    ConfirmScan,
}

#[derive(Clone, Debug)]
pub enum AppAction {
    RefreshDoctor,
    StartScan(ScanOptions),
    CancelScan,
    RefreshHistory,
    LoadReport(String),
    ExportJson(String, PathBuf),
}

pub struct ScanForm {
    pub target: String,
    pub profile: Profile,
    pub ports: String,
    pub wordlist: String,
    pub http_rate: u32,
    pub task_timeout: String,
    pub insecure_tls: bool,
    pub focused: usize,
    pub editing: bool,
}

impl Default for ScanForm {
    fn default() -> Self {
        Self {
            target: String::new(),
            profile: Profile::Standard,
            ports: String::new(),
            wordlist: String::new(),
            http_rate: 5,
            task_timeout: "1800".into(),
            insecure_tls: false,
            focused: 0,
            editing: false,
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
            http_rate: self.http_rate,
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
    pub form: ScanForm,
    pub live: LiveState,
    pub history: HistoryState,
}

impl App {
    pub fn new(data_dir: PathBuf, lang: Lang) -> Self {
        let cve_status = cve::status(&data_dir);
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
            form: ScanForm::default(),
            live: LiveState::default(),
            history: HistoryState::default(),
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
            Modal::Help => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('?') | KeyCode::Enter | KeyCode::Char('q')
                ) {
                    self.modal = Modal::None;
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
                _ => {}
            },
        }
        None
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
                self.form.http_rate = if forward {
                    (self.form.http_rate % 5) + 1
                } else if self.form.http_rate <= 1 {
                    5
                } else {
                    self.form.http_rate - 1
                };
            }
            6 => {
                self.form.insecure_tls = !self.form.insecure_tls;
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
        }
        self.draw_footer(frame, chunks[2]);

        match self.modal {
            Modal::None => {}
            Modal::Help => self.draw_help_modal(frame, area),
            Modal::ConfirmScan => self.draw_confirm_modal(frame, area),
        }
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let titles = if tr {
            vec!["1: Yeni Tarama", "2: Canlı Akış", "3: Geçmiş", "4: Sistem"]
        } else {
            vec!["1: New Scan", "2: Live", "3: History", "4: System"]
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
                            "Gömülü: {} (tam DB: mergen cve update)",
                            self.cve_status.bundled_entries
                        )
                    } else {
                        format!(
                            "Bundled: {} (full DB: mergen cve update)",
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
                "HTTP Hızı (1-5/sn)",
                "Süre Sınırı (sn)",
                "TLS Doğrulama",
            ]
        } else {
            [
                "Target (IP/CIDR/URL)",
                "Profile",
                "Ports (optional)",
                "Wordlist (optional)",
                "HTTP Rate (1-5/s)",
                "Timeout (secs)",
                "TLS Verification",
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
                    "gömülü SecLists (10 girdi)"
                } else {
                    "bundled SecLists (10 entries)"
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
                "[↑/↓] Alan  [Enter] Düzenle/Değiştir  [s] Onay & Başlat"
            } else {
                "[↑/↓] Field [Enter] Edit/Toggle       [s] Confirm & Start"
            },
            Style::default().fg(Color::DarkGray),
        )));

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
        let bar = Paragraph::new(summary_text).block(Block::default().borders(Borders::ALL).title(
            if tr {
                " Tarama Durumu "
            } else {
                " Scan Status "
            },
        ));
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
            .map(|s| Line::from(s.as_str()))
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

        let detail_text = match &self.history.loaded_report {
            Some(rep) => self.format_history_subtab(rep),
            None => {
                if tr {
                    "Kayıtlı tarama seçilmedi veya geçmiş boş.".into()
                } else {
                    "No scan selected or history is empty.".into()
                }
            }
        };
        let detail = Paragraph::new(detail_text)
            .block(Block::default().borders(Borders::ALL).title(if tr {
                " Detaylar ([e] JSON dışa aktar) "
            } else {
                " Details ([e] Export JSON) "
            }))
            .wrap(Wrap { trim: false })
            .scroll((self.history.detail_scroll, 0));
        frame.render_widget(detail, right[1]);
    }

    fn format_history_subtab(&self, rep: &Report) -> String {
        let tr = self.lang.is_tr();
        match self.history.sub_tab {
            0 => display::render_report_text(rep, self.lang),
            1 => {
                let mut out = String::new();
                for o in &rep.observations {
                    match o {
                        Observation::OpenTcpPort { address, port, .. } => {
                            out.push_str(&format!("[TCP] {address}:{port}\n"));
                        }
                        Observation::Service {
                            address,
                            port,
                            name,
                            method,
                            tls,
                            product,
                            version,
                            ..
                        } => {
                            let m = match (method, tr) {
                                (ServiceMethod::Probed, true) => "aktif prob (probed)",
                                (ServiceMethod::Table, true) => "tablo tahmini (table)",
                                (ServiceMethod::Probed, false) => "probed",
                                (ServiceMethod::Table, false) => "table guess",
                            };
                            let detail = match (product.as_deref(), version.as_deref()) {
                                (Some(p), Some(v)) => format!(" ({p} {v})"),
                                (Some(p), None) => format!(" ({p})"),
                                (None, Some(v)) => format!(" ({v})"),
                                (None, None) => String::new(),
                            };
                            let tls_s = if *tls { " [TLS]" } else { "" };
                            out.push_str(&format!(
                                "[SVC] {address}:{port} -> {name}{detail}{tls_s} [{m}]\n"
                            ));
                        }
                        _ => {}
                    }
                }
                if out.is_empty() {
                    if tr {
                        "Port veya servis gözlemi yok.".into()
                    } else {
                        "No port or service observations.".into()
                    }
                } else {
                    out
                }
            }
            2 => {
                let mut out = String::new();
                for o in &rep.observations {
                    match o {
                        Observation::HttpResponse {
                            url,
                            status,
                            classification,
                            location,
                            ..
                        } => {
                            out.push_str(&format!("[HTTP {status}] {url} ({classification})"));
                            if let Some(loc) = location {
                                out.push_str(&format!(" -> {loc}"));
                            }
                            out.push('\n');
                        }
                        Observation::DirectoryCandidate { url, status, .. } => {
                            out.push_str(&format!("[DIR  {status}] {url}\n"));
                        }
                        _ => {}
                    }
                }
                if out.is_empty() {
                    if tr {
                        "HTTP veya dizin gözlemi yok.".into()
                    } else {
                        "No HTTP or directory observations.".into()
                    }
                } else {
                    out
                }
            }
            3 => {
                if rep.findings.is_empty() {
                    return if tr {
                        "Doğrulanmış (probed) servis sürümü/CPE üzerinden eşleşen CVE adayı bulunmadı.\nNot: Port tablosu tahminleri (table) CVE eşleştirmesinde kullanılmaz.".into()
                    } else {
                        "No CVE candidates matched probed service versions/CPEs.\nNote: Port-table guesses (table) are excluded from CVE matching.".into()
                    };
                }
                let mut out = String::new();
                for f in &rep.findings {
                    let sev = display::severity_label(f.severity, self.lang);
                    let kev = if f.kev { " [KEV]" } else { "" };
                    let cvss = f.cvss.map(|c| format!(" CVSS {c:.1}")).unwrap_or_default();
                    let summary = if tr { &f.summary_tr } else { &f.summary_en };
                    out.push_str(&format!(
                        "[{sev}] {}{kev}{cvss} | {} ({})\n  {} [{}]\n",
                        f.id,
                        f.target,
                        f.service,
                        summary,
                        display::finding_status_label(f.status, self.lang)
                    ));
                    if f.backport_possible {
                        out.push_str(if tr {
                            "  ! Dağıtım backport yaması olabilir; doğrulama gerekir.\n"
                        } else {
                            "  ! Distro backport patch may apply; verification required.\n"
                        });
                    }
                    out.push('\n');
                }
                out
            }
            _ => {
                let mut out = String::new();
                for t in &rep.tasks {
                    out.push_str(&format!(
                        "[{}] {} ({})\n",
                        display::task_status_label(&t.status, self.lang),
                        t.module,
                        t.target
                    ));
                }
                out.push_str(&format!(
                    "\n{}: {}\n",
                    if tr {
                        "Kanıt dosyası"
                    } else {
                        "Evidence files"
                    },
                    rep.evidence.len()
                ));
                for e in &rep.evidence {
                    let hash = e
                        .sha256
                        .as_deref()
                        .map(|h| &h[..h.len().min(12)])
                        .unwrap_or("-");
                    out.push_str(&format!("  {} [sha256:{hash}...]\n", e.path.display()));
                }
                out
            }
        }
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        let tr = self.lang.is_tr();
        let text = if tr {
            " [1-4/Tab] Sekme  [r] Yenile  [l] TR/EN  [?] Yardım  [q] Çıkış"
        } else {
            " [1-4/Tab] Tabs  [r] Refresh  [l] TR/EN  [?] Help  [q] Quit"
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
1..4 / Tab    : Sekmeler arası geçiş
r             : Sistem kontrolünü / geçmişi yenile
l             : Dil değiştir (Türkçe / İngilizce)
↑ / ↓ (j / k) : Liste / form alanında gezin
← / → ([ / ]) : Seçenek değiştir / geçmiş alt sekmesi
Enter         : Metin alanı düzenle / rapor aç
s             : Geçerli form için tarama onayı aç
c             : Çalışan taramayı iptal et
e             : Seçili raporu JSON olarak dışa aktar
? / Esc       : Bu yardım penceresini aç/kapat
q / Ctrl+C    : Çıkış (tarama varsa önce iptal ister)"
        } else {
            "\
Keyboard Shortcuts
------------------
1..4 / Tab    : Switch tabs
r             : Refresh system check / history
l             : Toggle language (Turkish / English)
↑ / ↓ (j / k) : Move through list / form fields
← / → ([ / ]) : Toggle option / history sub-tab
Enter         : Edit text field / open report
s             : Open scan confirmation modal
c             : Cancel running scan
e             : Export selected report as JSON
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
        let body = match self.form.validate(&self.data_dir, self.lang) {
            Ok((scope, options)) => display::render_scan_confirmation(
                &scope,
                options.profile,
                options.timeout.as_secs().min(1800),
                options.http_rate,
                options.insecure_tls,
                options.wordlist.as_deref(),
                self.lang,
            ),
            Err(err) => err,
        };
        let prompt = if tr {
            "\n\n[Enter / E] Taramayı Başlat     [Esc / H] İptal"
        } else {
            "\n\n[Enter / Y] Start Scan          [Esc / N] Cancel"
        };
        let p = Paragraph::new(format!("{body}{prompt}"))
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
            }
        }
        app.tick = app.tick.wrapping_add(1);
    }

    Ok(())
}

pub mod adapters;
#[cfg(unix)]
pub mod cve;
#[cfg(unix)]
pub(crate) mod cve_db;
pub mod diff;
#[cfg(unix)]
pub mod display;
#[cfg(unix)]
pub mod doctor;
pub mod model;
#[cfg(unix)]
pub mod presets;
pub mod report;
#[cfg(unix)]
pub mod report_export;
pub mod runner;
#[cfg(unix)]
pub mod scan;
pub mod scope;
#[cfg(unix)]
pub mod setup;
pub mod soft404;
#[cfg(unix)]
pub mod store;
#[cfg(unix)]
pub mod tui;
pub mod web;
#[cfg(unix)]
mod web_scan;

use crate::model::{REPORT_SCHEMA_VERSION, Report};
use std::{
    io::{self, Write},
    path::Path,
};

pub(crate) fn check_version(report: &Report) -> io::Result<()> {
    if report.schema_version != REPORT_SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported report schema version {}",
                report.schema_version
            ),
        ));
    }
    Ok(())
}

pub fn write_json(report: &Report, mut writer: impl Write) -> io::Result<()> {
    check_version(report)?;
    serde_json::to_writer_pretty(&mut writer, report)?;
    writer.write_all(b"\n")
}

pub fn export_json(report: &Report, path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    write_json(report, temp.as_file_mut())?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|error| error.error)?;
    Ok(())
}

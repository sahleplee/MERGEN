use crate::model::Profile;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const PRESETS_FILE: &str = "presets.toml";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Preset {
    pub name: String,
    pub target: String,
    pub profile: Profile,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub wordlist: Option<PathBuf>,
    #[serde(default)]
    pub http_rate: Option<u32>,
    #[serde(default)]
    pub batch_size: Option<u16>,
    #[serde(default)]
    pub task_timeout: Option<u32>,
    #[serde(default)]
    pub insecure_tls: bool,
    #[serde(default)]
    pub passive_scripts: bool,
}

#[derive(Default, Deserialize, Serialize)]
struct PresetFile {
    #[serde(default)]
    presets: Vec<Preset>,
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err("preset name must be 1..=48 characters".into());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("preset name may only contain letters, digits, '.', '_' or '-'".into());
    }
    Ok(())
}

fn read_all(data_dir: &Path) -> Result<PresetFile, String> {
    let path = data_dir.join(PRESETS_FILE);
    if !path.exists() {
        return Ok(PresetFile::default());
    }
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    toml::from_str::<PresetFile>(&text).map_err(|e| format!("invalid {}: {e}", path.display()))
}

fn write_all(data_dir: &Path, file: &PresetFile) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let path = data_dir.join(PRESETS_FILE);
    let tmp = data_dir.join(format!(".{PRESETS_FILE}.tmp"));
    let _ = fs::remove_file(&tmp);
    let body =
        toml::to_string_pretty(file).map_err(|e| format!("cannot serialize presets: {e}"))?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(body.as_bytes()))
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", path.display())
    })?;
    Ok(())
}

pub fn list(data_dir: &Path) -> Result<Vec<Preset>, String> {
    let mut presets = read_all(data_dir)?.presets;
    presets.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(presets)
}

pub fn get(data_dir: &Path, name: &str) -> Result<Option<Preset>, String> {
    validate_name(name)?;
    Ok(read_all(data_dir)?
        .presets
        .into_iter()
        .find(|p| p.name == name))
}

pub fn save(data_dir: &Path, mut preset: Preset) -> Result<(), String> {
    preset.name = preset.name.trim().to_owned();
    validate_name(&preset.name)?;
    if preset.target.trim().is_empty() {
        return Err("preset target must not be empty".into());
    }
    let mut file = read_all(data_dir)?;
    if let Some(existing) = file.presets.iter_mut().find(|p| p.name == preset.name) {
        *existing = preset;
    } else {
        file.presets.push(preset);
    }
    file.presets.sort_by(|a, b| a.name.cmp(&b.name));
    write_all(data_dir, &file)
}

pub fn delete(data_dir: &Path, name: &str) -> Result<bool, String> {
    validate_name(name)?;
    let mut file = read_all(data_dir)?;
    let before = file.presets.len();
    file.presets.retain(|p| p.name != name);
    if file.presets.len() == before {
        return Ok(false);
    }
    write_all(data_dir, &file)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_lists_gets_overwrites_and_deletes_presets() {
        let dir = tempfile::tempdir().unwrap();
        assert!(list(dir.path()).unwrap().is_empty());
        assert!(validate_name("bad name!").is_err());

        save(
            dir.path(),
            Preset {
                name: "lab-web".into(),
                target: "127.0.0.1".into(),
                profile: Profile::Quick,
                ports: vec![8080],
                wordlist: None,
                http_rate: Some(3),
                batch_size: Some(1500),
                task_timeout: Some(60),
                insecure_tls: true,
                passive_scripts: true,
            },
        )
        .unwrap();
        assert_eq!(list(dir.path()).unwrap().len(), 1);
        let got = get(dir.path(), "lab-web").unwrap().unwrap();
        assert!(got.insecure_tls && got.passive_scripts);
        assert_eq!(got.ports, vec![8080]);

        save(
            dir.path(),
            Preset {
                target: "192.0.2.10".into(),
                ..got
            },
        )
        .unwrap();
        assert_eq!(
            get(dir.path(), "lab-web").unwrap().unwrap().target,
            "192.0.2.10"
        );

        assert!(delete(dir.path(), "lab-web").unwrap());
        assert!(!delete(dir.path(), "lab-web").unwrap());
        assert!(list(dir.path()).unwrap().is_empty());
    }
}

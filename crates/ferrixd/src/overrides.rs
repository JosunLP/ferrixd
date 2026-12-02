//! Runtime setting overrides (`ferrixd ctl set`, the admin dashboard).
//!
//! A few safe on/off switches can be flipped while the server runs. An
//! override wins over the configuration file (also across `REHASH`) and is
//! persisted to `[admin] overrides` when that is set; `default` removes it
//! again so the file's value applies.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The switchable settings: key and description.
pub const SETTINGS: &[(&str, &str)] = &[
    (
        "registration",
        "Self-registration of accounts with REGISTER is open",
    ),
    ("calls", "1:1 call signalling (ferrix.chat/calls)"),
    (
        "e2ee",
        "End-to-end encryption key directory (ferrix.chat/e2ee)",
    ),
    (
        "multiclient",
        "Several connections per account ([multiclient] enabled)",
    ),
];

/// The overrides in force (`None` = follow the config file).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overrides {
    /// Self-registration open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<bool>,
    /// `[calls] enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls: Option<bool>,
    /// `[e2ee] enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2ee: Option<bool>,
    /// `[multiclient] enabled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiclient: Option<bool>,
}

/// The config-file values of the switchable settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Base {
    /// Registration open (always `true` in the file).
    pub registration: bool,
    /// `[calls] enabled`.
    pub calls: bool,
    /// `[e2ee] enabled`.
    pub e2ee: bool,
    /// `[multiclient] enabled`.
    pub multiclient: bool,
}

impl Default for Base {
    fn default() -> Self {
        Self {
            registration: true,
            calls: false,
            e2ee: false,
            multiclient: false,
        }
    }
}

impl Overrides {
    /// The override slot for `key`.
    pub fn slot(&mut self, key: &str) -> Option<&mut Option<bool>> {
        match key {
            "registration" => Some(&mut self.registration),
            "calls" => Some(&mut self.calls),
            "e2ee" => Some(&mut self.e2ee),
            "multiclient" => Some(&mut self.multiclient),
            _ => None,
        }
    }

    /// The override for `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<bool> {
        match key {
            "registration" => self.registration,
            "calls" => self.calls,
            "e2ee" => self.e2ee,
            "multiclient" => self.multiclient,
            _ => None,
        }
    }

    /// Load from `path`; a missing file is empty.
    ///
    /// # Errors
    ///
    /// Returns a message for an unreadable or malformed file.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| format!("parsing overrides {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("reading overrides {}: {e}", path.display())),
        }
    }

    /// Write atomically to `path`.
    ///
    /// # Errors
    ///
    /// Returns a message when the file cannot be written.
    pub fn save(&self, path: &PathBuf) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json + "\n")
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|e| format!("writing overrides {}: {e}", path.display()))
    }
}

impl Base {
    /// The config-file value of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<bool> {
        match key {
            "registration" => Some(self.registration),
            "calls" => Some(self.calls),
            "e2ee" => Some(self.e2ee),
            "multiclient" => Some(self.multiclient),
            _ => None,
        }
    }
}

/// Parse an `on`/`off`/`default` value: `Some(Some(bool))`, `Some(None)`
/// for `default`, `None` if invalid.
#[must_use]
pub fn parse_value(value: &str) -> Option<Option<bool>> {
    match value.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Some(Some(true)),
        "off" | "false" | "no" | "0" => Some(Some(false)),
        "default" | "reset" => Some(None),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn overrides_roundtrip_and_parse() {
        let path = std::env::temp_dir().join(format!("ferrixd-ov-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert_eq!(Overrides::load(&path).unwrap(), Overrides::default());
        let mut ov = Overrides::default();
        *ov.slot("calls").unwrap() = Some(true);
        ov.save(&path).unwrap();
        let back = Overrides::load(&path).unwrap();
        assert_eq!(back.get("calls"), Some(true));
        assert_eq!(back.get("e2ee"), None);
        assert!(ov.slot("nope").is_none());
        assert_eq!(parse_value("ON"), Some(Some(true)));
        assert_eq!(parse_value("default"), Some(None));
        assert_eq!(parse_value("maybe"), None);
        let _ = std::fs::remove_file(&path);
    }
}

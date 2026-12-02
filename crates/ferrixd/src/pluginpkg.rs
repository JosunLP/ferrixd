//! Plugin packages: a manifest describing a `.wasm` plugin, checked at load.
//!
//! A manifest is TOML, found either as a **sidecar** file next to the module
//! (`20-modbot.wasm` → `20-modbot.plugin.toml`, easy for operators to read and
//! edit) or **embedded** in the module as a custom section named
//! `ferrix.manifest` (one self-contained file). The sidecar wins when both
//! exist. A bare `.wasm` without either loads exactly as before.
//!
//! ```toml
//! name = "modbot"
//! version = "1.2.0"
//! abi = 4
//! description = "Kicks flooders"
//! capabilities = ["send_notice", "kick"]
//! sha256 = "…"                      # optional: pin the module's bytes
//! [config]                          # defaults for [plugins.config.<name>]
//! threshold = "5"
//! ```
//!
//! At load the host refuses a plugin that needs a newer ABI, whose bytes do
//! not match its pinned checksum, or that names an unknown capability; and it
//! compares the requested capabilities with the operator's grants, refusing
//! (or degrading, per `on_missing_grants`) with a precise message instead of
//! letting the plugin fail call by call.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::plugin::{ABI_VERSION, Capability};

/// Name of the custom section that may carry an embedded manifest.
pub const MANIFEST_SECTION: &str = "ferrix.manifest";

/// A plugin manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// The plugin's name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The plugin ABI level it was written against.
    pub abi: u32,
    /// What it does.
    #[serde(default)]
    pub description: Option<String>,
    /// Capabilities it needs (config grant names).
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Default settings, overridden by `[plugins.config.<name>]`.
    #[serde(default)]
    pub config: HashMap<String, String>,
    /// SHA-256 (hex) the module's bytes must match.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Where a manifest came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `<stem>.plugin.toml` next to the module.
    Sidecar(PathBuf),
    /// The module's `ferrix.manifest` custom section.
    Embedded,
    /// None: a bare module.
    None,
}

/// The sidecar path for a module path.
#[must_use]
pub fn sidecar_path(wasm: &Path) -> PathBuf {
    wasm.with_extension("plugin.toml")
}

/// The contents of the first custom section called `name`, by walking the
/// module's section headers (no full validation needed for this).
#[must_use]
pub fn custom_section<'a>(wasm: &'a [u8], name: &str) -> Option<&'a [u8]> {
    fn leb(input: &[u8]) -> Option<(usize, &[u8])> {
        let mut value: usize = 0;
        for (i, byte) in input.iter().enumerate().take(5) {
            value |= usize::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Some((value, &input[i + 1..]));
            }
        }
        None
    }
    let mut rest = wasm.strip_prefix(b"\0asm")?.get(4..)?; // magic + version
    while let Some((&id, after_id)) = rest.split_first() {
        let (size, after_size) = leb(after_id)?;
        let body = after_size.get(..size)?;
        rest = after_size.get(size..)?;
        if id == 0 {
            let (name_len, after_name_len) = leb(body)?;
            let section_name = after_name_len.get(..name_len)?;
            if section_name == name.as_bytes() {
                return after_name_len.get(name_len..);
            }
        }
    }
    None
}

/// Find and parse the manifest for the module at `path` with bytes `wasm`.
///
/// # Errors
///
/// Returns an error if a manifest exists but is not valid TOML/UTF-8 or
/// misses required fields.
pub fn load(path: &Path, wasm: &[u8]) -> Result<(Option<Manifest>, Source)> {
    let sidecar = sidecar_path(path);
    if sidecar.exists() {
        let text = std::fs::read_to_string(&sidecar)
            .with_context(|| format!("reading {}", sidecar.display()))?;
        let manifest =
            toml::from_str(&text).with_context(|| format!("parsing {}", sidecar.display()))?;
        return Ok((Some(manifest), Source::Sidecar(sidecar)));
    }
    if let Some(section) = custom_section(wasm, MANIFEST_SECTION) {
        let text = std::str::from_utf8(section).context("the embedded manifest is not UTF-8")?;
        let manifest: Manifest = toml::from_str(text).context("parsing the embedded manifest")?;
        if manifest.sha256.is_some() {
            // The checksum covers the module, section included, so an embedded
            // pin could never match; only a sidecar can pin the bytes.
            bail!(
                "{}: an embedded manifest cannot pin the module's sha256 (use a sidecar manifest)",
                manifest.name
            );
        }
        return Ok((Some(manifest), Source::Embedded));
    }
    Ok((None, Source::None))
}

/// SHA-256 of the module, lowercase hex.
#[must_use]
pub fn sha256_hex(wasm: &[u8]) -> String {
    Sha256::digest(wasm)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The result of checking a manifest against the module and the grants.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Check {
    /// Requested but not granted.
    pub missing: Vec<String>,
    /// Imported host functions that need a capability the manifest does not
    /// request (the manifest under-declares).
    pub undeclared: Vec<String>,
}

/// Validate `manifest` for the module `wasm` whose host imports are
/// `imports`, against the capabilities `granted`.
///
/// # Errors
///
/// Returns an error for hard failures: a newer ABI, a checksum mismatch, an
/// unknown capability name.
pub fn check(
    manifest: &Manifest,
    wasm: &[u8],
    imports: &[String],
    granted: &[Capability],
) -> Result<Check> {
    if manifest.abi > ABI_VERSION {
        bail!(
            "{} {} needs plugin ABI {}, this server provides {}",
            manifest.name,
            manifest.version,
            manifest.abi,
            ABI_VERSION
        );
    }
    if let Some(expected) = &manifest.sha256
        && !expected.eq_ignore_ascii_case(&sha256_hex(wasm))
    {
        bail!(
            "{}: module checksum does not match the manifest's sha256",
            manifest.name
        );
    }
    let mut requested = Vec::new();
    for name in &manifest.capabilities {
        let cap = Capability::parse(name).with_context(|| {
            format!(
                "{}: unknown capability {name:?} in the manifest",
                manifest.name
            )
        })?;
        requested.push(cap);
    }
    let missing = requested
        .iter()
        .filter(|c| !granted.contains(c))
        .map(|c| c.name().to_owned())
        .collect();
    let mut undeclared: Vec<String> = imports
        .iter()
        .filter_map(|i| Capability::for_import(i))
        .filter(|c| !requested.contains(c))
        .map(|c| c.name().to_owned())
        .collect();
    undeclared.sort();
    undeclared.dedup();
    Ok(Check {
        missing,
        undeclared,
    })
}

/// Everything `ferrixd plugin inspect` shows.
#[derive(Debug, Clone)]
pub struct Inspection {
    /// The manifest, if any.
    pub manifest: Option<Manifest>,
    /// Where it came from.
    pub source: Source,
    /// SHA-256 of the module.
    pub sha256: String,
    /// Hook exports (`ferrix_on_*`).
    pub hooks: Vec<String>,
    /// `ferrix.*` host imports.
    pub imports: Vec<String>,
    /// Capabilities those imports need.
    pub needs: Vec<String>,
    /// Problems found (ABI, checksum, undeclared capabilities).
    pub problems: Vec<String>,
}

/// Inspect a plugin module without loading it into a server.
///
/// # Errors
///
/// Returns an error if the file cannot be read or is not a valid module.
pub fn inspect(path: &Path) -> Result<Inspection> {
    let wasm = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let engine = wasmi::Engine::default();
    let module =
        wasmi::Module::new(&engine, &wasm[..]).context("not a valid WebAssembly module")?;
    let mut imports: Vec<String> = module
        .imports()
        .filter(|i| i.module() == "ferrix")
        .map(|i| i.name().to_owned())
        .collect();
    imports.sort();
    let mut hooks: Vec<String> = module
        .exports()
        .map(|e| e.name().to_owned())
        .filter(|n| n.starts_with("ferrix_on_"))
        .collect();
    hooks.sort();
    let mut needs: Vec<String> = imports
        .iter()
        .filter_map(|i| Capability::for_import(i))
        .map(|c| c.name().to_owned())
        .collect();
    needs.sort();
    needs.dedup();
    let (manifest, source) = load(path, &wasm)?;
    let mut problems = Vec::new();
    if let Some(m) = &manifest {
        match check(m, &wasm, &imports, &[]) {
            Ok(c) if !c.undeclared.is_empty() => problems.push(format!(
                "imports need capabilities the manifest does not request: {}",
                c.undeclared.join(", ")
            )),
            Ok(_) => {}
            Err(err) => problems.push(format!("{err:#}")),
        }
    }
    Ok(Inspection {
        manifest,
        source,
        sha256: sha256_hex(&wasm),
        hooks,
        imports,
        needs,
        problems,
    })
}

/// The `ferrix.*` host functions a module imports.
#[must_use]
pub fn host_imports(engine: &wasmi::Engine, wasm: &[u8]) -> Vec<String> {
    wasmi::Module::new(engine, wasm)
        .map(|m| {
            m.imports()
                .filter(|i| i.module() == "ferrix")
                .map(|i| i.name().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A module with an embedded manifest custom section, built by hand:
    /// header + one custom section.
    fn with_section(name: &str, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(u8::try_from(name.len()).unwrap());
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(data);
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        wasm.push(0); // custom section id
        let mut len = body.len();
        loop {
            let byte = (len & 0x7f) as u8;
            len >>= 7;
            if len == 0 {
                wasm.push(byte);
                break;
            }
            wasm.push(byte | 0x80);
        }
        wasm.extend_from_slice(&body);
        wasm
    }

    const MANIFEST: &str = "name = \"modbot\"\nversion = \"1.0.0\"\nabi = 4\ncapabilities = [\"kick\", \"send_notice\"]\n[config]\nthreshold = \"5\"\n";

    #[test]
    fn embedded_manifests_are_found_and_parsed() {
        let wasm = with_section(MANIFEST_SECTION, MANIFEST.as_bytes());
        assert_eq!(
            custom_section(&wasm, MANIFEST_SECTION),
            Some(MANIFEST.as_bytes())
        );
        assert_eq!(custom_section(&wasm, "other"), None);
        let (manifest, source) = load(Path::new("/nonexistent/x.wasm"), &wasm).unwrap();
        assert_eq!(source, Source::Embedded);
        let manifest = manifest.unwrap();
        assert_eq!(manifest.capabilities, ["kick", "send_notice"]);
        assert_eq!(manifest.config["threshold"], "5");
        assert_eq!(custom_section(b"not wasm", MANIFEST_SECTION), None);
        let pinned = "name = \"p\"\nversion = \"1\"\nabi = 4\nsha256 = \"00\"\n";
        let wasm = with_section(MANIFEST_SECTION, pinned.as_bytes());
        let err = load(Path::new("/nonexistent/x.wasm"), &wasm).unwrap_err();
        assert!(err.to_string().contains("cannot pin"), "{err}");
    }

    #[test]
    fn checks_report_missing_and_undeclared_capabilities() {
        let manifest: Manifest = toml::from_str(MANIFEST).unwrap();
        let wasm = b"\0asm\x01\0\0\0";
        let imports = vec!["kick".to_owned(), "kline".to_owned(), "log".to_owned()];
        let result = check(&manifest, wasm, &imports, &[Capability::Kick]).unwrap();
        assert_eq!(result.missing, ["send_notice"]);
        assert_eq!(result.undeclared, ["kline"]);

        let mut newer = manifest.clone();
        newer.abi = ABI_VERSION + 1;
        assert!(
            check(&newer, wasm, &[], &[])
                .unwrap_err()
                .to_string()
                .contains("needs plugin ABI")
        );
        let mut pinned = manifest.clone();
        pinned.sha256 = Some("00".repeat(32));
        assert!(
            check(&pinned, wasm, &[], &[])
                .unwrap_err()
                .to_string()
                .contains("checksum")
        );
        pinned.sha256 = Some(sha256_hex(wasm));
        assert!(
            check(
                &pinned,
                wasm,
                &[],
                &[Capability::Kick, Capability::SendNotice]
            )
            .is_ok()
        );
        let mut typo = manifest;
        typo.capabilities = vec!["kik".to_owned()];
        assert!(
            check(&typo, wasm, &[], &[])
                .unwrap_err()
                .to_string()
                .contains("unknown capability")
        );
    }
}

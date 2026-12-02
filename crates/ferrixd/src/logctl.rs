//! Runtime control of the log filter (`ferrixd ctl log-level`).
//!
//! The tracing subscriber is installed once at startup with a reloadable
//! filter; its reload handle — whose concrete type depends on the chosen log
//! format — is stored here as a type-erased setter.

use std::sync::OnceLock;

/// Replaces the active log filter with a new directive.
pub type FilterSetter = Box<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

static SETTER: OnceLock<FilterSetter> = OnceLock::new();
static CURRENT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Register the setter (once, at startup) and the filter it starts with.
pub fn install(initial: &str, setter: FilterSetter) {
    let _ = SETTER.set(setter);
    if let Ok(mut current) = CURRENT.lock() {
        *current = initial.to_owned();
    }
}

/// Switch the log filter at runtime.
///
/// # Errors
///
/// Returns an error if the directive is invalid or no reloadable subscriber
/// is installed (e.g. in tests).
pub fn set_filter(directive: &str) -> Result<(), String> {
    tracing_subscriber::EnvFilter::try_new(directive)
        .map_err(|e| format!("invalid log filter: {e}"))?;
    let setter = SETTER
        .get()
        .ok_or_else(|| "the log filter is not reloadable in this process".to_owned())?;
    setter(directive)?;
    if let Ok(mut current) = CURRENT.lock() {
        *current = directive.to_owned();
    }
    Ok(())
}

/// The active log filter directive.
#[must_use]
pub fn current() -> String {
    CURRENT.lock().map(|c| c.clone()).unwrap_or_default()
}

//! Case mapping and name validation.
//!
//! IRC compares nicknames and channel names case-insensitively, but the exact
//! folding is network-wide configuration. Applying it *consistently* everywhere
//! is a classic source of subtle bugs (`[` vs `{`), so all nick/channel lookups
//! route through [`CaseMapping::fold`] and every registry is keyed on the folded
//! form.

use serde::Deserialize;

/// The network's case-folding rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CaseMapping {
    /// Plain ASCII: `A`–`Z` fold to `a`–`z`. The modern default.
    #[default]
    Ascii,
    /// RFC 1459: ASCII folding plus the Scandinavian equivalences
    /// `[]\~` ↔ `{}|^`.
    Rfc1459,
}

impl CaseMapping {
    /// The token advertised in `RPL_ISUPPORT` (`CASEMAPPING=`).
    #[must_use]
    pub fn isupport_token(self) -> &'static str {
        match self {
            CaseMapping::Ascii => "ascii",
            CaseMapping::Rfc1459 => "rfc1459",
        }
    }

    /// Fold a single character to its canonical lowercase form.
    #[must_use]
    pub fn fold_char(self, c: char) -> char {
        match self {
            CaseMapping::Ascii => c.to_ascii_lowercase(),
            CaseMapping::Rfc1459 => match c {
                'A'..='Z' => c.to_ascii_lowercase(),
                '[' => '{',
                ']' => '}',
                '\\' => '|',
                '~' => '^',
                other => other,
            },
        }
    }

    /// Fold a whole string. Only ASCII bytes are ever transformed, so this is
    /// UTF-8 safe and leaves multi-byte characters untouched.
    #[must_use]
    pub fn fold(self, s: &str) -> String {
        s.chars().map(|c| self.fold_char(c)).collect()
    }
}

/// Maximum nickname length (a common default; advertised via `NICKLEN`).
pub const MAX_NICK_LEN: usize = 30;

/// Maximum channel-name length (advertised via `CHANNELLEN`).
pub const MAX_CHANNEL_LEN: usize = 50;

/// The "special" characters permitted in nicknames (RFC 2812 `special`).
fn is_nick_special(c: char) -> bool {
    matches!(c, '[' | ']' | '\\' | '`' | '_' | '^' | '{' | '|' | '}')
}

/// Is `c` valid as the first character of a nickname?
fn is_nick_start(c: char) -> bool {
    c.is_ascii_alphabetic() || is_nick_special(c)
}

/// Is `c` valid in a non-leading nickname position?
fn is_nick_rest(c: char) -> bool {
    c.is_ascii_alphanumeric() || is_nick_special(c) || c == '-'
}

/// Validate a nickname against the RFC grammar and the length limit.
#[must_use]
pub fn is_valid_nick(nick: &str) -> bool {
    let mut chars = nick.chars();
    match chars.next() {
        None => return false,
        Some(first) if !is_nick_start(first) => return false,
        Some(_) => {}
    }
    if nick.chars().count() > MAX_NICK_LEN {
        return false;
    }
    chars.all(is_nick_rest)
}

/// Every channel prefix ferrixd understands (RFC 2811): `#` network-wide,
/// `&` server-local (never propagated over S2S), `+` modeless. Which of them a
/// server *accepts* is its configured `server.chantypes` (advertised as
/// `CHANTYPES`); see [`is_valid_channel_with`].
pub const SUPPORTED_CHANTYPES: &str = "#&+";

/// Validate a channel name syntactically, for any supported channel type.
///
/// Used where there is no server context (wire codecs, S2S frames). Command
/// handlers use `Server::is_channel`, which honours the configured subset.
#[must_use]
pub fn is_valid_channel(name: &str) -> bool {
    is_valid_channel_with(name, SUPPORTED_CHANTYPES)
}

/// [`is_valid_legacy_channel_with`] for the supported prefixes: the check
/// for a name that must already exist (an action on a live channel), so a
/// channel registered before 1.8 under an invisible character stays
/// reachable.
#[must_use]
pub fn is_valid_existing_channel(name: &str) -> bool {
    is_valid_legacy_channel_with(name, SUPPORTED_CHANTYPES)
}

/// A `&` channel: local to this server, never propagated to linked peers.
#[must_use]
pub fn is_local_channel(name: &str) -> bool {
    name.starts_with('&')
}

/// A `+` channel: modeless (RFC 2811 §2.2) — no operators, no mode changes,
/// only the implicit `+t`.
#[must_use]
pub fn is_modeless_channel(name: &str) -> bool {
    name.starts_with('+')
}

/// Validate a channel name whose prefix must be one of `chantypes`.
#[must_use]
pub fn is_valid_channel_with(name: &str, chantypes: &str) -> bool {
    is_valid_legacy_channel_with(name, chantypes) && !name.chars().any(is_invisible)
}

/// [`is_valid_channel_with`] as it was before 1.8, which allowed invisible
/// and bidi characters: channels registered under such a name stay usable
/// (to join and `RENAME` them to a clean name), new ones are refused.
#[must_use]
pub fn is_valid_legacy_channel_with(name: &str, chantypes: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(prefix) if chantypes.contains(prefix) => {}
        _ => return false,
    }
    if name.len() < 2 || name.chars().count() > MAX_CHANNEL_LEN {
        return false;
    }
    // No space, comma, control characters, or the BEL used as a mask
    // separator. (The strict check also refuses invisible and bidi-control
    // characters: `#help` and `#help\u{200B}` must not be two channels that
    // look the same.)
    chars.all(|c| !matches!(c, ' ' | ',' | '\u{7}') && !c.is_control())
}

/// Characters that render as nothing or reorder the text around them:
/// zero-width and joiner characters, bidi embeddings, overrides and
/// isolates, fillers, and other Unicode format characters (`Cf`). In names
/// people compare by eye (channels, file names) they only serve spoofing.
/// Variation selectors (emoji presentation) are left alone; the tag
/// characters (U+E0020–U+E007F) are not, although subdivision flags such as
/// England's use them: they are invisible on their own.
#[must_use]
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ascii_folds_only_letters() {
        assert_eq!(CaseMapping::Ascii.fold("AbC[]\\~"), "abc[]\\~");
    }

    #[test]
    fn rfc1459_folds_brackets() {
        assert_eq!(CaseMapping::Rfc1459.fold("AbC[]\\~"), "abc{}|^");
        // Nick equivalence: "Foo[]" and "foo{}" collide under rfc1459.
        assert_eq!(
            CaseMapping::Rfc1459.fold("Foo[]"),
            CaseMapping::Rfc1459.fold("foo{}")
        );
    }

    #[test]
    fn fold_is_utf8_safe() {
        assert_eq!(CaseMapping::Ascii.fold("Héllo"), "héllo");
    }

    #[test]
    fn valid_nicks() {
        for n in ["nick", "Guest123", "[bracket]", "a", "we-ird_", "`tick`"] {
            assert!(is_valid_nick(n), "{n} should be valid");
        }
    }

    #[test]
    fn invalid_nicks() {
        for n in ["", "1leading", "-leading", "has space", "with#hash", "a.b"] {
            assert!(!is_valid_nick(n), "{n} should be invalid");
        }
        assert!(!is_valid_nick(&"x".repeat(MAX_NICK_LEN + 1)));
    }

    #[test]
    fn channels() {
        assert!(is_valid_channel("#chan"));
        assert!(is_valid_channel("#a"));
        assert!(!is_valid_channel("#"));
        assert!(!is_valid_channel("nochan"));
        assert!(!is_valid_channel("#has space"));
        assert!(!is_valid_channel("#has,comma"));
        assert!(is_valid_channel("&local"));
        assert!(is_valid_channel("+modeless"));
        assert!(!is_valid_channel("!safe"));
        assert!(!is_valid_channel_with("&local", "#"));
        assert!(is_valid_channel_with("&local", "#&"));
        assert!(!is_valid_channel_with("+x", "#&"));
        assert!(!is_valid_channel("&"));
        assert!(!is_valid_channel(&format!(
            "#{}",
            "x".repeat(MAX_CHANNEL_LEN)
        )));
    }

    #[test]
    fn channel_names_cannot_hide_characters() {
        assert!(is_valid_channel("#café"));
        assert!(is_valid_channel("#日本語"));
        assert!(is_valid_channel("#\u{2764}\u{FE0F}"));
        for hidden in [
            '\u{200B}',
            '\u{200D}',
            '\u{202E}',
            '\u{2066}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{E007F}',
            '\u{E0041}',
        ] {
            assert!(!is_valid_channel(&format!("#help{hidden}")), "{hidden:?}");
        }
    }
}

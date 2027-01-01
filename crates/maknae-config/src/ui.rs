//! `~/.maknae/ui.yaml`: how the person's sessions look. It can say nothing else.
use crate::{ConfigError, Value};

pub const UI_FILE: &str = "ui.yaml";

const THEME_MAX_BYTES: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct UiFile {
    /// As written; whether there is such a palette is the client core's to say.
    pub theme: Option<String>,
}

fn theme_is_acceptable(name: &str) -> bool {
    (1..=THEME_MAX_BYTES).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn ui_from_document(doc: &Value) -> Result<UiFile, ConfigError> {
    let invalid = |reason: &str| ConfigError::InvalidUi(reason.into());
    let map = match doc {
        Value::Null => return Ok(UiFile::default()),
        Value::Map(map) => map,
        _ => return Err(invalid("expected a mapping at the top level")),
    };
    crate::reject_unknown_keys(UI_FILE, map, &["theme"])?;
    let theme = match map.iter().find(|(key, _)| key == "theme") {
        None => None,
        Some((_, Value::Str(name))) if theme_is_acceptable(name) => Some(name.clone()),
        Some(_) => {
            return Err(invalid(
                "'theme' must be the name of a palette: 1 to 32 ASCII letters, digits and '-'",
            ))
        }
    };
    Ok(UiFile { theme })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(yaml: &str) -> Result<UiFile, ConfigError> {
        ui_from_document(&crate::load_str(yaml).unwrap())
    }

    #[test]
    fn an_empty_document_or_no_theme_says_nothing_and_a_name_is_kept_as_written() {
        for yaml in ["", "# nothing\n", "{}\n"] {
            assert_eq!(read(yaml).unwrap(), UiFile::default(), "{yaml:?}");
        }
        let longest = "a".repeat(THEME_MAX_BYTES);
        for name in ["light", "purple-gold", "Sentinel-913", &longest] {
            let file = read(&format!("theme: {name}\n")).unwrap();
            assert_eq!(file.theme.as_deref(), Some(name));
        }
    }

    #[test]
    fn a_theme_that_is_not_a_name_is_refused() {
        let long = "a".repeat(THEME_MAX_BYTES + 1);
        for value in ["", "''", "7", "[light]", "'a b'", "'a\\e'", "라이트", &long] {
            let got = read(&format!("theme: {value}\n"));
            assert!(
                matches!(&got, Err(ConfigError::InvalidUi(why)) if why.contains("'theme'")),
                "{value:?}: {got:?}"
            );
        }
        for yaml in ["light\n", "- theme\n"] {
            let got = read(yaml);
            assert!(matches!(got, Err(ConfigError::InvalidUi(_))), "{yaml:?}");
        }
    }

    #[test]
    fn a_settings_file_that_tries_to_say_what_the_person_may_do_is_refused() {
        for key in ["policy", "permissions", "roles", "accent", "width"] {
            let got = read(&format!("theme: light\n{key}: {{}}\n"));
            assert!(
                matches!(&got, Err(ConfigError::UnknownKey { key: k, .. }) if k == key),
                "{key}: {got:?}"
            );
        }
    }
}

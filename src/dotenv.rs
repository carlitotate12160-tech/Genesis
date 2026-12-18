//! Optional `.env` parsing for the CLI entrypoint.
//!
//! Values are returned in memory only and never enter the process environment.
//! This loader never logs or serializes them. The `.env` file is gitignored.

use std::collections::BTreeMap;
use std::path::Path;

/// Load `KEY=VALUE` pairs from `.env` in the current directory into memory.
/// Silent on a missing or unreadable file; malformed lines are skipped.
#[allow(clippy::must_use_candidate)] // Owner decision: no #[must_use] on dotenv loaders (F3).
pub fn load() -> BTreeMap<String, String> {
    load_from(Path::new(".env"))
}

/// Same as [`load`], but from an explicit path. Exposed for tests.
/// On Windows, keys are canonicalized to uppercase for environment lookup.
#[allow(clippy::must_use_candidate)] // Owner decision: no #[must_use] on dotenv loaders (F3).
pub fn load_from(path: &Path) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    let Ok(content) = std::fs::read_to_string(path) else {
        return values;
    };
    for (mut key, value) in content.lines().filter_map(parse_line) {
        if cfg!(windows) {
            key.make_ascii_uppercase();
        }
        // Preserve the original first-definition rule.
        values.entry(key).or_insert(value);
    }
    values
}

/// Parse one `.env` line: `KEY=VALUE`, optional `export ` prefix, blank lines and
/// `#` comments skipped, matching surrounding quotes stripped from the value.
/// Returns `None` for anything malformed. Values are never logged.
fn parse_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (key, value) = line.split_once('=')?;
    let key = key.trim();
    let valid_key = !key.is_empty()
        && key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_key {
        return None;
    }
    let value = value.trim();
    let value = if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    };
    Some((key.to_string(), value.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_comment_and_export() {
        // Deliberately keyword-free dummy literals: gitleaks (any version)
        // must never see a secret-shaped string in this repo.
        assert_eq!(
            parse_line("FOO=bar"),
            Some(("FOO".to_string(), "bar".to_string()))
        );
        assert_eq!(
            parse_line("export BAZ=qux"),
            Some(("BAZ".to_string(), "qux".to_string()))
        );
        assert_eq!(parse_line("   # comment"), None);
        assert_eq!(parse_line(""), None);
        assert_eq!(parse_line("#KEY=1"), None);
        assert_eq!(parse_line("1BAD=x"), None);
        assert_eq!(parse_line("NO_EQUALS_SIGN"), None);
        assert_eq!(parse_line("=x"), None);
    }

    #[test]
    fn parse_strips_matching_quotes_keeps_inner_hash() {
        assert_eq!(
            parse_line("K=\"v with # hash\""),
            Some(("K".to_string(), "v with # hash".to_string()))
        );
        assert_eq!(
            parse_line("K='single'"),
            Some(("K".to_string(), "single".to_string()))
        );
        // Unmatched quotes are kept literally.
        assert_eq!(
            parse_line("K=\"unterminated"),
            Some(("K".to_string(), "\"unterminated".to_string()))
        );
        // No inline-comment stripping: '#' inside a value is data.
        assert_eq!(
            parse_line("K=a#b"),
            Some(("K".to_string(), "a#b".to_string()))
        );
    }

    #[test]
    fn load_from_keeps_values_in_memory() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let path = dir.join(format!("genesis-dotenv-test-{pid}.env"));
        let name = format!("GENESIS_DOTENV_TEST_{pid}");
        std::fs::write(&path, format!("{name}=first\n{name}=ignored\nBROKEN\n")).unwrap();

        let values = load_from(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(values, BTreeMap::from([(name.clone(), "first".into())]));
        assert!(std::env::var_os(name).is_none());
    }

    #[test]
    fn load_from_missing_file_is_silent_ok() {
        assert!(load_from(Path::new("definitely/does/not/exist.env")).is_empty());
    }
}

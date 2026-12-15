//! Optional `.env` auto-load (dotenv-style) for the CLI entrypoint.
//!
//! Genesis reads LLM provider keys from the process environment only. To avoid
//! exporting them twice, the CLI loads a `.env` file from the current working
//! directory at startup. Rules:
//! - a missing `.env` is fine (keys may come from the shell instead);
//! - existing process env vars always win, `.env` never overrides them;
//! - values are only ever moved into the process env: they are never logged,
//!   serialized, or sent anywhere (invariant 6 still holds), and `.env` is
//!   gitignored so keys never enter the repo.

use std::path::Path;

/// Load `KEY=VALUE` pairs from `.env` in the current directory into the process
/// environment without overriding anything already set. Silent on a missing or
/// unreadable file; malformed lines are skipped (never logged with values).
pub fn load() {
    load_from(Path::new(".env"));
}

/// Same as [`load`], but from an explicit path. Exposed for tests.
pub fn load_from(path: &Path) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    for line in content.lines() {
        if let Some((key, value)) = parse_line(line)
            && std::env::var_os(&key).is_none()
        {
            // SAFETY: called once at process startup from main(), before any
            // worker threads exist, so there is no concurrent env mutation.
            unsafe { std::env::set_var(&key, value) };
        }
    }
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
    fn load_from_sets_missing_and_never_overrides() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("genesis-dotenv-test-{}-a.env", std::process::id()));
        std::fs::write(
            &path,
            "GENESIS_DOTENV_TEST_A=from_file\nGENESIS_DOTENV_TEST_B=file_b\n",
        )
        .unwrap();

        // Pre-existing process env wins over the file.
        // SAFETY: test-only, unique key, set before load_from and removed after;
        // no other test touches this key.
        unsafe { std::env::set_var("GENESIS_DOTENV_TEST_B", "from_env") };

        load_from(&path);

        assert_eq!(
            std::env::var("GENESIS_DOTENV_TEST_A").as_deref(),
            Ok("from_file")
        );
        assert_eq!(
            std::env::var("GENESIS_DOTENV_TEST_B").as_deref(),
            Ok("from_env")
        );

        // SAFETY: same as above; cleanup only.
        unsafe {
            std::env::remove_var("GENESIS_DOTENV_TEST_A");
            std::env::remove_var("GENESIS_DOTENV_TEST_B");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_from_missing_file_is_silent_ok() {
        load_from(Path::new("definitely/does/not/exist.env"));
    }
}

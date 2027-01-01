use crate::StoreError;

/// Maximum length of a path in bytes.
pub const MAX_PATH_LEN: usize = 512;
/// Maximum length of one path segment in bytes.
pub const MAX_SEGMENT_LEN: usize = 128;

/// Validates a file path inside the app folder.
///
/// Accepted paths are relative and slash separated, for example
/// `profile.json` or `courses/rust-101.json`:
///
/// * not empty, at most [`MAX_PATH_LEN`] bytes;
/// * no leading or trailing `/`, no empty segments, no backslashes;
/// * every segment is 1 to [`MAX_SEGMENT_LEN`] bytes of ASCII letters,
///   digits, `.`, `_` and `-`, and does not start with `.` (this rules out
///   `.` and `..` and keeps names free for temporary files).
///
/// The restricted character set is valid on every provider (OneDrive forbids
/// `: * ? " < > |`) and needs no escaping in URLs or Drive queries.
pub fn validate_path(path: &str) -> Result<(), StoreError> {
    if path.is_empty() {
        return Err(StoreError::InvalidPath("empty path".into()));
    }
    if path.len() > MAX_PATH_LEN {
        return Err(StoreError::InvalidPath(format!(
            "path longer than {MAX_PATH_LEN} bytes"
        )));
    }
    if path.starts_with('/') {
        return Err(StoreError::InvalidPath("path must be relative".into()));
    }
    if path.contains('\\') {
        return Err(StoreError::InvalidPath(
            "backslashes are not allowed".into(),
        ));
    }
    for segment in path.split('/') {
        validate_segment(segment)?;
    }
    Ok(())
}

/// Validates a `list` prefix: empty (everything), a path, or a path ending
/// in `/` (a folder). Partial segments such as `courses/ru` are allowed.
pub fn validate_prefix(prefix: &str) -> Result<(), StoreError> {
    if prefix.is_empty() {
        return Ok(());
    }
    let trimmed = prefix.strip_suffix('/').unwrap_or(prefix);
    if trimmed.is_empty() {
        return Err(StoreError::InvalidPath("prefix must be relative".into()));
    }
    validate_path(trimmed)
}

fn validate_segment(segment: &str) -> Result<(), StoreError> {
    if segment.is_empty() {
        return Err(StoreError::InvalidPath("empty path segment".into()));
    }
    if segment.len() > MAX_SEGMENT_LEN {
        return Err(StoreError::InvalidPath(format!(
            "path segment longer than {MAX_SEGMENT_LEN} bytes"
        )));
    }
    if segment.starts_with('.') {
        return Err(StoreError::InvalidPath(
            "path segments must not start with '.'".into(),
        ));
    }
    if let Some(c) = segment
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    {
        return Err(StoreError::InvalidPath(format!(
            "character {c:?} is not allowed"
        )));
    }
    Ok(())
}

/// The folder part of a prefix, used by adapters to start listing deeper
/// than the root: `courses/ru` -> `courses`, `a/b/` -> `a/b`, `x` -> ``.
pub(crate) fn prefix_folder(prefix: &str) -> &str {
    match prefix.rfind('/') {
        Some(i) => &prefix[..i],
        None => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_good_paths() {
        for p in ["profile.json", "courses/rust-101.json", "a/b/c_d.e-f"] {
            validate_path(p).unwrap();
        }
    }

    #[test]
    fn rejects_bad_paths() {
        let long = "a".repeat(MAX_PATH_LEN + 1);
        let long_seg = "a".repeat(MAX_SEGMENT_LEN + 1);
        for p in [
            "",
            "/abs.json",
            "a/../b",
            "..",
            "./a",
            "a//b",
            "a/",
            "a\\b",
            "a b",
            "a:b",
            "é.json",
            ".hidden",
            long.as_str(),
            long_seg.as_str(),
        ] {
            assert!(
                matches!(validate_path(p), Err(StoreError::InvalidPath(_))),
                "{p:?} should be rejected"
            );
        }
    }

    #[test]
    fn prefixes() {
        for p in ["", "courses/", "courses/ru", "profile"] {
            validate_prefix(p).unwrap();
        }
        for p in ["/", "/x", "a//", "../"] {
            assert!(validate_prefix(p).is_err(), "{p:?}");
        }
        assert_eq!(prefix_folder("courses/ru"), "courses");
        assert_eq!(prefix_folder("a/b/"), "a/b");
        assert_eq!(prefix_folder("x"), "");
    }
}

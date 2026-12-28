//! The tags that may still move in a repository whose tags are immutable:
//! `latest` with `config.latest_mutable`, and those a pattern of
//! `config.mutable_tags` matches.
//!
//! A pattern is a tag of any image (`latest`, `10.*`), or an image and a tag
//! as a reference writes them (`team/*:*`, `team/base:10.0`; the image without
//! the repository's name). Both halves are globs over the whole name, in the
//! case written: `*` (also across `/`), `?`, `[…]` and `{a,b}`, as in the tag
//! patterns of image retention.

use forge_core::retention::images::tag_glob;
use forge_db::model::Repository;

/// Most `mutable_tags` a repository may carry.
const MAX_PATTERNS: usize = 100;
/// Longest pattern: more than an image name and a tag need.
const MAX_PATTERN_LEN: usize = 400;

/// Whether `image:tag` may be moved to another manifest in `repo`.
pub(super) fn may_move(repo: &Repository, image: &str, tag: &str) -> bool {
    !repo.immutable_tags()
        || (tag == "latest" && repo.latest_mutable())
        || repo.mutable_tags().iter().any(|p| matches(p, image, tag))
}

/// Whether `pattern` names `image:tag`. One that does not compile
/// ([`normalize`] refuses it) names nothing, so the tag stays immutable.
fn matches(pattern: &str, image: &str, tag: &str) -> bool {
    let is_match = |pattern: &str, name: &str| {
        tag_glob(pattern).is_ok_and(|glob| glob.compile_matcher().is_match(name))
    };
    match pattern.split_once(':') {
        Some((images, tags)) => is_match(images, image) && is_match(tags, tag),
        None => is_match(pattern, tag),
    }
}

/// Validate the `mutable_tags` of a request: trimmed, without duplicates, and
/// each one able to match a tag.
pub fn normalize(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > MAX_PATTERNS {
        return Err(format!("at most {MAX_PATTERNS} mutable_tags are allowed"));
    }
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for pattern in raw {
        let pattern = pattern.trim();
        let refused = |why: String| Err(format!("mutable_tags: {pattern:?} {why}"));
        if pattern.is_empty() || pattern.len() > MAX_PATTERN_LEN {
            return refused(format!("must be 1-{MAX_PATTERN_LEN} bytes long"));
        }
        if pattern.contains(char::is_whitespace) {
            return refused("must not contain spaces".into());
        }
        let (images, tags) = match pattern.split_once(':') {
            Some((images, tags)) => (Some(images), tags),
            None => (None, pattern),
        };
        if images == Some("") || tags.is_empty() || tags.contains(':') {
            return refused("must be a tag or <image>:<tag>".into());
        }
        if tags.contains('/') {
            return refused(match images {
                Some(_) => "has a '/' in its tag".into(),
                None => format!("names an image: add its tags, e.g. \"{pattern}:*\""),
            });
        }
        for glob in images.into_iter().chain([tags]) {
            if let Err(e) = tag_glob(glob) {
                return refused(format!("is not a valid pattern: {e}"));
            }
        }
        if !out.iter().any(|p| p == pattern) {
            out.push(pattern.to_string());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_names_a_tag_of_any_image_or_of_the_images_it_gives() {
        for (pattern, image, tag, expected) in [
            // A tag alone: of every image, over the whole tag, case and all.
            ("10.0", "team/base", "10.0", true),
            ("10.0", "app", "10.0", true),
            ("10.0", "app", "10.0.1", false),
            ("10.*", "app", "10.0.1", true),
            ("10.*", "app", "110.0", false),
            ("{10,11}.0", "app", "11.0", true),
            ("Nightly", "app", "nightly", false),
            // An image and a tag: both have to match; `*` crosses `/`.
            ("team/*:*", "team/base/runtime", "10.0", true),
            ("team/*:*", "team", "10.0", false),
            ("team/*:*", "other/team/app", "10.0", false),
            ("team/base:10.0", "team/base", "10.0", true),
            ("team/base:10.0", "team/base", "11.0", false),
            ("team/base:10.0", "team/base-tools", "10.0", false),
            ("*:edge", "team/base", "edge", true),
            // Stored without validation: names nothing.
            ("[", "app", "[", false),
            ("team/*:[", "team/app", "[", false),
        ] {
            assert_eq!(
                matches(pattern, image, tag),
                expected,
                "{pattern} on {image}:{tag}"
            );
        }
    }

    #[test]
    fn normalize_trims_drops_duplicates_and_refuses_what_matches_no_tag() {
        let list = |patterns: &[&str]| {
            normalize(&patterns.iter().map(|p| p.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(
            list(&[" 10.* ", "team/*:*", "10.*", "{10,11}.0"]).unwrap(),
            ["10.*", "team/*:*", "{10,11}.0"]
        );
        assert_eq!(list(&[]).unwrap(), Vec::<String>::new());
        for (bad, why) in [
            ("", "1-400 bytes"),
            ("  ", "1-400 bytes"),
            ("10.0 11.0", "spaces"),
            (":10.0", "<image>:<tag>"),
            ("team/app:", "<image>:<tag>"),
            ("host:5000/app:1", "<image>:<tag>"),
            ("team/*", "\"team/*:*\""),
            ("team:a/b", "'/' in its tag"),
            ("[", "not a valid pattern"),
            ("team/{a:*", "not a valid pattern"),
        ] {
            let error = list(&[bad]).unwrap_err();
            assert!(error.contains(why), "{bad:?}: {error}");
        }
        assert!(list(&["x".repeat(401).as_str()]).is_err());
        let many: Vec<String> = (0..101).map(|i| i.to_string()).collect();
        assert!(normalize(&many).unwrap_err().contains("at most 100"));
        assert!(normalize(&many[..100]).is_ok());
    }
}

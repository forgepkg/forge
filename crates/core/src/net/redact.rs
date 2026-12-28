//! Upstream URLs as the log and the traces show them.
//!
//! An upstream's URL can hold a secret anywhere but in its host: userinfo, a
//! query (the signature of the object store or CDN a download is redirected
//! to), and the path, where some registries take their token
//! (`https://npm.fury.io/<token>/`). [`UrlRedactor`] writes a URL as its
//! scheme, host and path, and masks in the path what the configured URL (a
//! proxy's `remote_url`, an import's source) has in its own: Forge cannot
//! tell a token from a directory, so every segment of it counts as one, but
//! for the few words of [`STRUCTURE`].
//!
//! `https://npm.fury.io/s3cr3t/left-pad?x=y` is `https://npm.fury.io/***/left-pad`
//! for the `remote_url` `https://npm.fury.io/s3cr3t/`.

use std::sync::Arc;

use percent_encoding::percent_decode_str;
use url::Url;

/// What a segment of the configured URL's path is written as.
const MASK: &str = "***";

/// What an URL that does not parse is written as.
const UNREADABLE: &str = "(unreadable URL)";

/// Path segments that are never a secret: the words the paths of package
/// repositories are built of, kept so that a document's URL stays readable.
const STRUCTURE: &[&str] = &[
    "api",
    "artifactory",
    "debian",
    "docker",
    "index.json",
    "npm",
    "nuget",
    "packages",
    "raw",
    "repository",
    "ubuntu",
    "v1",
    "v2",
    "v3",
];

/// Writes the URLs of one upstream without their secrets.
#[derive(Clone, Default)]
pub struct UrlRedactor {
    /// The segments masked, decoded and lowercase.
    masked: Arc<[String]>,
}

impl UrlRedactor {
    /// The redactor of the upstream configured as `configured_url` (a
    /// proxy's `remote_url`, an import's source). Without one, no path is
    /// masked.
    pub fn of(configured_url: Option<&str>) -> Self {
        let masked = configured_url
            .and_then(|url| Url::parse(url).ok())
            .map(|url| {
                url.path()
                    .split('/')
                    .map(decoded)
                    .filter(|segment| !segment.is_empty() && !STRUCTURE.contains(&&**segment))
                    .collect()
            })
            .unwrap_or_default();
        UrlRedactor { masked }
    }

    /// `url` without userinfo, query and fragment, and with the segments of
    /// its path the configured URL has masked, wherever they are.
    pub fn url(&self, url: &str) -> String {
        match Url::parse(url) {
            Ok(url) if url.has_host() => self.parsed(&url),
            _ => UNREADABLE.to_string(),
        }
    }

    /// [`Self::url`] of a parsed URL.
    pub fn parsed(&self, url: &Url) -> String {
        let mut shown = format!("{}://{}", url.scheme(), url.host_str().unwrap_or_default());
        if let Some(port) = url.port() {
            shown.push_str(&format!(":{port}"));
        }
        let path = url
            .path()
            .split('/')
            .map(|segment| {
                if self.masked.contains(&decoded(segment)) {
                    MASK
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>();
        shown.push_str(&path.join("/"));
        shown
    }

    /// `text` with every URL in it written as [`Self::url`] does: an error
    /// message made from URLs, by a format for one.
    pub fn text(&self, text: &str) -> String {
        let mut shown = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find("://") {
            let scheme = rest[..at]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                .map_or(0, |before| {
                    before + rest[before..].chars().next().map_or(1, char::len_utf8)
                });
            // Up to what no URL holds: a quote or a bracket may be part of
            // it, and a query cut in two would show its second half.
            let end = rest[at..]
                .find(|c: char| c.is_whitespace() || c.is_control() || "\"<>`".contains(c))
                .map_or(rest.len(), |end| at + end);
            // The punctuation of the sentence around it.
            let url = rest[scheme..end].trim_end_matches(|c| ".,:;!?)]}'\\".contains(c));
            shown.push_str(&rest[..scheme]);
            shown.push_str(&self.url(url));
            shown.push_str(&rest[scheme + url.len()..end]);
            rest = &rest[end..];
        }
        shown.push_str(rest);
        shown
    }
}

/// A path segment as it is compared.
fn decoded(segment: &str) -> String {
    percent_decode_str(segment)
        .decode_utf8_lossy()
        .to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_is_shown_without_userinfo_query_and_fragment() {
        let urls = UrlRedactor::default();
        for (url, shown) in [
            (
                "https://user:pw@cdn.example.com/a/b.nupkg?X-Amz-Signature=sig#frag",
                "https://cdn.example.com/a/b.nupkg",
            ),
            ("http://127.0.0.1:8081/x", "http://127.0.0.1:8081/x"),
            ("http://[::1]:8081/x", "http://[::1]:8081/x"),
            ("https://feed.example.com:443", "https://feed.example.com/"),
            ("/login?token=t", UNREADABLE),
            ("not a url", UNREADABLE),
        ] {
            assert_eq!(urls.url(url), shown, "{url}");
        }
    }

    #[test]
    fn the_path_of_the_configured_url_is_masked_wherever_it_is() {
        let urls = UrlRedactor::of(Some("https://nuget.fury.io/S3cr%2Dt/me/v3/index.json"));
        for (url, shown) in [
            (
                "https://nuget.fury.io/S3cr%2Dt/me/v3/index.json",
                "https://nuget.fury.io/***/***/v3/index.json",
            ),
            // Below another base, on another host, written otherwise.
            (
                "https://nuget.fury.io/flat/s3cr-t/left.pad/1.0.0/left.pad.1.0.0.nupkg?a=b",
                "https://nuget.fury.io/flat/***/left.pad/1.0.0/left.pad.1.0.0.nupkg",
            ),
            (
                "https://cdn.fury.io/S3cr-t/left.pad",
                "https://cdn.fury.io/***/left.pad",
            ),
        ] {
            assert_eq!(urls.url(url), shown, "{url}");
        }
        let plain = UrlRedactor::of(Some("https://api.nuget.org/v3/index.json"));
        let url = "https://api.nuget.org/v3-flatcontainer/left.pad/index.json";
        assert_eq!(plain.url(url), url);
    }

    #[test]
    fn the_urls_in_a_text_are_redacted_and_the_text_is_kept() {
        let urls = UrlRedactor::of(Some("https://npm.fury.io/s3cret/"));
        for (text, shown) in [
            (
                "upstream GET https://npm.fury.io/s3cret/a?q=1: error for url (http://u:p@h/x(1)?sig=y)",
                "upstream GET https://npm.fury.io/***/a: error for url (http://h/x(1))",
            ),
            (
                "Failed(\"https://npm.fury.io/s3cret/a?q='x)y,z\"), then é„https://h/?q“",
                "Failed(\"https://npm.fury.io/***/a\"), then é„https://h/",
            ),
            (
                "https://npm.fury.io/s3cret.",
                // Not the segment, but for the sentence's full stop.
                "https://npm.fury.io/***.",
            ),
            ("odd :// text", "odd (unreadable URL) text"),
            ("no URL at all", "no URL at all"),
            ("", ""),
        ] {
            assert_eq!(urls.text(text), shown, "{text}");
        }
    }
}

//! Turning a fetched HTTP response into the signals the detector and the
//! indexer need: headers, cookies, meta tags, script sources, links, text.

use std::collections::HashMap;

use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE, WINDOWS_1252, X_USER_DEFINED};
use scraper::{Html, Selector};
use std::sync::LazyLock;
use url::Url;

/// Max bytes of HTML we run regex patterns over.
const MAX_HTML_FOR_PATTERNS: usize = 512 * 1024;
/// Max bytes of inline script content kept for pattern matching.
const MAX_INLINE_JS: usize = 256 * 1024;
/// Max bytes of visible text kept for full text indexing.
const MAX_TEXT: usize = 16 * 1024;

/// Everything we know about a single fetched page.
#[derive(Debug, Clone)]
pub struct Page {
    pub url: Url,
    pub status: u16,
    /// Lower-cased header name -> values.
    pub headers: HashMap<String, Vec<String>>,
    /// Cookie (name, value) pairs from `Set-Cookie`.
    pub cookies: Vec<(String, String)>,
    /// The full HTML (as read, up to the crawler's body limit). Regex `html`
    /// patterns see only [`Page::html_for_patterns`].
    pub html: String,
    pub title: String,
    pub description: String,
    pub language: String,
    /// Visible text, whitespace-collapsed and truncated.
    pub text: String,
    /// Lower-cased meta name/property/http-equiv -> content.
    pub meta: Vec<(String, String)>,
    /// Absolute URLs of `<script src>`.
    pub script_srcs: Vec<String>,
    /// Concatenated inline `<script>` bodies.
    pub inline_js: String,
    /// Concatenated inline `<style>` bodies.
    pub inline_css: String,
    /// Absolute http(s) links found in `<a href>`, without fragments.
    pub links: Vec<Url>,
}

macro_rules! sel {
    ($name:ident, $css:expr) => {
        static $name: LazyLock<Selector> = LazyLock::new(|| Selector::parse($css).unwrap());
    };
}
sel!(SEL_TITLE, "title");
sel!(SEL_META, "meta");
sel!(SEL_SCRIPT, "script");
sel!(SEL_A, "a[href]");
sel!(SEL_HTML, "html");
sel!(SEL_BASE, "base[href]");
sel!(SEL_BODY, "body");
sel!(SEL_STYLE, "style");

impl Page {
    /// The start of the HTML that regex `html` patterns run against. The
    /// full document is still used for the DOM and `dom` rules, so elements
    /// past this point (e.g. a framework's data `<script>` at the end of a
    /// large page) are not missed.
    pub fn html_for_patterns(&self) -> &str {
        let mut cut = self.html.len().min(MAX_HTML_FOR_PATTERNS);
        while !self.html.is_char_boundary(cut) {
            cut -= 1;
        }
        &self.html[..cut]
    }

    /// Build a page from response parts. This is CPU bound and synchronous; the
    /// parsed DOM is dropped before returning so the result is `Send`.
    pub fn from_parts(
        url: Url,
        status: u16,
        headers: HashMap<String, Vec<String>>,
        body: &str,
    ) -> Page {
        Self::parse(url, status, headers, body).0
    }

    /// Like [`Page::from_parts`], but also returns the parsed DOM so it can be
    /// reused (e.g. by the detector's `dom` rules) instead of parsing twice.
    /// `Html` is not `Send`: use it before the next `.await`.
    pub fn parse(
        url: Url,
        status: u16,
        headers: HashMap<String, Vec<String>>,
        body: &str,
    ) -> (Page, Html) {
        let cookies = headers
            .get("set-cookie")
            .map(|vals| vals.iter().filter_map(|v| parse_set_cookie(v)).collect())
            .unwrap_or_default();

        let doc = Html::parse_document(body);

        let base = doc
            .select(&SEL_BASE)
            .next()
            .and_then(|b| b.value().attr("href"))
            .and_then(|h| url.join(h).ok())
            .unwrap_or_else(|| url.clone());

        let title = doc
            .select(&SEL_TITLE)
            .next()
            .map(|t| collapse_ws(&t.text().collect::<String>()))
            .unwrap_or_default();

        let language = doc
            .select(&SEL_HTML)
            .next()
            .and_then(|h| h.value().attr("lang"))
            .map(|l| l.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let mut meta = Vec::new();
        for m in doc.select(&SEL_META) {
            let v = m.value();
            let key = v
                .attr("name")
                .or_else(|| v.attr("property"))
                .or_else(|| v.attr("http-equiv"));
            if let (Some(k), Some(c)) = (key, v.attr("content")) {
                meta.push((k.trim().to_ascii_lowercase(), c.trim().to_string()));
            }
        }
        let description = meta
            .iter()
            .find(|(k, _)| k == "description" || k == "og:description")
            .map(|(_, v)| collapse_ws(v))
            .unwrap_or_default();

        let mut script_srcs = Vec::new();
        let mut inline_js = String::new();
        for s in doc.select(&SEL_SCRIPT) {
            if let Some(src) = s.value().attr("src") {
                if let Ok(u) = base.join(src.trim()) {
                    script_srcs.push(u.to_string());
                }
            } else if inline_js.len() < MAX_INLINE_JS {
                for t in s.text() {
                    inline_js.push_str(t);
                }
                inline_js.push('\n');
            }
        }
        truncate_at_char(&mut inline_js, MAX_INLINE_JS);

        let mut inline_css = String::new();
        for s in doc.select(&SEL_STYLE) {
            if inline_css.len() >= MAX_INLINE_JS {
                break;
            }
            inline_css.extend(s.text());
            inline_css.push('\n');
        }
        truncate_at_char(&mut inline_css, MAX_INLINE_JS);

        let mut links = Vec::new();
        for a in doc.select(&SEL_A) {
            let href = a.value().attr("href").unwrap_or_default().trim();
            if href.is_empty()
                || href.starts_with('#')
                || href.starts_with("javascript:")
                || href.starts_with("mailto:")
                || href.starts_with("tel:")
            {
                continue;
            }
            if let Ok(mut u) = base.join(href)
                && matches!(u.scheme(), "http" | "https")
                && u.host_str().is_some()
            {
                u.set_fragment(None);
                links.push(u);
            }
        }

        let text = doc
            .select(&SEL_BODY)
            .next()
            .map(|b| {
                let mut out = String::new();
                for node in b.descendants() {
                    if let Some(t) = node.value().as_text() {
                        // Skip text inside <script>/<style>/<noscript>.
                        let in_code = node
                            .parent()
                            .and_then(|p| p.value().as_element())
                            .is_some_and(|e| {
                                matches!(e.name(), "script" | "style" | "noscript" | "template")
                            });
                        if !in_code {
                            out.push_str(t);
                            out.push(' ');
                            if out.len() > MAX_TEXT * 2 {
                                break;
                            }
                        }
                    }
                }
                let mut out = collapse_ws(&out);
                truncate_at_char(&mut out, MAX_TEXT);
                out
            })
            .unwrap_or_default();

        let html = body.to_string();

        let page = Page {
            url,
            status,
            headers,
            cookies,
            html,
            title,
            description,
            language,
            text,
            meta,
            script_srcs,
            inline_js,
            inline_css,
            links,
        };
        (page, doc)
    }
}

/// Decode an HTML response body to text the way browsers do: a byte order
/// mark wins, then the `charset` of the Content-Type header, then a `<meta>`
/// charset near the top of the document, and otherwise UTF-8. Invalid bytes
/// become U+FFFD.
pub fn decode_html(bytes: &[u8], content_type: &str) -> String {
    let encoding = header_charset(content_type)
        .or_else(|| meta_charset(&bytes[..bytes.len().min(1024)]))
        .unwrap_or(UTF_8);
    // `decode` sniffs for a BOM first and lets it override `encoding`.
    let (text, _, _) = encoding.decode(bytes);
    text.into_owned()
}

/// The `charset` parameter of a Content-Type value, if it names a known encoding.
fn header_charset(content_type: &str) -> Option<&'static Encoding> {
    content_type.split(';').skip(1).find_map(|param| {
        let (key, value) = param.split_once('=')?;
        if !key.trim().eq_ignore_ascii_case("charset") {
            return None;
        }
        let label = value.trim().trim_matches(|c| c == '"' || c == '\'');
        Encoding::for_label(label.as_bytes())
    })
}

/// The charset declared by a `<meta charset>` or `<meta http-equiv>` tag in
/// `head` (the start of the document).
fn meta_charset(head: &[u8]) -> Option<&'static Encoding> {
    let lower = head.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = find(&lower[from..], b"charset") {
        let at = from + i;
        from = at + 7;
        // Only inside a <meta …> tag.
        let Some(lt) = lower[..at].iter().rposition(|&b| b == b'<') else {
            continue;
        };
        if !lower[lt..].starts_with(b"<meta") || lower[lt..at].contains(&b'>') {
            continue;
        }
        let rest = &lower[from..];
        let rest = &rest[rest.iter().take_while(|b| b.is_ascii_whitespace()).count()..];
        let Some(rest) = rest.strip_prefix(b"=") else {
            continue;
        };
        let rest = &rest[rest.iter().take_while(|b| b.is_ascii_whitespace()).count()..];
        let rest = rest
            .strip_prefix(b"\"")
            .or_else(|| rest.strip_prefix(b"'"))
            .unwrap_or(rest);
        let end = rest
            .iter()
            .position(|&b| {
                matches!(b, b'"' | b'\'' | b';' | b'>' | b'/') || b.is_ascii_whitespace()
            })
            .unwrap_or(rest.len());
        let Some(encoding) = Encoding::for_label(&rest[..end]) else {
            continue;
        };
        // As in browsers: a document that can be read this far as ASCII is
        // not UTF-16, and x-user-defined means windows-1252.
        return Some(if encoding == UTF_16LE || encoding == UTF_16BE {
            UTF_8
        } else if encoding == X_USER_DEFINED {
            WINDOWS_1252
        } else {
            encoding
        });
    }
    None
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_set_cookie(v: &str) -> Option<(String, String)> {
    let first = v.split(';').next()?;
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), value.trim().to_string()))
}

pub fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn truncate_at_char(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_signals() {
        let html = r#"<!doctype html><html lang="en-US"><head>
            <title>  Hello
               World </title>
            <meta name="generator" content="WordPress 6.4">
            <meta property="og:description" content="A test site">
            <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
            <script>window.dataLayer = [];</script>
            <style>.x{}</style>
            </head><body><h1>Hi there</h1><script>var hidden=1</script>
            <a href="/about#team">About</a> <a href="https://other.example/x">x</a>
            <a href="mailto:a@b">mail</a></body></html>"#;
        let mut headers = HashMap::new();
        headers.insert("set-cookie".into(), vec!["PHPSESSID=abc; path=/".into()]);
        let p = Page::from_parts(
            Url::parse("https://site.example/").unwrap(),
            200,
            headers,
            html,
        );
        assert_eq!(p.title, "Hello World");
        assert_eq!(p.language, "en-us");
        assert_eq!(p.description, "A test site");
        assert_eq!(
            p.cookies,
            vec![("PHPSESSID".to_string(), "abc".to_string())]
        );
        assert_eq!(
            p.script_srcs,
            vec!["https://site.example/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"]
        );
        assert!(p.inline_js.contains("dataLayer"));
        assert!(p.inline_css.contains(".x{}"));
        assert_eq!(p.links.len(), 2);
        assert_eq!(p.links[0].as_str(), "https://site.example/about");
        assert_eq!(p.text, "Hi there About x mail");
    }

    #[test]
    fn decodes_charset_from_content_type() {
        // "Привет" in windows-1251.
        let body = b"<html><body>\xcf\xf0\xe8\xe2\xe5\xf2</body></html>";
        let text = decode_html(body, "text/html; charset=windows-1251");
        assert!(text.contains("Привет"), "{text}");
        let quoted = decode_html(body, "text/html; Charset=\"Windows-1251\"");
        assert!(quoted.contains("Привет"), "{quoted}");
    }

    #[test]
    fn decodes_charset_from_meta() {
        // "日本" in Shift_JIS.
        let body =
            b"<html><head><meta charset=\"Shift_JIS\"></head><body>\x93\xfa\x96\x7b</body></html>";
        assert!(decode_html(body, "text/html").contains("日本"));
        let body = b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=iso-8859-1\"><p>caf\xe9";
        assert!(decode_html(body, "").contains("café"));
    }

    #[test]
    fn charset_precedence_and_defaults() {
        // A BOM beats the header, the header beats <meta>.
        let bom = b"\xef\xbb\xbf<p>caf\xc3\xa9</p>";
        assert!(decode_html(bom, "text/html; charset=iso-8859-1").contains("café"));
        let body = b"<meta charset=\"shift_jis\"><p>caf\xe9";
        assert!(decode_html(body, "text/html; charset=iso-8859-1").contains("café"));
        // No label at all: UTF-8, with invalid bytes replaced, not dropped.
        assert!(decode_html("<p>café".as_bytes(), "text/html").contains("café"));
        assert!(decode_html(b"<p>a\xffb", "text/html").contains("a\u{fffd}b"));
        // Unknown labels and a <meta> claiming UTF-16 fall back to UTF-8.
        assert!(decode_html("<p>café".as_bytes(), "text/html; charset=bogus").contains("café"));
        assert!(decode_html("<meta charset=utf-16><p>café".as_bytes(), "").contains("café"));
    }
}

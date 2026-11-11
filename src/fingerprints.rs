//! Technology fingerprint rules.
//!
//! Rules are stored as JSON (see `data/technologies.json`) and compiled once at
//! startup. The rule format is intentionally close to the well known
//! Wappalyzer convention so it is easy to extend:
//!
//! ```json
//! "WordPress": {
//!   "cats": ["CMS", "Blogs"],
//!   "website": "https://wordpress.org",
//!   "meta":    { "generator": "^WordPress ?([\\d.]+)?\\;version:\\1" },
//!   "scripts": ["/wp-(?:content|includes)/"],
//!   "html":    ["<link[^>]+/wp-content/"],
//!   "headers": { "link": "rel=\"https://api\\.w\\.org/\"" },
//!   "cookies": { "wordpress_*": "" },
//!   "implies": ["PHP", "MySQL"]
//! }
//! ```
//!
//! Every pattern is a regular expression (matched case-insensitively) that may be
//! followed by `\;`-separated modifiers:
//!   * `\;version:\1`    – build a version string from capture groups; the
//!     ternary form `\1?found:missing` is supported too
//!   * `\;confidence:50` – how much this single match contributes (default 100)
//!
//! Besides the fields above, a technology can have:
//!   * `inlineJs` – patterns matched against inline `<script>` contents
//!   * `text`     – patterns matched against the page's visible text
//!   * `css`      – patterns matched against inline `<style>` contents
//!   * `dom`      – CSS selectors, either a list (element exists) or a map of
//!     `selector -> {"exists": "", "attributes": {"href": "pattern"}, "text": "pattern"}`
//!   * `requires` / `requiresCategory` – only report this technology when one
//!     of these technologies / categories was detected too
//!   * `excludes` – technologies that cannot co-exist with this one
//!
//! `implies` entries may carry a confidence: `"PHP\;confidence:75"`.

use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

use anyhow::{Context, Result, anyhow, bail};
use regex::{Regex, RegexBuilder};
use scraper::Selector;
use serde::Deserialize;

/// techscan's own hand-written rules (~300 technologies).
pub const CORE_RULES: &str = include_str!("../data/technologies.json");

/// The default rule set: the community-maintained Wappalyzer rules
/// (<https://github.com/enthec/webappanalyzer>, GPL-3.0) converted with
/// `techscan import-wappalyzer` and merged with [`CORE_RULES`]. Regenerate it
/// with `scripts/update-rules.sh`; see `data/README.md`.
pub const BUNDLED_RULES: &str = include_str!("../data/wappalyzer.json");

#[derive(Debug, Deserialize)]
struct RawRules {
    technologies: BTreeMap<String, RawTech>,
}

/// A value that may be written either as a single string or a list of strings.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl Default for OneOrMany {
    fn default() -> Self {
        OneOrMany::Many(Vec::new())
    }
}

impl OneOrMany {
    pub(crate) fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct RawTech {
    cats: Vec<String>,
    website: Option<String>,
    description: Option<String>,
    html: OneOrMany,
    scripts: OneOrMany,
    #[serde(rename = "inlineJs")]
    inline_js: OneOrMany,
    url: OneOrMany,
    headers: BTreeMap<String, String>,
    cookies: BTreeMap<String, String>,
    meta: BTreeMap<String, OneOrMany>,
    text: OneOrMany,
    css: OneOrMany,
    dom: Option<RawDom>,
    implies: OneOrMany,
    excludes: OneOrMany,
    requires: OneOrMany,
    #[serde(rename = "requiresCategory")]
    requires_category: OneOrMany,
}

/// `dom` is either a list of selectors or a map of selector -> checks.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawDom {
    Selectors(OneOrMany),
    Checks(BTreeMap<String, RawDomCheck>),
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(crate) struct RawDomCheck {
    pub exists: Option<serde_json::Value>,
    pub attributes: BTreeMap<String, String>,
    pub text: Option<String>,
    /// JavaScript properties of the element; needs a browser, so ignored.
    pub properties: Option<serde_json::Value>,
}

/// The compiled regular expression. Patterns are compiled with the linear
/// time `regex` crate; only patterns it rejects (look-around, which some
/// Wappalyzer rules use) fall back to the backtracking `fancy-regex`.
#[derive(Debug, Clone)]
pub enum Engine {
    Std(Regex),
    Fancy(Box<fancy_regex::Regex>),
}

/// A single compiled pattern with its modifiers.
#[derive(Debug, Clone)]
pub struct Pattern {
    pub regex: Engine,
    /// The regular expression source, without modifiers.
    pub source: String,
    /// Version template such as `\1` or `\1.\2`.
    pub version: Option<String>,
    pub confidence: u8,
}

impl Pattern {
    pub fn parse(src: &str) -> Result<Self> {
        let mut parts = src.split("\\;");
        let re_src = parts.next().unwrap_or_default();
        let mut version = None;
        let mut confidence = 100u8;
        for modifier in parts {
            if let Some(v) = modifier.strip_prefix("version:") {
                version = Some(v.to_string());
            } else if let Some(c) = modifier.strip_prefix("confidence:") {
                confidence = c
                    .trim()
                    .parse()
                    .with_context(|| format!("bad confidence in pattern {src:?}"))?;
            } else {
                bail!("unknown pattern modifier {modifier:?} in {src:?}");
            }
        }
        let regex = match RegexBuilder::new(re_src)
            .case_insensitive(true)
            .size_limit(1 << 22)
            .build()
        {
            Ok(r) => Engine::Std(r),
            Err(std_err) => {
                let fancy = fancy_regex::RegexBuilder::new(&format!("(?i){re_src}"))
                    .backtrack_limit(100_000)
                    .build()
                    .map_err(|e| {
                        anyhow!("invalid regex {re_src:?}: {e} (regex crate: {std_err})")
                    })?;
                Engine::Fancy(Box::new(fancy))
            }
        };
        Ok(Pattern {
            regex,
            source: re_src.to_string(),
            version,
            confidence,
        })
    }

    /// Capture groups of the first match (group 0 first), if any.
    fn captures<'h>(&self, haystack: &'h str) -> Option<Vec<Option<&'h str>>> {
        match &self.regex {
            Engine::Std(r) => {
                let c = r.captures(haystack)?;
                Some(c.iter().map(|m| m.map(|m| m.as_str())).collect())
            }
            Engine::Fancy(r) => {
                let c = r.captures(haystack).ok()??;
                Some(c.iter().map(|m| m.map(|m| m.as_str())).collect())
            }
        }
    }

    pub fn is_match(&self, haystack: &str) -> bool {
        match &self.regex {
            Engine::Std(r) => r.is_match(haystack),
            // A pattern that hits the backtrack limit counts as no match.
            Engine::Fancy(r) => r.is_match(haystack).unwrap_or(false),
        }
    }

    /// Try to match `haystack`. On success returns the extracted version
    /// (possibly empty).
    pub fn matches(&self, haystack: &str) -> Option<String> {
        let Some(template) = &self.version else {
            return self.is_match(haystack).then(String::new);
        };
        let groups = self.captures(haystack)?;
        Some(clean_version(&expand_version(template, &groups)))
    }
}

/// Expand a version template: `\N?a:b` becomes `a` if group N matched
/// (non-empty) and `b` otherwise, then `\N` becomes the group's text.
fn expand_version(template: &str, groups: &[Option<&str>]) -> String {
    static TERNARY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\\(\d)\?([^:]*):(.*)$").unwrap());
    let group = |d: &str| {
        d.parse::<usize>()
            .ok()
            .and_then(|i| groups.get(i).copied().flatten())
            .unwrap_or("")
    };
    let template = TERNARY.replace(template, |t: &regex::Captures| {
        if group(&t[1]).is_empty() {
            t[3].to_string()
        } else {
            t[2].to_string()
        }
    });
    let mut out = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(d) = chars.peek().copied().filter(char::is_ascii_digit)
        {
            chars.next();
            out.push_str(group(&d.to_string()));
            continue;
        }
        out.push(c);
    }
    out
}

/// Keep only something that looks like a version number.
fn clean_version(v: &str) -> String {
    let v = v
        .trim()
        .trim_matches(|c: char| c == '.' || c == '-' || c == '_');
    if v.len() > 24 || !v.chars().any(|c| c.is_ascii_digit()) {
        return String::new();
    }
    v.to_string()
}

/// Display order of categories: what a site is *built with* first, incidental
/// signals last. Unlisted categories sort between the two groups.
const CATEGORY_ORDER: &[&str] = &[
    "CMS",
    "Ecommerce",
    "Website builders",
    "Headless CMS",
    "Blogs",
    "Wikis",
    "Message boards",
    "LMS",
    "Web frameworks",
    "JavaScript frameworks",
    "Static site generators",
    "Documentation",
    "Page builders",
    "UI frameworks",
    "JavaScript libraries",
    "JavaScript graphics",
    "Build tools",
    "Programming languages",
    "Databases",
    "Web servers",
    "Reverse proxies",
    "Caching",
    "CDN",
    "PaaS",
    "Hosting",
    "Operating systems",
];
const CATEGORY_LAST: &[&str] = &["Security", "Miscellaneous"];

/// Sort key for a category name (lower = more important).
pub fn category_rank(category: &str) -> usize {
    if let Some(i) = CATEGORY_ORDER
        .iter()
        .position(|c| c.eq_ignore_ascii_case(category))
    {
        i
    } else if let Some(i) = CATEGORY_LAST
        .iter()
        .position(|c| c.eq_ignore_ascii_case(category))
    {
        1000 + i
    } else {
        500
    }
}

/// Sort key for a technology given its categories: its most important one.
pub fn tech_rank(categories: &[String]) -> usize {
    categories
        .iter()
        .map(|c| category_rank(c))
        .min()
        .unwrap_or(500)
}

/// How a cookie name is matched.
#[derive(Debug, Clone)]
pub enum NameMatcher {
    Exact(String),
    Prefix(String),
}

impl NameMatcher {
    fn new(name: &str) -> Self {
        let name = name.to_ascii_lowercase();
        match name.strip_suffix('*') {
            Some(prefix) => NameMatcher::Prefix(prefix.to_string()),
            None => NameMatcher::Exact(name),
        }
    }

    pub fn is_match(&self, candidate: &str) -> bool {
        let candidate = candidate.to_ascii_lowercase();
        match self {
            NameMatcher::Exact(n) => &candidate == n,
            NameMatcher::Prefix(p) => candidate.starts_with(p.as_str()),
        }
    }
}

/// What a `dom` rule checks on the elements its selector matches.
#[derive(Debug, Clone)]
pub enum DomCheck {
    /// The element exists (the pattern only carries a confidence).
    Exists(Pattern),
    /// An attribute value matches.
    Attribute(String, Pattern),
    /// The element's text matches.
    Text(Pattern),
}

#[derive(Debug, Clone)]
pub struct DomRule {
    pub selector: Selector,
    /// Per alternative, lower-cased strings that must all occur in the raw
    /// HTML for the selector to have any chance of matching (see
    /// [`selector_literals`]); lets the detector skip most selectors cheaply.
    pub literals: Vec<Vec<String>>,
    pub checks: Vec<DomCheck>,
}

/// An implied technology and the confidence the implication carries.
#[derive(Debug, Clone)]
pub struct Implied {
    pub name: String,
    pub confidence: u8,
    /// A fixed version implied for the target, e.g. `Magento\;version:2`.
    pub version: Option<String>,
}

/// Parse a CSS selector the way the detector will use it.
pub fn parse_selector(sel: &str) -> Result<Selector> {
    Selector::parse(sel).map_err(|e| anyhow!("invalid selector {sel:?}: {e:?}"))
}

/// Literal strings a selector needs in the HTML source (attribute names,
/// quoted attribute values, ids and classes), per alternative of a selector
/// list: `a, b` can only match if all literals of `a` or all of `b` occur.
/// Anything inside parentheses (`:not(...)`, `:is(...)`) is ignored. An empty
/// result means "no usable literals": the selector is always evaluated.
pub fn selector_literals(sel: &str) -> Vec<Vec<String>> {
    let ident = |chars: &[char], mut i: usize| {
        let start = i;
        while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '-' || chars[i] == '_')
        {
            i += 1;
        }
        (chars[start..i].iter().collect::<String>(), i)
    };
    let usable = |l: &String| l.len() >= 3 && !l.contains(['&', '\\']);
    let chars: Vec<char> = sel.chars().collect();
    let mut alternatives: Vec<Vec<String>> = vec![Vec::new()];
    let mut in_brackets = false;
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let mut found = None;
        match chars[i] {
            q @ ('"' | '\'') => {
                let start = i + 1;
                i = start;
                while i < chars.len() && chars[i] != q {
                    i += 1;
                }
                found = Some(chars[start..i.min(chars.len())].iter().collect());
                i += 1;
            }
            '(' => {
                depth += 1;
                i += 1;
            }
            ')' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            ',' if depth == 0 && !in_brackets => {
                alternatives.push(Vec::new());
                i += 1;
            }
            '[' => {
                in_brackets = true;
                let (name, next) = ident(&chars, i + 1);
                found = Some(name);
                i = next;
            }
            ']' => {
                in_brackets = false;
                i += 1;
            }
            '#' | '.' if !in_brackets => {
                let (name, next) = ident(&chars, i + 1);
                found = Some(name);
                i = next;
            }
            _ => i += 1,
        }
        if let Some(l) = found
            && depth == 0
            && usable(&l)
        {
            alternatives
                .last_mut()
                .expect("non-empty")
                .push(l.to_lowercase());
        }
    }
    if alternatives.iter().any(Vec::is_empty) {
        return Vec::new();
    }
    alternatives
}

pub(crate) fn compile_dom(raw: RawDom) -> Result<Vec<DomRule>> {
    let mut rules = Vec::new();
    match raw {
        RawDom::Selectors(list) => {
            for sel in list.into_vec() {
                rules.push(DomRule {
                    selector: parse_selector(&sel)?,
                    literals: selector_literals(&sel),
                    checks: vec![DomCheck::Exists(Pattern::parse("")?)],
                });
            }
        }
        RawDom::Checks(map) => {
            for (sel, check) in map {
                let mut checks = Vec::new();
                if let Some(e) = &check.exists {
                    checks.push(DomCheck::Exists(Pattern::parse(e.as_str().unwrap_or(""))?));
                }
                for (attr, p) in &check.attributes {
                    checks.push(DomCheck::Attribute(
                        attr.to_ascii_lowercase(),
                        Pattern::parse(p)?,
                    ));
                }
                if let Some(t) = &check.text {
                    checks.push(DomCheck::Text(Pattern::parse(t)?));
                }
                // Only `properties` (JavaScript) checks: not detectable statically.
                if checks.is_empty() {
                    continue;
                }
                rules.push(DomRule {
                    selector: parse_selector(&sel)?,
                    literals: selector_literals(&sel),
                    checks,
                });
            }
        }
    }
    Ok(rules)
}

fn parse_implied(s: &str) -> Result<Implied> {
    let mut parts = s.split("\\;");
    let name = parts.next().unwrap_or_default().trim().to_string();
    let mut confidence = 100;
    let mut version = None;
    for m in parts {
        if let Some(c) = m.strip_prefix("confidence:") {
            confidence = c
                .trim()
                .parse()
                .with_context(|| format!("bad implies {s:?}"))?;
        } else if let Some(v) = m.strip_prefix("version:") {
            version = Some(v.trim().to_string()).filter(|v| !v.is_empty());
        } else {
            bail!("unknown implies modifier in {s:?}");
        }
    }
    Ok(Implied {
        name,
        confidence,
        version,
    })
}

/// A fully compiled technology definition.
#[derive(Debug, Clone)]
pub struct Technology {
    pub name: String,
    pub categories: Vec<String>,
    pub website: Option<String>,
    pub description: Option<String>,
    pub html: Vec<Pattern>,
    pub scripts: Vec<Pattern>,
    pub inline_js: Vec<Pattern>,
    pub url: Vec<Pattern>,
    /// Lower-cased header name -> pattern on its value.
    pub headers: Vec<(String, Pattern)>,
    pub cookies: Vec<(NameMatcher, Pattern)>,
    /// Lower-cased meta `name`/`property` -> pattern on its content.
    pub meta: Vec<(String, Pattern)>,
    pub text: Vec<Pattern>,
    pub css: Vec<Pattern>,
    pub dom: Vec<DomRule>,
    pub implies: Vec<Implied>,
    pub excludes: Vec<String>,
    pub requires: Vec<String>,
    pub requires_category: Vec<String>,
}

/// The compiled rule set.
#[derive(Debug, Clone)]
pub struct RuleSet {
    pub technologies: Vec<Technology>,
    index: HashMap<String, usize>,
}

impl RuleSet {
    /// The bundled Wappalyzer-derived rule set (~7,700 technologies).
    pub fn load_default() -> Result<Self> {
        Self::from_json(BUNDLED_RULES)
    }

    /// Only techscan's own rules (~300 technologies): faster to load.
    pub fn load_core() -> Result<Self> {
        Self::from_json(CORE_RULES)
    }

    /// Resolve a `--rules` value: `bundled` (the default), `core`, or a path.
    pub fn load(spec: Option<&std::path::Path>) -> Result<Self> {
        match spec.and_then(|p| p.to_str()) {
            None | Some("bundled") | Some("default") => Self::load_default(),
            Some("core") => Self::load_core(),
            Some(_) => Self::load_file(spec.expect("checked")),
        }
    }

    pub fn load_file(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading rules from {}", path.display()))?;
        Self::from_json(&text)
    }

    pub fn from_json(json: &str) -> Result<Self> {
        let raw: RawRules = serde_json::from_str(json).context("parsing technology rules")?;
        let mut technologies = Vec::with_capacity(raw.technologies.len());
        for (name, t) in raw.technologies {
            let ctx = |kind: &str| format!("technology {name:?}, {kind} pattern");
            let compile_list = |list: OneOrMany, kind: &str| -> Result<Vec<Pattern>> {
                list.into_vec()
                    .iter()
                    .map(|p| Pattern::parse(p).with_context(|| ctx(kind)))
                    .collect()
            };
            let html = compile_list(t.html, "html")?;
            let scripts = compile_list(t.scripts, "scripts")?;
            let inline_js = compile_list(t.inline_js, "inlineJs")?;
            let url = compile_list(t.url, "url")?;
            let headers = t
                .headers
                .iter()
                .map(|(k, v)| {
                    Ok((
                        k.to_ascii_lowercase(),
                        Pattern::parse(v).with_context(|| ctx("header"))?,
                    ))
                })
                .collect::<Result<_>>()?;
            let cookies = t
                .cookies
                .iter()
                .map(|(k, v)| {
                    Ok((
                        NameMatcher::new(k),
                        Pattern::parse(v).with_context(|| ctx("cookie"))?,
                    ))
                })
                .collect::<Result<_>>()?;
            let mut meta = Vec::new();
            for (k, v) in t.meta {
                for p in v.into_vec() {
                    meta.push((
                        k.to_ascii_lowercase(),
                        Pattern::parse(&p).with_context(|| ctx("meta"))?,
                    ));
                }
            }
            let text = compile_list(t.text, "text")?;
            let css = compile_list(t.css, "css")?;
            let dom = match t.dom {
                Some(d) => compile_dom(d).with_context(|| ctx("dom"))?,
                None => Vec::new(),
            };
            let implies = t
                .implies
                .into_vec()
                .iter()
                .map(|i| parse_implied(i))
                .collect::<Result<_>>()?;
            technologies.push(Technology {
                name,
                categories: t.cats,
                website: t.website,
                description: t.description,
                html,
                scripts,
                inline_js,
                url,
                headers,
                cookies,
                meta,
                text,
                css,
                dom,
                implies,
                excludes: t.excludes.into_vec(),
                requires: t.requires.into_vec(),
                requires_category: t.requires_category.into_vec(),
            });
        }
        let index = technologies
            .iter()
            .enumerate()
            .map(|(i, t)| (t.name.to_lowercase(), i))
            .collect();
        let set = RuleSet {
            technologies,
            index,
        };
        set.validate()?;
        Ok(set)
    }

    fn validate(&self) -> Result<()> {
        for t in &self.technologies {
            if t.categories.is_empty() {
                bail!("technology {:?} has no categories", t.name);
            }
            let referenced = t
                .implies
                .iter()
                .map(|i| &i.name)
                .chain(&t.excludes)
                .chain(&t.requires);
            for i in referenced {
                if self.get(i).is_none() {
                    bail!(
                        "technology {:?} references unknown technology {:?}",
                        t.name,
                        i
                    );
                }
            }
        }
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Technology> {
        self.index
            .get(&name.to_lowercase())
            .map(|&i| &self.technologies[i])
    }

    /// All distinct categories, sorted.
    pub fn categories(&self) -> Vec<String> {
        let mut cats: Vec<String> = self
            .technologies
            .iter()
            .flat_map(|t| t.categories.iter().cloned())
            .collect();
        cats.sort();
        cats.dedup();
        cats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_rules_compile() {
        let rules = RuleSet::load_default().unwrap();
        assert!(
            rules.technologies.len() > 7000,
            "{}",
            rules.technologies.len()
        );
        for name in [
            "WordPress",
            "Next.js",
            "Shopify",
            "Nginx",
            "Cloudflare",
            "React",
        ] {
            assert!(rules.get(name).is_some(), "{name}");
        }
        // Built-in patterns were merged into the shared technologies.
        assert!(
            rules
                .get("next.js")
                .unwrap()
                .scripts
                .iter()
                .any(|p| p.source == "/_next/static/")
        );
    }

    #[test]
    fn core_rules_compile() {
        let rules = RuleSet::load_core().unwrap();
        assert!(
            rules.technologies.len() > 100,
            "{}",
            rules.technologies.len()
        );
        assert!(rules.get("wordpress").is_some());
        assert!(rules.categories().contains(&"CMS".to_string()));
    }

    #[test]
    fn version_extraction() {
        let p = Pattern::parse(r"^WordPress ?([\d.]+)?\;version:\1").unwrap();
        assert_eq!(p.matches("WordPress 6.4.2").as_deref(), Some("6.4.2"));
        assert_eq!(p.matches("WordPress").as_deref(), Some(""));
        assert_eq!(p.matches("Joomla"), None);

        let p =
            Pattern::parse(r"jquery[.-]([\d.]+)(?:\.min)?\.js\;version:\1\;confidence:80").unwrap();
        assert_eq!(p.confidence, 80);
        assert_eq!(
            p.matches("/js/jquery-3.7.1.min.js").as_deref(),
            Some("3.7.1")
        );
    }

    #[test]
    fn version_ternary() {
        let p = Pattern::parse(r"jquery(-migrate)?\;version:\1?migrate:core").unwrap();
        // clean_version drops non-numeric versions, so check expansion directly.
        let caps = p.captures("jquery-migrate").unwrap();
        assert_eq!(expand_version(r"\1?migrate:core", &caps), "migrate");
        let caps = p.captures("jquery").unwrap();
        assert_eq!(expand_version(r"\1?migrate:core", &caps), "core");
        // Look-around falls back to fancy-regex.
        let p = Pattern::parse(r"leaflet\.js(?!.+shopify)\;confidence:50").unwrap();
        assert!(matches!(p.regex, Engine::Fancy(_)));
        assert!(p.is_match("/LEAFLET.js?x"));
        assert!(!p.is_match("/leaflet.js?from=shopify"));
        assert!(Pattern::parse("(unclosed").is_err());
        let p = Pattern::parse(r"v(\d+)(?:\.(\d+))?\;version:\1.\2").unwrap();
        assert_eq!(p.matches("v4.2").as_deref(), Some("4.2"));
        assert_eq!(p.matches("v4").as_deref(), Some("4"));
    }

    #[test]
    fn selector_literal_extraction() {
        assert_eq!(
            selector_literals("link[rel=stylesheet][href*='/wp-content/']"),
            vec![vec!["rel", "href", "/wp-content/"]]
        );
        assert_eq!(
            selector_literals("div#app-root > span.foo-bar"),
            vec![vec!["app-root", "foo-bar"]]
        );
        assert_eq!(
            selector_literals("img[alt*='dhl' i]"),
            vec![vec!["alt", "dhl"]]
        );
        assert_eq!(
            selector_literals("img[src*='a.io'],  a[data-bg*='x,y.io'] > img:not(.skip)"),
            vec![vec!["src", "a.io"], vec!["data-bg", "x,y.io"]]
        );
        // One alternative without literals makes the whole list unfilterable.
        assert!(selector_literals("div.foo, span").is_empty());
        assert!(selector_literals("body > div").is_empty());
    }

    #[test]
    fn extended_rules_compile() {
        let rules = RuleSet::from_json(
            r#"{"technologies": {
                "A": {"cats": ["X"], "dom": ["div#a"], "implies": ["B\\;confidence:50"]},
                "B": {"cats": ["X"], "dom": {"link[href*='b.js']": {"attributes": {"href": "b\\.js\\?v=([\\d.]+)\\;version:\\1"}},
                                             "div.only-props": {"properties": {"x": ""}}},
                      "text": ["powered by b"], "css": ["--b-color"], "requires": ["A"], "requiresCategory": ["X"]}
            }}"#,
        )
        .unwrap();
        let b = rules.get("b").unwrap();
        assert_eq!(b.dom.len(), 1, "properties-only checks are skipped");
        assert_eq!(rules.get("a").unwrap().implies[0].confidence, 50);
        assert_eq!(b.requires, vec!["A"]);
    }

    #[test]
    fn cookie_names() {
        assert!(NameMatcher::new("wordpress_*").is_match("wordpress_logged_in_abc"));
        assert!(NameMatcher::new("PHPSESSID").is_match("phpsessid"));
        assert!(!NameMatcher::new("PHPSESSID").is_match("phpsessid2"));
    }
}

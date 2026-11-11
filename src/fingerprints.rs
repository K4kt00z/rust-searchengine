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
//!   * `\;version:\1`    – build a version string from capture groups
//!   * `\;confidence:50` – how much this single match contributes (default 100)

use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, bail};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;

/// The default rule set, compiled into the binary.
pub const DEFAULT_RULES: &str = include_str!("../data/technologies.json");

#[derive(Debug, Deserialize)]
struct RawRules {
    technologies: BTreeMap<String, RawTech>,
}

/// A value that may be written either as a single string or a list of strings.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl Default for OneOrMany {
    fn default() -> Self {
        OneOrMany::Many(Vec::new())
    }
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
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
    implies: OneOrMany,
    excludes: OneOrMany,
}

/// A single compiled pattern with its modifiers.
#[derive(Debug, Clone)]
pub struct Pattern {
    pub regex: Regex,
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
        let regex = RegexBuilder::new(re_src)
            .case_insensitive(true)
            .size_limit(1 << 22)
            .build()
            .with_context(|| format!("invalid regex {re_src:?}"))?;
        Ok(Pattern {
            regex,
            version,
            confidence,
        })
    }

    /// Try to match `haystack`. On success returns the extracted version
    /// (possibly empty).
    pub fn matches(&self, haystack: &str) -> Option<String> {
        let caps = self.regex.captures(haystack)?;
        let Some(template) = &self.version else {
            return Some(String::new());
        };
        let mut out = String::new();
        let mut chars = template.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\'
                && let Some(d) = chars.peek().and_then(|d| d.to_digit(10))
            {
                chars.next();
                if let Some(m) = caps.get(d as usize) {
                    out.push_str(m.as_str());
                }
                continue;
            }
            out.push(c);
        }
        Some(clean_version(&out))
    }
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
    pub implies: Vec<String>,
    pub excludes: Vec<String>,
}

/// The compiled rule set.
#[derive(Debug, Clone)]
pub struct RuleSet {
    pub technologies: Vec<Technology>,
    index: HashMap<String, usize>,
}

impl RuleSet {
    pub fn load_default() -> Result<Self> {
        Self::from_json(DEFAULT_RULES)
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
                implies: t.implies.into_vec(),
                excludes: t.excludes.into_vec(),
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
            for i in t.implies.iter().chain(&t.excludes) {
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
    fn default_rules_compile() {
        let rules = RuleSet::load_default().unwrap();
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
    fn cookie_names() {
        assert!(NameMatcher::new("wordpress_*").is_match("wordpress_logged_in_abc"));
        assert!(NameMatcher::new("PHPSESSID").is_match("phpsessid"));
        assert!(!NameMatcher::new("PHPSESSID").is_match("phpsessid2"));
    }
}

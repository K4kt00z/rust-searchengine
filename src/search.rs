//! Query language.
//!
//! ```text
//! tech:wordpress                 sites using WordPress
//! tech:"google analytics"        quoted names; also tech:google-analytics
//! tech:react@18                  version prefix match (18, 18.2, 18.2.0 ...)
//! -tech:jquery                   exclude sites using jQuery
//! cat:cms   category:"web servers"
//! site:example.com               host or any subdomain of it
//! lang:de                        <html lang="..."> prefix
//! errors:yes                     include sites that failed to crawl
//! pasta "olive oil" -pizza recipe*   free text (title, description, body, host)
//! ```

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TechFilter {
    pub name: String,
    pub version: Option<String>,
    pub negate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CategoryFilter {
    pub name: String,
    pub negate: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Query {
    pub techs: Vec<TechFilter>,
    pub categories: Vec<CategoryFilter>,
    pub hosts: Vec<String>,
    pub language: Option<String>,
    pub include_errors: bool,
    pub terms: Vec<String>,
    pub excluded_terms: Vec<String>,
}

/// Normalise a technology / category name for comparison:
/// lower case, letters and digits only (`Vue.js` == `vuejs` == `vue-js`).
pub fn slug(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Split into tokens, keeping `key:"quoted value"` and `"quoted phrases"` together.
fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in input.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn unquote(s: &str) -> String {
    s.trim_matches('"').trim().to_string()
}

impl Query {
    pub fn parse(input: &str) -> Query {
        let mut q = Query::default();
        for tok in tokenize(input) {
            let (negate, body) = match tok.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest),
                _ => (false, tok.as_str()),
            };
            let (key, value) = match body.split_once(':') {
                Some((k, v)) if !k.starts_with('"') && !v.is_empty() => {
                    (Some(k.to_ascii_lowercase()), v)
                }
                _ => (None, body),
            };
            match key.as_deref() {
                Some("tech" | "t" | "technology" | "uses") => {
                    let value = unquote(value);
                    let (name, version) = match value.rsplit_once('@') {
                        Some((n, v)) if !v.is_empty() => (n.to_string(), Some(v.to_string())),
                        _ => (value.clone(), None),
                    };
                    q.techs.push(TechFilter {
                        name: slug(&name),
                        version,
                        negate,
                    });
                }
                Some("cat" | "category" | "c") => q.categories.push(CategoryFilter {
                    name: slug(&unquote(value)),
                    negate,
                }),
                Some("site" | "host" | "domain") => q.hosts.push(unquote(value).to_lowercase()),
                Some("lang" | "language") => q.language = Some(unquote(value).to_lowercase()),
                Some("errors") => {
                    q.include_errors = matches!(value, "yes" | "true" | "1" | "include")
                }
                _ => {
                    let term = unquote(body);
                    if !term.chars().any(char::is_alphanumeric) {
                        continue;
                    }
                    if negate {
                        q.excluded_terms.push(term);
                    } else {
                        q.terms.push(term);
                    }
                }
            }
        }
        q
    }

    fn fts_term(t: &str) -> String {
        let (t, prefix) = match t.strip_suffix('*') {
            Some(stem) if !stem.is_empty() => (stem, true),
            _ => (t, false),
        };
        format!(
            "\"{}\"{}",
            t.replace('"', "\"\""),
            if prefix { "*" } else { "" }
        )
    }

    /// FTS5 MATCH expression for the positive text terms (all must match).
    pub fn fts_expression(&self) -> Option<String> {
        if self.terms.is_empty() {
            return None;
        }
        Some(
            self.terms
                .iter()
                .map(|t| Self::fts_term(t))
                .collect::<Vec<_>>()
                .join(" AND "),
        )
    }

    /// FTS5 MATCH expression matching any excluded term.
    pub fn fts_exclusion(&self) -> Option<String> {
        if self.excluded_terms.is_empty() {
            return None;
        }
        Some(
            self.excluded_terms
                .iter()
                .map(|t| Self::fts_term(t))
                .collect::<Vec<_>>()
                .join(" OR "),
        )
    }

    pub fn is_empty(&self) -> bool {
        self == &Query::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_filters() {
        let q = Query::parse(
            r#"tech:"Google Analytics" -tech:jquery tech:React@18 cat:cms site:Example.com lang:DE errors:yes pasta "olive oil" -pizza rec*"#,
        );
        assert_eq!(
            q.techs,
            vec![
                TechFilter {
                    name: "googleanalytics".into(),
                    version: None,
                    negate: false
                },
                TechFilter {
                    name: "jquery".into(),
                    version: None,
                    negate: true
                },
                TechFilter {
                    name: "react".into(),
                    version: Some("18".into()),
                    negate: false
                },
            ]
        );
        assert_eq!(
            q.categories,
            vec![CategoryFilter {
                name: "cms".into(),
                negate: false
            }]
        );
        assert_eq!(q.hosts, vec!["example.com"]);
        assert_eq!(q.language.as_deref(), Some("de"));
        assert!(q.include_errors);
        assert_eq!(q.terms, vec!["pasta", "olive oil", "rec*"]);
        assert_eq!(q.excluded_terms, vec!["pizza"]);
        assert_eq!(
            q.fts_expression().unwrap(),
            r#""pasta" AND "olive oil" AND "rec"*"#
        );
        assert_eq!(q.fts_exclusion().unwrap(), r#""pizza""#);
    }

    #[test]
    fn slugs() {
        assert_eq!(slug("Vue.js"), "vuejs");
        assert_eq!(slug("google-analytics"), "googleanalytics");
        assert_eq!(Query::parse("tech:next.js").techs[0].name, "nextjs");
    }

    #[test]
    fn quotes_in_terms_are_escaped() {
        let q = Query::parse(r#"a"b"#);
        assert_eq!(q.fts_expression().unwrap(), r#""a""b""#);
        assert!(Query::parse("   ").is_empty());
        // Punctuation-only terms are dropped; an empty `key:` is just text.
        assert_eq!(Query::parse("- -- foo:").terms, vec!["foo:"]);
    }
}

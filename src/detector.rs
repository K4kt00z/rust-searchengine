//! Runs the fingerprint rule set against fetched pages.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::fingerprints::{Pattern, RuleSet, Technology, tech_rank};
use crate::page::Page;

/// A technology detected on a site.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Detection {
    pub name: String,
    pub categories: Vec<String>,
    pub version: String,
    /// 0..=100
    pub confidence: u8,
    /// Short human readable reasons, e.g. `meta[generator]`, `implied by WordPress`.
    pub evidence: Vec<String>,
}

#[derive(Default, Debug)]
struct Hit {
    confidence: u32,
    version: String,
    evidence: Vec<String>,
}

impl Hit {
    fn add(&mut self, p: &Pattern, version: String, evidence: String) {
        self.confidence += p.confidence as u32;
        if version.len() > self.version.len() {
            self.version = version;
        }
        if !self.evidence.contains(&evidence) && self.evidence.len() < 6 {
            self.evidence.push(evidence);
        }
    }
}

pub struct Detector {
    rules: RuleSet,
}

impl Detector {
    pub fn new(rules: RuleSet) -> Self {
        Detector { rules }
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Detect technologies on a single page.
    pub fn detect(&self, page: &Page) -> Vec<Detection> {
        let mut hits: BTreeMap<&str, Hit> = BTreeMap::new();
        for tech in &self.rules.technologies {
            let mut hit = Hit::default();
            self.match_tech(tech, page, &mut hit);
            if hit.confidence > 0 {
                hits.insert(tech.name.as_str(), hit);
            }
        }
        self.finish(hits)
    }

    fn match_tech(&self, tech: &Technology, page: &Page, hit: &mut Hit) {
        let url = page.url.as_str();
        for p in &tech.url {
            if let Some(v) = p.matches(url) {
                hit.add(p, v, "url".into());
            }
        }
        for (name, p) in &tech.headers {
            if let Some(values) = page.headers.get(name) {
                for value in values {
                    if let Some(v) = p.matches(value) {
                        hit.add(p, v, format!("header[{name}]"));
                    }
                }
            }
        }
        for (matcher, p) in &tech.cookies {
            for (name, value) in &page.cookies {
                if matcher.is_match(name)
                    && let Some(v) = p.matches(value)
                {
                    hit.add(p, v, format!("cookie[{name}]"));
                }
            }
        }
        for (name, p) in &tech.meta {
            for (k, content) in &page.meta {
                if k == name
                    && let Some(v) = p.matches(content)
                {
                    hit.add(p, v, format!("meta[{name}]"));
                }
            }
        }
        for p in &tech.scripts {
            for src in &page.script_srcs {
                if let Some(v) = p.matches(src) {
                    hit.add(p, v, "script src".into());
                }
            }
        }
        for p in &tech.inline_js {
            if let Some(v) = p.matches(&page.inline_js) {
                hit.add(p, v, "inline script".into());
            }
        }
        for p in &tech.html {
            if let Some(v) = p.matches(&page.html) {
                hit.add(p, v, "html".into());
            }
        }
    }

    /// Resolve implications/exclusions and turn hits into detections.
    fn finish<'a>(&'a self, mut hits: BTreeMap<&'a str, Hit>) -> Vec<Detection> {
        // Follow `implies` transitively.
        let mut queue: Vec<&str> = hits.keys().copied().collect();
        while let Some(name) = queue.pop() {
            let Some(tech) = self.rules.get(name) else {
                continue;
            };
            let parent_conf = hits.get(name).map(|h| h.confidence.min(100)).unwrap_or(0);
            for implied in &tech.implies {
                let implied_tech = self.rules.get(implied).expect("validated");
                let key = implied_tech.name.as_str();
                let entry = hits.entry(key).or_default();
                let evidence = format!("implied by {}", tech.name);
                if entry.confidence < parent_conf {
                    entry.confidence = parent_conf;
                    if !entry.evidence.contains(&evidence) {
                        entry.evidence.push(evidence);
                    }
                    queue.push(key);
                }
            }
        }
        // Apply exclusions.
        let excluded: Vec<String> = hits
            .keys()
            .filter_map(|n| self.rules.get(n))
            .flat_map(|t| t.excludes.iter().map(|e| e.to_lowercase()))
            .collect();
        hits.retain(|name, _| !excluded.contains(&name.to_lowercase()));

        let mut out: Vec<Detection> = hits
            .into_iter()
            .map(|(name, hit)| {
                let tech = self.rules.get(name).expect("known tech");
                Detection {
                    name: tech.name.clone(),
                    categories: tech.categories.clone(),
                    version: hit.version,
                    confidence: hit.confidence.min(100) as u8,
                    evidence: hit.evidence,
                }
            })
            .collect();
        sort_detections(&mut out);
        out
    }
}

fn sort_detections(list: &mut [Detection]) {
    list.sort_by(|a, b| {
        tech_rank(&a.categories)
            .cmp(&tech_rank(&b.categories))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

/// Merge detections from several pages of the same site.
pub fn merge(all: impl IntoIterator<Item = Vec<Detection>>) -> Vec<Detection> {
    let mut merged: BTreeMap<String, Detection> = BTreeMap::new();
    for list in all {
        for d in list {
            match merged.get_mut(&d.name) {
                None => {
                    merged.insert(d.name.clone(), d);
                }
                Some(existing) => {
                    existing.confidence = existing.confidence.max(d.confidence);
                    if d.version.len() > existing.version.len() {
                        existing.version = d.version;
                    }
                    for e in d.evidence {
                        if !existing.evidence.contains(&e) && existing.evidence.len() < 6 {
                            existing.evidence.push(e);
                        }
                    }
                }
            }
        }
    }
    let mut out: Vec<Detection> = merged.into_values().collect();
    sort_detections(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use url::Url;

    fn detector() -> Detector {
        Detector::new(RuleSet::load_default().unwrap())
    }

    fn page(url: &str, headers: &[(&str, &str)], html: &str) -> Page {
        let mut h: HashMap<String, Vec<String>> = HashMap::new();
        for (k, v) in headers {
            h.entry(k.to_ascii_lowercase())
                .or_default()
                .push(v.to_string());
        }
        Page::from_parts(Url::parse(url).unwrap(), 200, h, html)
    }

    fn names(d: &[Detection]) -> Vec<&str> {
        d.iter().map(|d| d.name.as_str()).collect()
    }

    fn find<'a>(d: &'a [Detection], name: &str) -> &'a Detection {
        d.iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("{name} not in {:?}", names(d)))
    }

    #[test]
    fn wordpress_site() {
        let html = r#"<html><head>
            <meta name="generator" content="WordPress 6.4.2" />
            <link rel="stylesheet" href="https://x.example/wp-content/themes/twentyfour/style.css">
            <script src="https://x.example/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
            <script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123"></script>
            </head><body></body></html>"#;
        let p = page(
            "https://x.example/",
            &[("Server", "nginx/1.24.0"), ("X-Powered-By", "PHP/8.2.1")],
            html,
        );
        let d = detector().detect(&p);
        let wp = find(&d, "WordPress");
        assert_eq!(wp.version, "6.4.2");
        assert_eq!(wp.confidence, 100);
        assert!(wp.categories.contains(&"CMS".to_string()));
        assert_eq!(find(&d, "PHP").version, "8.2.1");
        assert_eq!(find(&d, "Nginx").version, "1.24.0");
        assert_eq!(find(&d, "jQuery").version, "3.7.1");
        find(&d, "MySQL"); // implied by WordPress
        find(&d, "Google Analytics");
    }

    #[test]
    fn nextjs_react_site() {
        let html = r#"<html><head><script src="/_next/static/chunks/main-abc.js" defer></script></head>
            <body><div id="__next"></div>
            <script id="__NEXT_DATA__" type="application/json">{"props":{}}</script></body></html>"#;
        let p = page(
            "https://app.example/",
            &[("X-Powered-By", "Next.js"), ("x-vercel-id", "fra1::abc")],
            html,
        );
        let d = detector().detect(&p);
        find(&d, "Next.js");
        find(&d, "React"); // implied
        find(&d, "Node.js"); // implied
        find(&d, "Vercel");
    }

    #[test]
    fn shopify_and_cloudflare() {
        let html = r#"<html><head><script src="https://cdn.shopify.com/s/files/1/theme.js"></script>
            <script>window.Shopify = window.Shopify || {}; Shopify.theme = {"name":"Dawn"};</script></head></html>"#;
        let p = page(
            "https://shop.example/",
            &[("Server", "cloudflare"), ("CF-RAY", "8abc-FRA")],
            html,
        );
        let d = detector().detect(&p);
        find(&d, "Shopify");
        find(&d, "Cloudflare");
        assert!(!names(&d).contains(&"WordPress"));
    }

    #[test]
    fn plain_page_detects_little() {
        let p = page(
            "https://plain.example/",
            &[],
            "<html><body><p>hello</p></body></html>",
        );
        assert!(detector().detect(&p).is_empty());
    }

    #[test]
    fn merge_keeps_best() {
        let a = Detection {
            name: "X".into(),
            categories: vec!["CMS".into()],
            version: "".into(),
            confidence: 50,
            evidence: vec!["html".into()],
        };
        let b = Detection {
            version: "1.2".into(),
            confidence: 100,
            evidence: vec!["meta[generator]".into()],
            ..a.clone()
        };
        let m = merge([vec![a], vec![b]]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].version, "1.2");
        assert_eq!(m[0].confidence, 100);
        assert_eq!(m[0].evidence.len(), 2);
    }
}

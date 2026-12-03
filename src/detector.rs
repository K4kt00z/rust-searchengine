//! Runs the fingerprint rule set against fetched pages.

use std::collections::BTreeMap;

use serde::Serialize;

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, MatchKind};
use scraper::Html;

use crate::fingerprints::{DomCheck, Engine, Pattern, RuleSet, Technology, tech_rank};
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

#[derive(Default, Debug, Clone)]
struct Hit {
    confidence: u32,
    version: String,
    evidence: Vec<String>,
}

impl Hit {
    /// Combine what another page found for the same technology.
    fn merge(&mut self, other: Hit) {
        self.confidence = self.confidence.max(other.confidence);
        if other.version.len() > self.version.len() {
            self.version = other.version;
        }
        for e in other.evidence {
            if !self.evidence.contains(&e) && self.evidence.len() < 6 {
                self.evidence.push(e);
            }
        }
    }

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

/// What one page matched directly, before `implies`, `requires` and
/// `excludes` are resolved. Pass all of a site's pages to
/// [`Detector::detect_site`] so those relations can span pages: a plugin seen
/// on `/blog` can require a CMS only identified on `/`.
#[derive(Debug, Clone, Default)]
pub struct PageHits(BTreeMap<usize, Hit>);

/// Pattern fields that are matched against one large haystack (or, for
/// `scripts`, a list of small ones). With thousands of rules, running every
/// regex over a 512 KB page is the main cost of detection, so these fields
/// are prefiltered: the literals each regex requires go into a single
/// Aho-Corasick automaton, each haystack is scanned once, and only regexes
/// whose literals occur are run.
#[derive(Clone, Copy)]
enum Field {
    Html,
    InlineJs,
    Text,
    Css,
    Scripts,
}

impl Field {
    const ALL: [Field; 5] = [
        Field::Html,
        Field::InlineJs,
        Field::Text,
        Field::Css,
        Field::Scripts,
    ];

    fn patterns(self, t: &Technology) -> &[Pattern] {
        match self {
            Field::Html => &t.html,
            Field::InlineJs => &t.inline_js,
            Field::Text => &t.text,
            Field::Css => &t.css,
            Field::Scripts => &t.scripts,
        }
    }

    fn evidence(self) -> &'static str {
        match self {
            Field::Html => "html",
            Field::InlineJs => "inline script",
            Field::Text => "text",
            Field::Css => "inline css",
            Field::Scripts => "script src",
        }
    }

    fn haystacks(self, page: &Page) -> Vec<&str> {
        match self {
            Field::Html => vec![page.html_for_patterns()],
            Field::InlineJs => vec![&page.inline_js],
            Field::Text => vec![&page.text],
            Field::Css => vec![&page.inline_css],
            Field::Scripts => page.script_srcs.iter().map(String::as_str).collect(),
        }
    }
}

/// (technology index, pattern index within the field)
type PatternRef = (usize, usize);

/// Lower-cased ASCII literals, one of which occurs in every match of `regex`;
/// `None` when no useful set can be derived (the regex must always run).
///
/// Candidates come from the start and end of the whole regex and of every
/// part that each match must contain (concatenation members, capture groups,
/// `+` repetitions). So for `<[^>]+\sng-version="(\d+)"` the literal
/// `ng-version="` is found, not just the useless prefix `<`.
pub fn required_literals(regex: &str) -> Option<Vec<String>> {
    use regex_syntax::hir::literal::{ExtractKind, Extractor};
    use regex_syntax::hir::{Hir, HirKind};

    /// Sub-expressions that every match of `h` must contain a match of.
    fn required_parts<'h>(h: &'h Hir, out: &mut Vec<&'h Hir>) {
        match h.kind() {
            HirKind::Concat(children) => {
                for c in children {
                    out.push(c);
                    required_parts(c, out);
                }
            }
            HirKind::Capture(c) => {
                out.push(&c.sub);
                required_parts(&c.sub, out);
            }
            HirKind::Repetition(r) if r.min >= 1 => {
                out.push(&r.sub);
                required_parts(&r.sub, out);
            }
            _ => {}
        }
    }

    let hir = regex_syntax::ParserBuilder::new()
        .build()
        .parse(regex)
        .ok()?;
    let mut candidates = vec![&hir];
    required_parts(&hir, &mut candidates);

    // Fragments found on nearly every page make useless filters: a literal
    // contained in one of them counts as zero length.
    const UBIQUITOUS: &[&str] = &[
        "<script type=\"text/javascript\"",
        "<link rel=\"stylesheet\"",
        "content=\"",
        "class=\"",
        "class='",
        "href=\"",
        "href='",
        "src=\"",
        "src='",
        "style=\"",
        "type=\"",
        "name=\"",
        "rel=\"",
        "id=\"",
        "<script",
        "<iframe",
        "<input",
        "<style",
        "<html",
        "<head",
        "<body",
        "<meta",
        "<link",
        "<span",
        "<div",
        "<img",
        "</script>",
        "data-",
        "https://",
        "http://",
        ".min.js",
        ".css",
        ".js",
        "/js/",
        "/css/",
    ];
    let effective_len = |l: &String| {
        if UBIQUITOUS.iter().any(|u| u.contains(l.as_str())) {
            0
        } else {
            l.len()
        }
    };
    let score = |v: &Vec<String>| v.iter().map(effective_len).min().unwrap_or(0);
    let mut best: Option<Vec<String>> = None;
    for part in candidates {
        for kind in [ExtractKind::Prefix, ExtractKind::Suffix] {
            let seq = Extractor::new().kind(kind).extract(part);
            let Some(lits) = seq.literals() else { continue };
            let mut out = Vec::with_capacity(lits.len());
            for l in lits {
                match std::str::from_utf8(l.as_bytes()) {
                    Ok(text) if !text.is_empty() && text.is_ascii() => {
                        out.push(text.to_ascii_lowercase())
                    }
                    // An empty literal means "matches anywhere"; non-ASCII
                    // would need Unicode case folding: unusable either way.
                    _ => {
                        out.clear();
                        break;
                    }
                }
            }
            if out.is_empty() {
                continue;
            }
            out.sort();
            out.dedup();
            // Prefer the set whose shortest literal is longest (fewer false hits).
            if best.as_ref().is_none_or(|b| score(&out) > score(b)) {
                best = Some(out);
            }
        }
    }
    best
}

struct FieldIndex {
    field: Field,
    refs: Vec<PatternRef>,
    ac: Option<AhoCorasick>,
    /// For each automaton pattern id, the `refs` indexes it unlocks.
    literal_owners: Vec<Vec<usize>>,
    /// `refs` indexes without usable literals: always evaluated.
    always: Vec<usize>,
}

impl FieldIndex {
    fn build(rules: &RuleSet, field: Field) -> Self {
        let mut refs = Vec::new();
        let mut literals: Vec<String> = Vec::new();
        let mut literal_ids: HashMap<String, usize> = HashMap::new();
        let mut literal_owners: Vec<Vec<usize>> = Vec::new();
        let mut always = Vec::new();
        for (ti, t) in rules.technologies.iter().enumerate() {
            for (pi, p) in field.patterns(t).iter().enumerate() {
                let r = refs.len();
                refs.push((ti, pi));
                let lits = match p.regex {
                    Engine::Std(_) => required_literals(&p.source),
                    Engine::Fancy(_) => None,
                };
                let Some(lits) = lits else {
                    always.push(r);
                    continue;
                };
                for l in lits {
                    let id = *literal_ids.entry(l.clone()).or_insert_with(|| {
                        literals.push(l);
                        literal_owners.push(Vec::new());
                        literals.len() - 1
                    });
                    literal_owners[id].push(r);
                }
            }
        }
        let ac = if literals.is_empty() {
            None
        } else {
            match AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&literals)
            {
                Ok(ac) => Some(ac),
                Err(e) => {
                    tracing::warn!(
                        "literal prefilter unavailable ({e}); matching patterns one by one"
                    );
                    always = (0..refs.len()).collect();
                    None
                }
            }
        };
        FieldIndex {
            field,
            refs,
            ac,
            literal_owners,
            always,
        }
    }

    /// Patterns that may match `haystack`.
    fn candidates(&self, haystack: &str) -> Vec<PatternRef> {
        let mut selected = vec![false; self.refs.len()];
        for &r in &self.always {
            selected[r] = true;
        }
        if let Some(ac) = &self.ac {
            let mut seen = vec![false; self.literal_owners.len()];
            for m in ac.find_overlapping_iter(haystack) {
                let id = m.pattern().as_usize();
                if !std::mem::replace(&mut seen[id], true) {
                    for &r in &self.literal_owners[id] {
                        selected[r] = true;
                    }
                }
            }
        }
        selected
            .iter()
            .enumerate()
            .filter(|(_, s)| **s)
            .map(|(r, _)| self.refs[r])
            .collect()
    }
}

/// Prefilter for `dom` rules: all selector literals in one automaton.
struct DomIndex {
    ac: Option<AhoCorasick>,
    /// `[tech][rule][alternative]` -> literal ids that must all be present.
    rules: Vec<Vec<Vec<Vec<usize>>>>,
    literal_count: usize,
}

impl DomIndex {
    fn build(rules: &RuleSet) -> Self {
        let mut ids: HashMap<String, usize> = HashMap::new();
        let mut literals: Vec<String> = Vec::new();
        let mut id = |l: &String| {
            *ids.entry(l.clone()).or_insert_with(|| {
                literals.push(l.clone());
                literals.len() - 1
            })
        };
        let rule_ids = rules
            .technologies
            .iter()
            .map(|t| {
                t.dom
                    .iter()
                    .map(|r| {
                        r.literals
                            .iter()
                            .map(|alt| alt.iter().map(&mut id).collect())
                            .collect()
                    })
                    .collect()
            })
            .collect();
        let ac = (!literals.is_empty())
            .then(|| {
                AhoCorasick::builder()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&literals)
                    .ok()
            })
            .flatten();
        DomIndex {
            literal_count: if ac.is_some() { literals.len() } else { 0 },
            ac,
            rules: rule_ids,
        }
    }

    /// Which literals occur in `html`.
    fn scan(&self, html: &str) -> Vec<bool> {
        let mut found = vec![false; self.literal_count];
        if let Some(ac) = &self.ac {
            for m in ac.find_overlapping_iter(html) {
                found[m.pattern().as_usize()] = true;
            }
        }
        found
    }

    fn may_match(&self, tech: usize, rule: usize, found: &[bool]) -> bool {
        let alts = &self.rules[tech][rule];
        if alts.is_empty() || self.ac.is_none() {
            return true;
        }
        alts.iter().any(|alt| alt.iter().all(|&l| found[l]))
    }
}

pub struct Detector {
    rules: RuleSet,
    indexes: Vec<FieldIndex>,
    dom_index: DomIndex,
}

impl Detector {
    pub fn new(rules: RuleSet) -> Self {
        let indexes = Field::ALL
            .iter()
            .map(|&f| FieldIndex::build(&rules, f))
            .collect();
        let dom_index = DomIndex::build(&rules);
        Detector {
            rules,
            indexes,
            dom_index,
        }
    }

    pub fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Detect technologies on a single page (parsing its HTML if `dom` rules
    /// need it).
    pub fn detect(&self, page: &Page) -> Vec<Detection> {
        self.detect_site([self.scan(page)])
    }

    /// Detect technologies reusing an already parsed DOM (see [`Page::parse`]).
    pub fn detect_with_doc(&self, page: &Page, doc: &Html) -> Vec<Detection> {
        self.detect_site([self.scan_with_doc(page, doc)])
    }

    /// Match one page of a site, for [`Detector::detect_site`].
    pub fn scan(&self, page: &Page) -> PageHits {
        self.run(Ctx {
            page,
            dom_found: self.dom_index.scan(&page.html),
            doc_ref: None,
            doc_owned: None,
        })
    }

    /// Like [`Detector::scan`], reusing an already parsed DOM.
    pub fn scan_with_doc(&self, page: &Page, doc: &Html) -> PageHits {
        self.run(Ctx {
            page,
            dom_found: self.dom_index.scan(&page.html),
            doc_ref: Some(doc),
            doc_owned: None,
        })
    }

    /// The technologies of a site, from what each of its pages matched.
    /// `implies`, `requires` and `excludes` are resolved over all pages
    /// together.
    pub fn detect_site(&self, pages: impl IntoIterator<Item = PageHits>) -> Vec<Detection> {
        let mut all: BTreeMap<usize, Hit> = BTreeMap::new();
        for page in pages {
            for (ti, hit) in page.0 {
                match all.entry(ti) {
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(hit);
                    }
                    std::collections::btree_map::Entry::Occupied(mut e) => e.get_mut().merge(hit),
                }
            }
        }
        let direct = all
            .into_iter()
            .map(|(ti, hit)| (self.rules.technologies[ti].name.as_str(), hit))
            .collect();
        self.finish(direct)
    }

    fn run(&self, mut ctx: Ctx) -> PageHits {
        let mut per_tech: Vec<Hit> = vec![Hit::default(); self.rules.technologies.len()];
        for idx in &self.indexes {
            for hay in idx.field.haystacks(ctx.page) {
                for (ti, pi) in idx.candidates(hay) {
                    let p = &idx.field.patterns(&self.rules.technologies[ti])[pi];
                    if let Some(v) = p.matches(hay) {
                        per_tech[ti].add(p, v, idx.field.evidence().into());
                    }
                }
            }
        }
        let mut hits = BTreeMap::new();
        for (ti, (tech, mut hit)) in self.rules.technologies.iter().zip(per_tech).enumerate() {
            match_tech(tech, &mut ctx, &mut hit, |ri, found| {
                self.dom_index.may_match(ti, ri, found)
            });
            if hit.confidence > 0 {
                hits.insert(ti, hit);
            }
        }
        PageHits(hits)
    }

    /// Follow `implies` transitively from the direct hits.
    fn imply<'a>(&'a self, direct: &BTreeMap<&'a str, Hit>) -> BTreeMap<&'a str, Hit> {
        let mut hits: BTreeMap<&str, Hit> = direct.iter().map(|(k, h)| (*k, h.clone())).collect();
        let mut queue: Vec<&str> = hits.keys().copied().collect();
        while let Some(name) = queue.pop() {
            let Some(tech) = self.rules.get(name) else {
                continue;
            };
            let parent_conf = hits.get(name).map(|h| h.confidence.min(100)).unwrap_or(0);
            for implied in &tech.implies {
                let implied_tech = self.rules.get(&implied.name).expect("validated");
                let conf = parent_conf * implied.confidence as u32 / 100;
                let key = implied_tech.name.as_str();
                let entry = hits.entry(key).or_default();
                let evidence = format!("implied by {}", tech.name);
                if let Some(v) = &implied.version
                    && entry.version.is_empty()
                {
                    entry.version = v.clone();
                }
                if entry.confidence < conf {
                    entry.confidence = conf;
                    if !entry.evidence.contains(&evidence) {
                        entry.evidence.push(evidence);
                    }
                    queue.push(key);
                }
            }
        }
        hits
    }

    /// Resolve requirements, implications and exclusions; build detections.
    fn finish<'a>(&'a self, mut direct: BTreeMap<&'a str, Hit>) -> Vec<Detection> {
        // Drop technologies whose `requires` / `requiresCategory` are not met,
        // until nothing changes (removing one can invalidate another).
        let mut hits = loop {
            let all = self.imply(&direct);
            let has_cat = |cat: &str| {
                all.keys()
                    .filter_map(|n| self.rules.get(n))
                    .any(|t| t.categories.iter().any(|c| c.eq_ignore_ascii_case(cat)))
            };
            let before = direct.len();
            direct.retain(|name, _| {
                let t = self.rules.get(name).expect("known tech");
                t.requires
                    .iter()
                    .all(|r| all.keys().any(|k| k.eq_ignore_ascii_case(r)))
                    && (t.requires_category.is_empty()
                        || t.requires_category.iter().any(|c| has_cat(c)))
            });
            if direct.len() == before {
                break all;
            }
        };
        hits.retain(|_, h| h.confidence > 0);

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

/// Per-page matching state. The DOM is only parsed if some `dom` rule's
/// literals are all present in the HTML.
struct Ctx<'p> {
    page: &'p Page,
    /// Which `dom` literals occur in the page (see [`DomIndex`]).
    dom_found: Vec<bool>,
    doc_ref: Option<&'p Html>,
    doc_owned: Option<Html>,
}

impl Ctx<'_> {
    fn doc(&mut self) -> &Html {
        if let Some(d) = self.doc_ref {
            return d;
        }
        let page = self.page;
        self.doc_owned
            .get_or_insert_with(|| Html::parse_document(&page.html))
    }
}

/// Fields not covered by a [`FieldIndex`]: few patterns or small haystacks.
fn match_tech(
    tech: &Technology,
    ctx: &mut Ctx,
    hit: &mut Hit,
    dom_may_match: impl Fn(usize, &[bool]) -> bool,
) {
    let page = ctx.page;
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
    for (ri, rule) in tech.dom.iter().enumerate() {
        if !dom_may_match(ri, &ctx.dom_found) {
            continue;
        }
        let doc = ctx.doc();
        for el in doc.select(&rule.selector).take(50) {
            for check in &rule.checks {
                match check {
                    DomCheck::Exists(p) => hit.add(p, String::new(), "dom".into()),
                    DomCheck::Attribute(attr, p) => {
                        if let Some(value) = el.value().attr(attr)
                            && let Some(v) = p.matches(value)
                        {
                            hit.add(p, v, "dom".into());
                        }
                    }
                    DomCheck::Text(p) => {
                        let text: String = el.text().collect();
                        if let Some(v) = p.matches(&text) {
                            hit.add(p, v, "dom".into());
                        }
                    }
                }
            }
            // One matching element is enough for existence checks.
            if rule.checks.iter().all(|c| matches!(c, DomCheck::Exists(_))) {
                break;
            }
        }
    }
}

fn sort_detections(list: &mut [Detection]) {
    list.sort_by(|a, b| {
        tech_rank(&a.categories)
            .cmp(&tech_rank(&b.categories))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use url::Url;

    fn detector() -> Detector {
        Detector::new(RuleSet::load_core().unwrap())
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
    fn dom_text_css_requires_and_implied_confidence() {
        let rules = RuleSet::from_json(
            r#"{"technologies": {
                "Base":   {"cats": ["CMS"], "dom": ["div#base-root"], "implies": ["Lang\\;confidence:50"]},
                "Lang":   {"cats": ["Programming languages"]},
                "Plugin": {"cats": ["Widgets"], "text": ["powered by plugin"], "requires": ["Base"]},
                "Orphan": {"cats": ["Widgets"], "text": ["powered by plugin"], "requires": ["Missing"]},
                "Missing":{"cats": ["CMS"]},
                "CatDep": {"cats": ["Widgets"], "css": ["--catdep-"], "requiresCategory": ["CMS"]},
                "Ver":    {"cats": ["JavaScript libraries"],
                           "dom": {"link[href*='ver.css']": {"attributes": {"href": "ver\\.css\\?v=([\\d.]+)\\;version:\\1"}},
                                   "h1.title": {"text": "^Welcome to (\\w+)$\\;confidence:40"}}},
                "Absent": {"cats": ["Widgets"], "dom": ["section.never-here"]}
            }}"#,
        )
        .unwrap();
        let html = r#"<html><head><link rel="stylesheet" href="/ver.css?v=2.1.0">
            <style>:root{--catdep-color:red}</style></head>
            <body><div id="base-root"></div><h1 class="title">Welcome to Mars</h1>
            <footer>Powered by Plugin</footer></body></html>"#;
        let d = Detector::new(rules).detect(&page("https://x.example/", &[], html));
        assert_eq!(names(&d), ["Base", "Ver", "Lang", "CatDep", "Plugin"]);
        assert_eq!(find(&d, "Lang").confidence, 50);
        let ver = find(&d, "Ver");
        assert_eq!(ver.version, "2.1.0");
        assert_eq!(ver.confidence, 100);
        assert_eq!(find(&d, "Plugin").evidence, vec!["text"]);
    }

    #[test]
    fn literal_extraction() {
        // The longer suffix beats the prefix "<link".
        assert_eq!(
            required_literals(r"<link[^>]+/wp-content/").unwrap(),
            vec!["/wp-content/"]
        );
        assert_eq!(
            required_literals(r"cdn\.(?:shopify|bigcommerce)\.com").unwrap(),
            vec!["cdn.bigcommerce.com", "cdn.shopify.com"]
        );
        assert_eq!(
            required_literals(r"[^/]*\.Next\.js$").unwrap(),
            vec![".next.js"]
        );
        // Literals in the middle of a pattern are found too.
        assert_eq!(
            required_literals(r#"<[^>]+\sng-version="([\d.]+)""#).unwrap(),
            vec!["ng-version=\""]
        );
        assert_eq!(
            required_literals(r#"<[^>]+class="[^"]*\bchakra-[a-z]"#).unwrap(),
            vec!["chakra-"]
        );
        // An optional part is never required on its own.
        assert_eq!(
            required_literals(r"<x(?:-longoptionalpart)?").unwrap(),
            vec!["<x", "<x-longoptionalpart"]
        );
        assert!(required_literals(r".*").is_none());
        assert!(required_literals(r"(?:foo)?").is_none());
    }

    #[test]
    fn dom_rules_see_past_the_html_pattern_limit() {
        // Large pages put framework data scripts at the very end: the dom
        // prefilter must scan the whole document the DOM was built from.
        let rules = RuleSet::from_json(
            r#"{"technologies": {"Late": {"cats": ["Widgets"], "dom": ["script#late-marker"]}}}"#,
        )
        .unwrap();
        let html = format!(
            "<html><body><p>{}</p><script id=\"late-marker\">x</script></body></html>",
            "filler ".repeat(100_000)
        );
        let p = page("https://big.example/", &[], &html);
        assert!(p.html_for_patterns().len() < p.html.len());
        assert_eq!(names(&Detector::new(rules).detect(&p)), ["Late"]);
    }

    /// The prefilters may only skip work, never matches: every pattern and
    /// selector that matches a page must be among the candidates. Run it on
    /// real pages saved as `*.html` files in a directory:
    ///
    /// `TECHSCAN_PAGES=dir cargo test --release prefilter_is_sound -- --ignored`
    #[test]
    #[ignore = "needs saved pages in $TECHSCAN_PAGES"]
    fn prefilter_is_sound() {
        let dir = std::env::var("TECHSCAN_PAGES")
            .expect("set TECHSCAN_PAGES to a directory of .html files");
        let rules = RuleSet::load_default().unwrap();
        let det = Detector::new(rules);
        let mut violations = Vec::new();
        let mut checked = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "html") {
                continue;
            }
            let body = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
            let (page, doc) = Page::parse(
                Url::parse("https://saved.example/").unwrap(),
                200,
                HashMap::new(),
                &body,
            );
            for idx in &det.indexes {
                for hay in idx.field.haystacks(&page) {
                    let candidates: std::collections::HashSet<PatternRef> =
                        idx.candidates(hay).into_iter().collect();
                    for &(ti, pi) in &idx.refs {
                        let tech = &det.rules.technologies[ti];
                        let p = &idx.field.patterns(tech)[pi];
                        checked += 1;
                        if p.is_match(hay) && !candidates.contains(&(ti, pi)) {
                            violations.push(format!(
                                "{}: {} {:?} ({})",
                                path.display(),
                                tech.name,
                                p.source,
                                idx.field.evidence()
                            ));
                        }
                    }
                }
            }
            let found = det.dom_index.scan(&page.html);
            for (ti, tech) in det.rules.technologies.iter().enumerate() {
                for (ri, rule) in tech.dom.iter().enumerate() {
                    checked += 1;
                    if doc.select(&rule.selector).next().is_some()
                        && !det.dom_index.may_match(ti, ri, &found)
                    {
                        violations.push(format!(
                            "{}: {} dom rule #{ri}",
                            path.display(),
                            tech.name
                        ));
                    }
                }
            }
        }
        assert!(checked > 0, "no .html files in {dir}");
        assert!(
            violations.is_empty(),
            "{} prefilter misses:\n{}",
            violations.len(),
            violations.join("\n")
        );
    }

    #[test]
    fn requires_and_excludes_span_a_sites_pages() {
        let rules = RuleSet::from_json(
            r#"{"technologies": {
                "Base":   {"cats": ["CMS"], "meta": {"generator": "^Base(?: ([\\d.]+))?\\;version:\\1"}},
                "Plugin": {"cats": ["Widgets"], "text": ["powered by plugin"], "requires": ["Base"]},
                "Modern": {"cats": ["Widgets"], "text": ["modern widget"], "excludes": ["Legacy"]},
                "Legacy": {"cats": ["Widgets"], "text": ["legacy widget"]}
            }}"#,
        )
        .unwrap();
        let det = Detector::new(rules);
        let home = page(
            "https://x.example/",
            &[],
            r#"<html><head><meta name="generator" content="Base"></head><body>legacy widget</body></html>"#,
        );
        let about = page(
            "https://x.example/about",
            &[],
            r#"<html><head><meta name="generator" content="Base 2.1"></head>
            <body>Powered by Plugin. A modern widget.</body></html>"#,
        );
        let blog = page(
            "https://x.example/blog",
            &[],
            "<html><body>Powered by Plugin</body></html>",
        );
        // On its own, the blog page cannot satisfy Plugin's `requires`.
        assert!(det.detect(&blog).is_empty());

        let site = det.detect_site([det.scan(&home), det.scan(&blog)]);
        let mut n = names(&site);
        n.sort();
        assert_eq!(
            n,
            ["Base", "Legacy", "Plugin"],
            "requires met on another page"
        );

        let site = det.detect_site([det.scan(&home), det.scan(&about), det.scan(&blog)]);
        let mut n = names(&site);
        n.sort();
        assert_eq!(
            n,
            ["Base", "Modern", "Plugin"],
            "excludes applies across pages"
        );
        // The best version and evidence from any page are kept.
        let base = find(&site, "Base");
        assert_eq!(base.version, "2.1");
        assert_eq!(base.evidence, vec!["meta[generator]"]);
    }
}

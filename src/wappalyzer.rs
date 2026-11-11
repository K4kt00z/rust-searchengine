//! Import fingerprints in the Wappalyzer format, as maintained by the
//! community fork <https://github.com/enthec/webappanalyzer> (GPL-3.0).
//!
//! The source layout is `categories.json` plus `technologies/*.json`, either
//! at the given directory or under its `src/`. Their schema maps onto ours
//! like this:
//!
//! | Wappalyzer           | techscan            |
//! |----------------------|---------------------|
//! | `cats` (numeric ids) | `cats` (names)      |
//! | `scriptSrc`          | `scripts`           |
//! | `scripts` (contents) | `inlineJs`          |
//! | `html` `url` `headers` `cookies` `meta` `text` `css` `dom` | same |
//! | `implies` `excludes` `requires` | same     |
//! | `requiresCategory` (ids) | `requiresCategory` (names) |
//!
//! Signals that need a real browser or extra lookups (`js`, `xhr`, `dns`,
//! `certIssuer`, `probe`, `robots`, DOM `properties`) are dropped, as are
//! patterns that neither `regex` nor `fancy-regex` can compile and
//! selectors `scraper` cannot parse. Everything
//! dropped is counted in the [`ImportReport`].

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::fingerprints::{CORE_RULES, Pattern, RuleSet, parse_selector};

/// Fields that cannot be evaluated without executing the page.
const UNSUPPORTED_FIELDS: &[&str] = &["js", "xhr", "dns", "certIssuer", "probe", "robots"];
/// Metadata we have no use for.
const IGNORED_FIELDS: &[&str] = &["icon", "cpe", "saas", "oss", "pricing"];

#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub source_technologies: usize,
    pub categories: usize,
    /// Technologies left with no statically checkable signal (they can still
    /// be found through `implies`).
    pub without_static_signals: usize,
    /// Built-in techscan technologies added because the source lacks them.
    pub builtin_added: usize,
    /// Technologies in both sets whose rules got extra built-in patterns.
    pub builtin_merged: usize,
    pub output_technologies: usize,
    /// Field name -> number of technologies that used it.
    pub unsupported_fields: BTreeMap<String, usize>,
    pub unknown_fields: BTreeMap<String, usize>,
    pub patterns_kept: usize,
    pub patterns_dropped: usize,
    pub selectors_dropped: usize,
    pub dom_property_checks_dropped: usize,
    pub references_dropped: usize,
    /// A sample of what was dropped and why (for debugging the source).
    pub dropped_examples: Vec<String>,
}

impl ImportReport {
    fn drop_example(&mut self, msg: String) {
        if self.dropped_examples.len() < 20 {
            self.dropped_examples.push(msg);
        }
    }
}

/// The commit checked out in `dir`, if it is a git repository.
fn git_head(dir: &Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    let commit = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && commit.len() == 40).then_some(commit)
}

/// Locate `categories.json` and `technologies/` under `dir`.
fn locate(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    for base in [dir.to_path_buf(), dir.join("src")] {
        let cats = base.join("categories.json");
        let techs = base.join("technologies");
        if cats.is_file() && techs.is_dir() {
            return Ok((cats, techs));
        }
    }
    bail!(
        "{} does not look like a Wappalyzer rules directory (expected categories.json and technologies/, \
         e.g. a clone of https://github.com/enthec/webappanalyzer)",
        dir.display()
    )
}

fn as_str_list(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// Converts one source technology at a time, keeping statistics.
struct Converter<'a> {
    categories: &'a HashMap<String, String>,
    report: ImportReport,
}

impl Converter<'_> {
    fn pattern_ok(&mut self, tech: &str, field: &str, p: &str) -> bool {
        match Pattern::parse(p) {
            Ok(_) => {
                self.report.patterns_kept += 1;
                true
            }
            Err(e) => {
                self.report.patterns_dropped += 1;
                self.report.drop_example(format!("{tech} / {field}: {e:#}"));
                false
            }
        }
    }

    fn pattern_list(&mut self, tech: &str, field: &str, v: &Value) -> Option<Value> {
        let kept: Vec<String> = as_str_list(v)
            .into_iter()
            .filter(|p| self.pattern_ok(tech, field, p))
            .collect();
        (!kept.is_empty()).then(|| json!(kept))
    }

    fn pattern_map(&mut self, tech: &str, field: &str, v: &Value) -> Option<Value> {
        let mut out = Map::new();
        for (k, pv) in v.as_object()? {
            let kept: Vec<String> = as_str_list(pv)
                .into_iter()
                .filter(|p| self.pattern_ok(tech, &format!("{field}[{k}]"), p))
                .collect();
            // Headers and cookies take one pattern per key; meta may take several.
            match (field, kept.len()) {
                (_, 0) => {}
                ("meta", _) => {
                    out.insert(k.clone(), json!(kept));
                }
                _ => {
                    out.insert(k.clone(), json!(kept[0]));
                }
            }
        }
        (!out.is_empty()).then_some(Value::Object(out))
    }

    fn selector_ok(&mut self, tech: &str, sel: &str) -> bool {
        match parse_selector(sel) {
            Ok(_) => true,
            Err(e) => {
                self.report.selectors_dropped += 1;
                self.report.drop_example(format!("{tech} / dom: {e:#}"));
                false
            }
        }
    }

    fn dom(&mut self, tech: &str, v: &Value) -> Option<Value> {
        match v {
            Value::String(_) | Value::Array(_) => {
                let kept: Vec<String> = as_str_list(v)
                    .into_iter()
                    .filter(|s| self.selector_ok(tech, s))
                    .collect();
                (!kept.is_empty()).then(|| json!(kept))
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (sel, check) in map {
                    let Some(check) = check.as_object() else {
                        continue;
                    };
                    if !self.selector_ok(tech, sel) {
                        continue;
                    }
                    let mut c = Map::new();
                    if let Some(e) = check.get("exists") {
                        let p = e.as_str().unwrap_or("");
                        if self.pattern_ok(tech, "dom exists", p) {
                            c.insert("exists".into(), json!(p));
                        }
                    }
                    if let Some(attrs) = check.get("attributes").and_then(Value::as_object) {
                        let mut a = Map::new();
                        for (name, p) in attrs {
                            if let Some(p) = p.as_str()
                                && self.pattern_ok(tech, &format!("dom attribute {name}"), p)
                            {
                                a.insert(name.clone(), json!(p));
                            }
                        }
                        if !a.is_empty() {
                            c.insert("attributes".into(), Value::Object(a));
                        }
                    }
                    if let Some(t) = check.get("text").and_then(Value::as_str)
                        && self.pattern_ok(tech, "dom text", t)
                    {
                        c.insert("text".into(), json!(t));
                    }
                    if c.is_empty() {
                        if check.contains_key("properties") {
                            self.report.dom_property_checks_dropped += 1;
                        }
                        continue;
                    }
                    out.insert(sel.clone(), Value::Object(c));
                }
                (!out.is_empty()).then_some(Value::Object(out))
            }
            _ => None,
        }
    }

    fn category_names(&self, v: &Value) -> Vec<String> {
        let ids: Vec<String> = match v {
            Value::Array(a) => a
                .iter()
                .map(|x| x.to_string().trim_matches('"').to_string())
                .collect(),
            other => vec![other.to_string().trim_matches('"').to_string()],
        };
        ids.iter()
            .filter_map(|id| self.categories.get(id).cloned())
            .collect()
    }

    fn convert(&mut self, name: &str, src: &Map<String, Value>) -> Map<String, Value> {
        let mut out = Map::new();
        let mut cats = src
            .get("cats")
            .map(|c| self.category_names(c))
            .unwrap_or_default();
        if cats.is_empty() {
            cats.push("Miscellaneous".into());
        }
        out.insert("cats".into(), json!(cats));

        for (key, value) in src {
            let converted = match key.as_str() {
                "cats" => None,
                "website" | "description" => Some((key.as_str(), value.clone())),
                "scriptSrc" => self.pattern_list(name, key, value).map(|v| ("scripts", v)),
                "scripts" => self.pattern_list(name, key, value).map(|v| ("inlineJs", v)),
                "html" | "url" | "text" | "css" => self
                    .pattern_list(name, key, value)
                    .map(|v| (key.as_str(), v)),
                "headers" | "cookies" | "meta" => self
                    .pattern_map(name, key, value)
                    .map(|v| (key.as_str(), v)),
                "dom" => self.dom(name, value).map(|v| ("dom", v)),
                // References are validated once every technology is known.
                "implies" | "excludes" | "requires" => {
                    Some((key.as_str(), json!(as_str_list(value))))
                }
                "requiresCategory" => {
                    let names = self.category_names(value);
                    (!names.is_empty()).then(|| ("requiresCategory", json!(names)))
                }
                k if UNSUPPORTED_FIELDS.contains(&k) => {
                    *self
                        .report
                        .unsupported_fields
                        .entry(k.to_string())
                        .or_default() += 1;
                    None
                }
                k if IGNORED_FIELDS.contains(&k) => None,
                k => {
                    *self.report.unknown_fields.entry(k.to_string()).or_default() += 1;
                    None
                }
            };
            if let Some((k, v)) = converted {
                out.insert(k.to_string(), v);
            }
        }
        out
    }
}

/// Add `ours`' patterns to `theirs` where missing. Returns whether anything
/// was added.
fn merge_signals(theirs: &mut Map<String, Value>, ours: &Map<String, Value>) -> bool {
    let mut changed = false;
    for field in [
        "html", "scripts", "inlineJs", "url", "text", "css", "implies", "excludes",
    ] {
        let Some(extra) = ours.get(field).map(as_str_list) else {
            continue;
        };
        let mut list = theirs.get(field).map(as_str_list).unwrap_or_default();
        for p in extra {
            if !list.contains(&p) {
                list.push(p);
                changed = true;
            }
        }
        if !list.is_empty() {
            theirs.insert(field.into(), json!(list));
        }
    }
    for field in ["headers", "cookies", "meta"] {
        let Some(extra) = ours.get(field).and_then(Value::as_object) else {
            continue;
        };
        let entry = theirs.entry(field).or_insert_with(|| json!({}));
        let Some(map) = entry.as_object_mut() else {
            continue;
        };
        let existing: BTreeSet<String> = map.keys().map(|k| k.to_lowercase()).collect();
        for (k, v) in extra {
            if !existing.contains(&k.to_lowercase()) {
                map.insert(k.clone(), v.clone());
                changed = true;
            }
        }
    }
    changed
}

const SIGNAL_FIELDS: &[&str] = &[
    "html", "scripts", "inlineJs", "url", "headers", "cookies", "meta", "text", "css", "dom",
];

/// Convert a Wappalyzer rules directory into a techscan rules document.
/// With `merge_builtin`, techscan's own technologies that the source lacks
/// are added as well.
pub fn import(dir: &Path, merge_builtin: bool) -> Result<(Value, ImportReport)> {
    let (cats_path, techs_dir) = locate(dir)?;
    let cats_json: Map<String, Value> = serde_json::from_str(
        &std::fs::read_to_string(&cats_path)
            .with_context(|| format!("reading {}", cats_path.display()))?,
    )
    .context("parsing categories.json")?;
    let categories: HashMap<String, String> = cats_json
        .iter()
        .filter_map(|(id, c)| Some((id.clone(), c.get("name")?.as_str()?.to_string())))
        .collect();

    let mut files: Vec<PathBuf> = std::fs::read_dir(&techs_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();

    let mut conv = Converter {
        categories: &categories,
        report: ImportReport {
            categories: categories.len(),
            ..Default::default()
        },
    };
    let mut techs: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for f in files {
        let data: Map<String, Value> = serde_json::from_str(&std::fs::read_to_string(&f)?)
            .with_context(|| format!("parsing {}", f.display()))?;
        for (name, t) in data {
            let Some(t) = t.as_object() else { continue };
            conv.report.source_technologies += 1;
            let converted = conv.convert(&name, t);
            techs.insert(name, converted);
        }
    }

    if merge_builtin {
        let builtin: Value = serde_json::from_str(CORE_RULES)?;
        let by_lc: HashMap<String, String> = techs
            .keys()
            .map(|k| (k.to_lowercase(), k.clone()))
            .collect();
        if let Some(map) = builtin["technologies"].as_object() {
            for (name, t) in map {
                let Some(t) = t.as_object() else { continue };
                match by_lc.get(&name.to_lowercase()) {
                    // Known to both: keep theirs, add our signals. Many of their
                    // rules rely on JavaScript globals we cannot evaluate, which
                    // our static patterns make up for (e.g. Next.js).
                    Some(theirs) => {
                        if merge_signals(techs.get_mut(theirs).expect("present"), t) {
                            conv.report.builtin_merged += 1;
                        }
                    }
                    None => {
                        techs.insert(name.clone(), t.clone());
                        conv.report.builtin_added += 1;
                    }
                }
            }
        }
    }

    // Drop references to technologies that do not exist (or were renamed).
    let names: BTreeSet<String> = techs.keys().map(|k| k.to_lowercase()).collect();
    let mut report = conv.report;
    for (tech, t) in techs.iter_mut() {
        for field in ["implies", "excludes", "requires"] {
            let Some(list) = t.get(field).map(as_str_list) else {
                continue;
            };
            let kept: Vec<String> = list
                .into_iter()
                .filter(|r| {
                    let target = r
                        .split("\\;")
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_lowercase();
                    let ok = names.contains(&target);
                    if !ok {
                        report.references_dropped += 1;
                        report.drop_example(format!("{tech} / {field}: unknown technology {r:?}"));
                    }
                    ok
                })
                .collect();
            if kept.is_empty() {
                t.remove(field);
            } else {
                t.insert(field.into(), json!(kept));
            }
        }
        if !SIGNAL_FIELDS.iter().any(|f| t.contains_key(*f)) {
            report.without_static_signals += 1;
        }
    }
    report.output_technologies = techs.len();

    let source = match git_head(dir) {
        Some(commit) => format!("enthec/webappanalyzer commit {commit}"),
        None => "enthec/webappanalyzer".to_string(),
    };
    let doc = json!({
        "$comment": format!(
            "Generated by `techscan import-wappalyzer` from Wappalyzer-format rules ({source}{}). \
             Source: https://github.com/enthec/webappanalyzer, a continuation of Wappalyzer; GPL-3.0. \
             Do not edit by hand: regenerate with scripts/update-rules.sh.",
            if merge_builtin { ", merged with techscan's data/technologies.json" } else { "" }
        ),
        "technologies": techs,
    });
    // Final check: the result must load.
    RuleSet::from_json(&doc.to_string()).context("converted rules failed to load")?;
    Ok((doc, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, rel: &str, content: &str) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    #[test]
    fn converts_wappalyzer_layout() {
        let dir = std::env::temp_dir().join(format!("techscan-wa-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        write(
            &dir,
            "src/categories.json",
            r#"{"1": {"name": "CMS", "priority": 1}, "12": {"name": "JavaScript frameworks", "priority": 8}}"#,
        );
        write(
            &dir,
            "src/technologies/a.json",
            r#"{
              "AcmeCMS": {
                "cats": [1], "website": "https://acme.example", "icon": "acme.svg", "saas": true,
                "scriptSrc": ["/acme-([\\d.]+)\\.js\\;version:\\1", "(?<=ok)lookbehind", "bad(regex"],
                "scripts": ["acmeInit\\("],
                "js": {"Acme.version": ""},
                "meta": {"generator": "^Acme"},
                "headers": {"X-Acme": ""},
                "dom": {"div#acme": {"exists": ""}, "p.acme": {"properties": {"x": ""}}, "div[[bad": {"exists": ""}},
                "implies": ["AcmeJS\\;confidence:50", "NoSuchTech"],
                "requiresCategory": [12]
              },
              "AcmeJS": {"cats": [12], "js": {"AcmeJS": ""}}
            }"#,
        );
        let (doc, report) = import(&dir, false).unwrap();
        let acme = &doc["technologies"]["AcmeCMS"];
        assert_eq!(acme["cats"], json!(["CMS"]));
        assert_eq!(
            acme["scripts"],
            json!(["/acme-([\\d.]+)\\.js\\;version:\\1", "(?<=ok)lookbehind"])
        );
        assert_eq!(acme["inlineJs"], json!(["acmeInit\\("]));
        assert_eq!(acme["meta"]["generator"], json!(["^Acme"]));
        assert_eq!(acme["dom"], json!({"div#acme": {"exists": ""}}));
        assert_eq!(acme["implies"], json!(["AcmeJS\\;confidence:50"]));
        assert_eq!(acme["requiresCategory"], json!(["JavaScript frameworks"]));
        assert!(acme.get("icon").is_none() && acme.get("js").is_none());
        assert_eq!(report.source_technologies, 2);
        assert_eq!(report.patterns_dropped, 1);
        assert_eq!(report.selectors_dropped, 1);
        assert_eq!(report.dom_property_checks_dropped, 1);
        assert_eq!(report.references_dropped, 1);
        assert_eq!(report.unsupported_fields["js"], 2);
        assert_eq!(report.without_static_signals, 1);

        let (doc, report) = import(&dir, true).unwrap();
        assert!(report.builtin_added > 100);
        assert!(doc["technologies"]["WordPress"].is_object());

        // A technology in both sets keeps theirs and gains our patterns.
        write(
            &dir,
            "src/technologies/n.json",
            r#"{"Next.js": {"cats": [12], "js": {"__NEXT_DATA__": ""}, "headers": {"x-powered-by": "^Next\\.js"}}}"#,
        );
        let (doc, report) = import(&dir, true).unwrap();
        let next = &doc["technologies"]["Next.js"];
        assert_eq!(next["cats"], json!(["JavaScript frameworks"]));
        assert_eq!(next["headers"]["x-powered-by"], json!("^Next\\.js"));
        assert!(as_str_list(&next["scripts"]).contains(&"/_next/static/".to_string()));
        assert!(report.builtin_merged >= 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

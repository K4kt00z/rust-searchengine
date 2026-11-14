//! Check fingerprint rules for problems that load fine but hurt detection:
//! patterns the literal prefilter cannot use (they run against every page),
//! look-around patterns that need the slower backtracking engine, and
//! technologies that can never be detected.
//!
//! ```text
//! cargo run --example lint_rules -- data/technologies.json            # problems only
//! cargo run --example lint_rules -- data/technologies.json Astro Ghost # explain these rules
//! cargo run --example lint_rules -- bundled                            # the default set
//! ```
//!
//! The first argument is a rules file, `core` or `bundled`. With technology
//! names, every pattern of those technologies is listed with what the
//! prefilter keys on. Exits non-zero if any problem is found (for those
//! technologies only, when names are given).

use std::collections::HashSet;
use std::path::Path;

use techscan::detector::required_literals;
use techscan::fingerprints::{Engine, Pattern, RuleSet, Technology};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(spec) = args.first() else {
        eprintln!("usage: lint_rules <rules.json|core|bundled> [technology names…]");
        std::process::exit(2);
    };
    let rules = match RuleSet::load(Some(Path::new(spec))) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rules failed to load: {e:#}");
            std::process::exit(1);
        }
    };
    let names: Vec<&String> = args[1..].iter().collect();
    let mut selected: Vec<&Technology> = Vec::new();
    for n in &names {
        match rules.get(n) {
            Some(t) => selected.push(t),
            None => {
                eprintln!(
                    "unknown technology {n:?} (names are case-insensitive but otherwise exact)"
                );
                std::process::exit(1);
            }
        }
    }
    let verbose = !selected.is_empty();
    if selected.is_empty() {
        selected = rules.technologies.iter().collect();
    }

    let implied: HashSet<String> = rules
        .technologies
        .iter()
        .flat_map(|t| t.implies.iter().map(|i| i.name.to_lowercase()))
        .collect();

    let mut problems = 0;
    for t in selected {
        let mut lines: Vec<String> = Vec::new();
        let mut bad = 0;
        let mut signals = 0;

        let mut check = |field: &str, key: Option<&str>, p: &Pattern, prefiltered: bool| {
            signals += 1;
            let label = match key {
                Some(k) => format!("{field}[{k}]"),
                None => field.to_string(),
            };
            let engine = match p.regex {
                Engine::Std(_) => "regex",
                Engine::Fancy(_) => "fancy-regex",
            };
            let mut notes = Vec::new();
            if matches!(p.regex, Engine::Fancy(_)) {
                notes.push(
                    "uses look-around: slower backtracking engine, avoid if possible".to_string(),
                );
                bad += 1;
            }
            if prefiltered && matches!(p.regex, Engine::Std(_)) {
                match required_literals(&p.source) {
                    None => {
                        notes.push("NO LITERALS: runs against every page".to_string());
                        bad += 1;
                    }
                    Some(lits) => {
                        let shortest = lits.iter().map(String::len).min().unwrap_or(0);
                        if shortest < 3 {
                            notes
                                .push(format!("weak prefilter: shortest literal {shortest} chars"));
                        }
                        if verbose {
                            notes.push(format!("prefilter: {lits:?}"));
                        }
                    }
                }
            }
            if verbose || !notes.is_empty() {
                let mut line = format!("  {label:<16} {engine:<11} {:?}", p.source);
                if let Some(v) = &p.version {
                    line.push_str(&format!("  version:{v}"));
                }
                if p.confidence != 100 {
                    line.push_str(&format!("  confidence:{}", p.confidence));
                }
                for n in notes {
                    line.push_str(&format!("\n  {:<16} ↳ {n}", ""));
                }
                lines.push(line);
            }
        };

        for p in &t.html {
            check("html", None, p, true);
        }
        for p in &t.scripts {
            check("scripts", None, p, true);
        }
        for p in &t.inline_js {
            check("inlineJs", None, p, true);
        }
        for p in &t.text {
            check("text", None, p, true);
        }
        for p in &t.css {
            check("css", None, p, true);
        }
        for p in &t.url {
            check("url", None, p, false);
        }
        for (k, p) in &t.headers {
            check("headers", Some(k), p, false);
        }
        for (_, p) in &t.cookies {
            check("cookies", None, p, false);
        }
        for (k, p) in &t.meta {
            check("meta", Some(k), p, false);
        }
        for rule in &t.dom {
            signals += 1;
            if rule.literals.is_empty() {
                lines.push(
                    "  dom              selector has no literals: evaluated on every page".into(),
                );
                bad += 1;
            } else if verbose {
                lines.push(format!("  dom              prefilter: {:?}", rule.literals));
            }
        }
        if signals == 0 && !implied.contains(&t.name.to_lowercase()) {
            lines.push("  no signals and nothing implies it: can never be detected".into());
            bad += 1;
        } else if signals == 0 && verbose {
            lines.push("  no signals of its own: only detected when implied".into());
        }
        if verbose {
            lines.insert(0, format!("  categories: {}", t.categories.join(", ")));
            if !t.implies.is_empty() {
                let i: Vec<String> = t.implies.iter().map(|i| i.name.clone()).collect();
                lines.push(format!("  implies: {}", i.join(", ")));
            }
        }
        if !lines.is_empty() {
            println!("{}", t.name);
            for l in lines {
                println!("{l}");
            }
        }
        problems += bad;
    }
    if problems > 0 {
        println!("\n{problems} problem(s) found");
        std::process::exit(1);
    } else if !verbose {
        println!(
            "no problems found in {} technologies",
            rules.technologies.len()
        );
    }
}

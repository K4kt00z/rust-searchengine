//! Measure parse + detection time per page for a rule set:
//!
//! ```text
//! cargo run --release --example bench_detect -- rules.json wordpress.org www.bbc.com
//! ```

use std::sync::Arc;
use std::time::Instant;
use techscan::{crawler::*, db::Db, detector::Detector, fingerprints::RuleSet, page::Page};
#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let t = Instant::now();
    let rules = RuleSet::load_file(std::path::Path::new(&args[1])).unwrap();
    let det = Detector::new(rules.clone());
    println!(
        "load+index {} techs: {:?}",
        rules.technologies.len(),
        t.elapsed()
    );
    let c = Crawler::new(
        CrawlConfig::default(),
        Arc::new(Detector::new(rules)),
        Db::open_in_memory().unwrap(),
    )
    .unwrap();
    for u in &args[2..] {
        let p = c.fetch_page(&parse_seed(u).unwrap()).await.unwrap();
        let body = p.html.clone();
        let n = 5;
        let t = Instant::now();
        let mut d = vec![];
        for _ in 0..n {
            let (page, doc) = Page::parse(p.url.clone(), 200, p.headers.clone(), &body);
            d = det.detect_with_doc(&page, &doc);
        }
        let t2 = Instant::now();
        for _ in 0..n {
            let _ = Page::parse(p.url.clone(), 200, p.headers.clone(), &body);
        }
        let parse = t2.elapsed() / n;
        let (page, doc) = Page::parse(p.url.clone(), 200, p.headers.clone(), &body);
        let t3 = Instant::now();
        for _ in 0..n {
            let _ = det.detect_with_doc(&page, &doc);
        }
        println!("   parse {:?}, detect {:?}", parse, t3.elapsed() / n);
        println!(
            "{u}: {} KB, {} detections, parse+detect {:?}/page",
            body.len() / 1024,
            d.len(),
            t.elapsed() / n
        );
    }
}

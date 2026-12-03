//! End-to-end: serve two fake websites locally, crawl them, search the index.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;

use techscan::crawler::{CrawlConfig, Crawler, parse_seed};
use techscan::db::{self, Db};
use techscan::detector::Detector;
use techscan::fingerprints::RuleSet;
use techscan::search::Query;

async fn spawn(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn crawl_and_search() {
    // Site B: a Next.js app on Vercel.
    let b = spawn(Router::new().route(
        "/",
        get(|| async {
            (
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (header::HeaderName::from_static("x-vercel-id"), "fra1::x"),
                ],
                r#"<html lang="de"><head><title>Pasta Planner</title>
                <script src="/_next/static/chunks/main.js"></script></head>
                <body><div id="__next">Plan your pasta week</div>
                <script id="__NEXT_DATA__" type="application/json">{}</script></body></html>"#,
            )
                .into_response()
        }),
    ))
    .await;

    // Site A: WordPress blog linking to site B; robots.txt hides /private.
    let link_b = b.clone();
    let a = spawn(
        Router::new()
            .route(
                "/",
                get(move || {
                    let b = link_b.clone();
                    async move {
                        (
                            [(header::CONTENT_TYPE, "text/html"), (header::SERVER, "nginx/1.25.3")],
                            format!(
                                r#"<html lang="en"><head><title>Cooking Blog</title>
                                <meta name="generator" content="WordPress 6.5.3">
                                <meta name="description" content="Recipes for bread and olive oil">
                                <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script></head>
                                <body><a href="/about">About</a> <a href="/private/x">secret</a>
                                <a href="{b}/">Our planner</a></body></html>"#
                            ),
                        )
                    }
                }),
            )
            .route(
                "/about",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/html")],
                        r#"<html><body><p>About sourdough</p><script src="https://www.googletagmanager.com/gtag/js?id=G-XYZ"></script></body></html>"#,
                    )
                }),
            )
            .route("/private/x", get(|| async { "<html><body>should never be fetched: secretword</body></html>" }))
            .route("/robots.txt", get(|| async { "User-agent: *\nDisallow: /private/\n" })),
    )
    .await;

    let db = Db::open_in_memory().unwrap();
    let rules = RuleSet::load_default().unwrap();
    db.with(|c| db::sync_rules(c, &rules)).unwrap();
    let crawler = Arc::new(
        Crawler::new(
            CrawlConfig {
                concurrency: 2,
                max_sites: Some(10),
                pages_per_site: 5,
                delay: Duration::from_millis(10),
                allow_private_addresses: true, // the test servers are on 127.0.0.1
                ..Default::default()
            },
            Arc::new(Detector::new(rules)),
            db.clone(),
        )
        .unwrap(),
    );
    crawler.add_seeds(&[parse_seed(&a).unwrap()]).await.unwrap();
    let summary = tokio::time::timeout(Duration::from_secs(30), crawler.clone().run())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.sites_crawled, 2, "{summary:?}");
    assert_eq!(summary.sites_discovered, 1);

    let search = |q: &str| {
        let r = db.with(|c| db::search(c, &Query::parse(q), 1, 20)).unwrap();
        let mut hosts: Vec<String> = r.sites.iter().map(|s| s.origin.clone()).collect();
        hosts.sort();
        hosts
    };
    assert_eq!(search("tech:wordpress@6.5"), vec![a.clone()]);
    // (Wappalyzer files Next.js under "Web servers" too, so use a category only Nginx has.)
    assert_eq!(search("cat:\"reverse proxies\""), vec![a.clone()]);
    // Google Analytics was only on the /about sub page.
    assert_eq!(search("tech:\"google analytics\""), vec![a.clone()]);
    assert_eq!(search("sourdough"), vec![a.clone()]);
    assert_eq!(search("tech:next.js tech:vercel lang:de"), vec![b.clone()]);
    assert_eq!(search("cat:\"javascript frameworks\""), vec![b.clone()]);
    // robots.txt was honoured.
    assert!(search("secretword").is_empty());

    let site = db.with(|c| db::get_site(c, &a)).unwrap().unwrap();
    assert_eq!(site.pages_crawled, 2);
    assert_eq!(site.title, "Cooking Blog");
    let wp = site
        .technologies
        .iter()
        .find(|t| t.name == "WordPress")
        .unwrap();
    assert_eq!(wp.version, "6.5.3");
    let names: Vec<&str> = site.technologies.iter().map(|t| t.name.as_str()).collect();
    for expected in ["Nginx", "PHP", "MySQL", "jQuery", "Google Analytics"] {
        assert!(
            names.contains(&expected),
            "{expected} missing from {names:?}"
        );
    }

    // Re-running with an empty frontier finishes immediately.
    let again = crawler.clone().run().await.unwrap();
    assert_eq!(again.sites_crawled, 2); // counters are cumulative per crawler
}

#[tokio::test]
async fn web_ui_and_api() {
    let db = Db::open_in_memory().unwrap();
    let rules = RuleSet::load_default().unwrap();
    db.with(|c| {
        db::sync_rules(c, &rules)?;
        db::store_site(
            c,
            &db::SiteRecord {
                origin: "https://shop.example".into(),
                host: "shop.example".into(),
                title: "Shoe <Shop>".into(),
                // Comes straight from `<html lang>` on an untrusted page.
                language: "<script>alert(1)</script>".into(),
                technologies: vec![techscan::detector::Detection {
                    name: "Shopify".into(),
                    categories: vec!["Ecommerce".into()],
                    version: String::new(),
                    confidence: 100,
                    evidence: vec!["script src".into()],
                }],
                ..Default::default()
            },
        )
    })
    .unwrap();
    let base = spawn(techscan::web::router(techscan::web::AppState { db })).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let get = |path: &str| {
        let url = format!("{base}{path}");
        let client = client.clone();
        async move {
            let r = client.get(url).send().await.unwrap();
            (r.status().as_u16(), r.text().await.unwrap())
        }
    };

    let (status, html) = get("/?q=tech%3Ashopify").await;
    assert_eq!(status, 200);
    assert!(html.contains("Shoe &lt;Shop&gt;"), "title must be escaped");
    assert!(html.contains("1 matching site"));

    let (status, json) = get("/api/search?q=cat:ecommerce").await;
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["results"]["total"], 1);
    assert_eq!(
        v["results"]["sites"][0]["technologies"][0]["name"],
        "Shopify"
    );

    let (status, html) = get("/site/shop.example").await;
    assert_eq!(status, 200);
    assert!(
        !html.contains("<script>alert(1)"),
        "language must be escaped"
    );
    assert!(html.contains("&lt;script&gt;alert(1)"));
    assert_eq!(get("/site/missing.example").await.0, 404);
    assert_eq!(get("/api/sites/missing.example").await.0, 404);
    let (_, techs) = get("/api/technologies").await;
    assert!(techs.contains("\"Shopify\""));
    assert_eq!(get("/technologies").await.0, 200);
    // A malformed FTS query is reported, not a crash.
    assert_eq!(get("/?q=%22unbalanced").await.0, 200);
}

/// Regression: idle workers polling an empty queue must not use up
/// `max_sites` (with a small limit the crawl used to stop after one site).
#[tokio::test]
async fn max_sites_is_exact_and_events_are_sent() {
    use std::sync::{Arc as StdArc, OnceLock};
    // Four sites in a chain: site i links to site i+1.
    let bases: StdArc<OnceLock<Vec<String>>> = StdArc::new(OnceLock::new());
    let mut listeners = Vec::new();
    for _ in 0..4 {
        listeners.push(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let urls: Vec<String> = listeners
        .iter()
        .map(|l| format!("http://{}", l.local_addr().unwrap()))
        .collect();
    bases.set(urls.clone()).unwrap();
    for (i, listener) in listeners.into_iter().enumerate() {
        let bases = bases.clone();
        let app = Router::new().route(
            "/",
            get(move || {
                let next = bases.get().unwrap().get(i + 1).cloned().unwrap_or_default();
                async move {
                    (
                        [(header::CONTENT_TYPE, "text/html")],
                        format!(r#"<html><head><title>Site {i}</title></head><body><a href="{next}/">next</a></body></html>"#),
                    )
                }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    }

    let db = Db::open_in_memory().unwrap();
    let rules = RuleSet::load_core().unwrap();
    db.with(|c| db::sync_rules(c, &rules)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let crawler = Arc::new(
        Crawler::new(
            CrawlConfig {
                concurrency: 8,
                max_sites: Some(3),
                max_depth: 10,
                pages_per_site: 1,
                delay: Duration::from_millis(1),
                allow_private_addresses: true, // the test servers are on 127.0.0.1
                ..Default::default()
            },
            Arc::new(Detector::new(rules)),
            db.clone(),
        )
        .unwrap()
        .with_events(tx),
    );
    crawler
        .add_seeds(&[parse_seed(&urls[0]).unwrap()])
        .await
        .unwrap();
    let summary = tokio::time::timeout(Duration::from_secs(30), crawler.clone().run())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.sites_crawled, 3, "{summary:?}");
    assert_eq!(
        db.with(db::pending_count).unwrap(),
        1,
        "the fourth site stays queued"
    );

    let mut crawled = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let techscan::crawler::CrawlEvent::Crawled {
            origin, discovered, ..
        } = ev
        {
            assert_eq!(discovered, 1);
            crawled.push(origin);
        }
    }
    assert_eq!(crawled, urls[..3].to_vec());
}

/// Crawl `seed` with the core rules and return the crawler's summary.
async fn crawl_one(db: &Db, seed: &str, config: CrawlConfig) -> techscan::crawler::CrawlSummary {
    let rules = RuleSet::load_core().unwrap();
    db.with(|c| db::sync_rules(c, &rules)).unwrap();
    let crawler =
        Arc::new(Crawler::new(config, Arc::new(Detector::new(rules)), db.clone()).unwrap());
    crawler
        .add_seeds(&[parse_seed(seed).unwrap()])
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), crawler.run())
        .await
        .unwrap()
        .unwrap()
}

fn html(body: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html")], body)
}

/// A site reached through a cross-origin redirect is crawled under the
/// robots.txt of the origin it ends up on, not the one it started from.
#[tokio::test]
async fn redirect_target_uses_its_own_robots_txt() {
    let target = spawn(
        Router::new()
            .route(
                "/",
                get(|| async {
                    html(r#"<html><body><a href="/about">About</a> <a href="/private/x">x</a></body></html>"#)
                }),
            )
            .route("/about", get(|| async { html("<html><body>About us</body></html>") }))
            .route(
                "/private/x",
                get(|| async { html("<html><body>secretword</body></html>") }),
            )
            .route("/robots.txt", get(|| async { "User-agent: *\nDisallow: /private/\n" })),
    )
    .await;
    let to = format!("{target}/");
    let start = spawn(Router::new().route(
        "/",
        get(move || {
            let to = to.clone();
            async move { axum::response::Redirect::permanent(&to) }
        }),
    ))
    .await;

    let db = Db::open_in_memory().unwrap();
    let config = CrawlConfig {
        pages_per_site: 5,
        delay: Duration::from_millis(1),
        allow_private_addresses: true,
        ..Default::default()
    };
    let summary = crawl_one(&db, &start, config).await;
    assert_eq!(summary.sites_crawled, 1, "{summary:?}");
    let site = db.with(|c| db::get_site(c, &target)).unwrap().unwrap();
    assert_eq!(site.pages_crawled, 2, "/private/x must not be fetched");
    let hits = db
        .with(|c| db::search(c, &Query::parse("secretword"), 1, 20))
        .unwrap();
    assert_eq!(hits.total, 0);
}

/// A seed that redirects to a denied domain is not indexed.
#[tokio::test]
async fn redirect_to_denied_domain_is_skipped() {
    let target =
        spawn(Router::new().route("/", get(|| async { html("<html><body>hi</body></html>") })))
            .await;
    let to = format!("{target}/");
    let start = spawn(Router::new().route(
        "/",
        get(move || {
            let to = to.clone();
            async move { axum::response::Redirect::permanent(&to) }
        }),
    ))
    .await;
    // Reach the start site as `localhost` so only the target is 127.0.0.1.
    let start = start.replace("127.0.0.1", "localhost");

    let db = Db::open_in_memory().unwrap();
    let config = CrawlConfig {
        deny_domains: vec!["127.0.0.1".into()],
        delay: Duration::from_millis(1),
        allow_private_addresses: true,
        ..Default::default()
    };
    let summary = crawl_one(&db, &start, config).await;
    assert_eq!(summary.sites_crawled, 0, "{summary:?}");
    assert!(db.with(|c| db::get_site(c, &target)).unwrap().is_none());
}

/// A 403 from a CDN or WAF still tells us what the site runs on.
#[tokio::test]
async fn error_responses_are_fingerprinted() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let sub_hits = Arc::new(AtomicUsize::new(0));
    let hits = sub_hits.clone();
    let base = spawn(
        Router::new()
            .route(
                "/",
                get(|| async {
                    (
                        axum::http::StatusCode::FORBIDDEN,
                        [
                            (header::CONTENT_TYPE, "text/html"),
                            (header::SERVER, "cloudflare"),
                            (
                                header::HeaderName::from_static("cf-ray"),
                                "8a1b2c3d4e5f-FRA",
                            ),
                        ],
                        r#"<html><head><title>Attention Required!</title></head>
                        <body><a href="/about">about</a></body></html>"#,
                    )
                }),
            )
            .route(
                "/about",
                get(move || {
                    hits.fetch_add(1, Ordering::SeqCst);
                    async { html("<html><body>about</body></html>") }
                }),
            ),
    )
    .await;

    let db = Db::open_in_memory().unwrap();
    let config = CrawlConfig {
        pages_per_site: 5,
        delay: Duration::from_millis(1),
        allow_private_addresses: true,
        ..Default::default()
    };
    let summary = crawl_one(&db, &base, config).await;
    assert_eq!(summary.sites_failed, 1, "{summary:?}");
    assert_eq!(
        sub_hits.load(Ordering::SeqCst),
        0,
        "no sub-pages behind an error"
    );

    let site = db.with(|c| db::get_site(c, &base)).unwrap().unwrap();
    assert_eq!(site.status, Some(403));
    assert_eq!(site.error.as_deref(), Some("HTTP 403"));
    assert!(
        site.technologies.iter().any(|t| t.name == "Cloudflare"),
        "{:?}",
        site.technologies
    );
    let search = |q: &str| {
        db.with(|c| db::search(c, &Query::parse(q), 1, 20))
            .unwrap()
            .total
    };
    assert_eq!(
        search("tech:cloudflare"),
        0,
        "failed sites are hidden by default"
    );
    assert_eq!(search("tech:cloudflare errors:yes"), 1);
}

/// A test server that answers every path with `response`, counting requests.
fn counting_site(
    hits: Arc<std::sync::atomic::AtomicUsize>,
    response: impl IntoResponse + Clone + Send + Sync + 'static,
) -> Router {
    use std::sync::atomic::Ordering;
    Router::new().fallback(move || {
        hits.fetch_add(1, Ordering::SeqCst);
        let r = response.clone();
        async move { r }
    })
}

/// Without `allow_private_addresses`, loopback and other internal addresses
/// are never contacted, whether given as an IP or as a name resolving to one.
#[tokio::test]
async fn private_addresses_are_refused_by_default() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let base = spawn(counting_site(
        hits.clone(),
        (
            [(header::CONTENT_TYPE, "text/html")],
            "<html><body>internal</body></html>",
        ),
    ))
    .await;

    for seed in [base.clone(), base.replace("127.0.0.1", "localhost")] {
        let db = Db::open_in_memory().unwrap();
        let config = CrawlConfig {
            delay: Duration::from_millis(1),
            ..Default::default()
        };
        let summary = crawl_one(&db, &seed, config).await;
        assert_eq!(summary.sites_failed, 1, "{seed}: {summary:?}");
        let site = db.with(|c| db::get_site(c, &seed)).unwrap().unwrap();
        let error = site.error.unwrap_or_default();
        assert!(
            error.contains("private or reserved address"),
            "{seed}: {error}"
        );
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "nothing may reach the server"
    );
}

/// Every redirect hop is checked against the domain filters, not just where
/// the chain ends up.
#[tokio::test]
async fn redirect_through_denied_domain_is_not_followed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let end =
        spawn(Router::new().route("/", get(|| async { html("<html><body>end</body></html>") })))
            .await
            .replace("127.0.0.1", "localhost");
    // The middle hop is 127.0.0.1, which is denied.
    let hop_hits = Arc::new(AtomicUsize::new(0));
    let to_end = format!("{end}/");
    let hop = spawn(counting_site(
        hop_hits.clone(),
        axum::response::Redirect::temporary(&to_end),
    ))
    .await;
    let to_hop = format!("{hop}/");
    let start = spawn(Router::new().route(
        "/",
        get(move || {
            let to = to_hop.clone();
            async move { axum::response::Redirect::temporary(&to) }
        }),
    ))
    .await
    .replace("127.0.0.1", "localhost");

    let db = Db::open_in_memory().unwrap();
    let config = CrawlConfig {
        deny_domains: vec!["127.0.0.1".into()],
        delay: Duration::from_millis(1),
        allow_private_addresses: true,
        ..Default::default()
    };
    let summary = crawl_one(&db, &start, config).await;
    assert_eq!(summary.sites_crawled, 0, "{summary:?}");
    assert_eq!(
        hop_hits.load(Ordering::SeqCst),
        0,
        "the denied hop was requested"
    );
    let site = db.with(|c| db::get_site(c, &start)).unwrap().unwrap();
    let error = site.error.unwrap_or_default();
    assert!(error.contains("not an allowed domain"), "{error}");
}

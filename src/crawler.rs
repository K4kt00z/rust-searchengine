//! The crawler.
//!
//! The unit of work is a *site* (an origin such as `https://example.com`).
//! For each site the crawler:
//!
//! 1. fetches and honours `robots.txt`,
//! 2. fetches the start page plus a few same-site pages,
//! 3. runs technology detection on every page and merges the results,
//! 4. stores the site, its technologies and its text in the index, and
//! 5. adds newly discovered external sites to the persistent frontier.
//!
//! Pages of one site are fetched sequentially (politely); many sites are
//! crawled concurrently. The frontier lives in SQLite, so an interrupted
//! crawl can be resumed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use texting_robots::Robot;
use tracing::{debug, info, warn};
use url::Url;

use crate::db::{self, Db, SiteRecord};
use crate::detector::{Detection, Detector, PageHits};
use crate::page::{Page, decode_html, truncate_at_char};

pub const DEFAULT_USER_AGENT: &str = concat!(
    "techscan/",
    env!("CARGO_PKG_VERSION"),
    " (+https://github.com/k4kt00z/rust-searchengine; technology survey crawler)"
);

/// Extensions that are never HTML pages.
const SKIP_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "svg", "ico", "bmp", "avif", "pdf", "zip", "gz", "tar",
    "rar", "7z", "exe", "dmg", "mp3", "mp4", "m4a", "webm", "avi", "mov", "wav", "ogg", "css",
    "js", "json", "xml", "rss", "atom", "txt", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "woff", "woff2", "ttf", "eot", "apk", "iso",
];

#[derive(Debug, Clone)]
pub struct CrawlConfig {
    pub user_agent: String,
    /// Number of sites crawled in parallel.
    pub concurrency: usize,
    /// Stop after this many sites (None = until the frontier is empty).
    pub max_sites: Option<usize>,
    /// How many links away from a seed site we may wander.
    pub max_depth: u32,
    /// Pages fetched per site (start page included).
    pub pages_per_site: usize,
    /// Enqueue external sites discovered via links.
    pub follow_external: bool,
    /// At most this many new external sites are enqueued per crawled site.
    pub max_external_per_site: usize,
    pub timeout: Duration,
    /// Minimum delay between two requests to the same site.
    pub delay: Duration,
    pub respect_robots: bool,
    pub max_body_bytes: usize,
    /// If non-empty, only hosts equal to / below one of these domains are crawled.
    pub allow_domains: Vec<String>,
    /// Hosts equal to / below one of these domains are never crawled.
    pub deny_domains: Vec<String>,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        CrawlConfig {
            user_agent: DEFAULT_USER_AGENT.to_string(),
            concurrency: 16,
            max_sites: Some(100),
            max_depth: 2,
            pages_per_site: 3,
            follow_external: true,
            max_external_per_site: 25,
            timeout: Duration::from_secs(15),
            delay: Duration::from_millis(500),
            respect_robots: true,
            max_body_bytes: 3 * 1024 * 1024,
            allow_domains: Vec::new(),
            deny_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct CrawlSummary {
    pub sites_crawled: usize,
    pub sites_failed: usize,
    pub pages_fetched: usize,
    pub sites_discovered: usize,
}

/// Progress notifications for front ends (see [`Crawler::with_events`]).
#[derive(Debug, Clone)]
pub enum CrawlEvent {
    /// A site was crawled and stored.
    Crawled {
        origin: String,
        pages: usize,
        /// Detected technologies, `Name version` when a version is known.
        technologies: Vec<String>,
        /// New sites added to the frontier from this one.
        discovered: usize,
    },
    /// A site could not be crawled (the error is stored with it).
    Failed { origin: String, error: String },
    /// A site was skipped, e.g. it redirects to an already crawled origin.
    Skipped { origin: String, reason: String },
}

pub struct Crawler {
    config: CrawlConfig,
    client: reqwest::Client,
    detector: Arc<Detector>,
    db: Db,
    shutdown: Arc<AtomicBool>,
    stats: Stats,
    events: Option<tokio::sync::mpsc::UnboundedSender<CrawlEvent>>,
}

#[derive(Default)]
struct Stats {
    crawled: AtomicUsize,
    failed: AtomicUsize,
    pages: AtomicUsize,
    discovered: AtomicUsize,
}

/// Turn user input like `example.com` or `https://example.com/blog` into a URL.
pub fn parse_seed(s: &str) -> Result<Url> {
    let s = s.trim();
    let with_scheme = if s.contains("://") {
        s.to_string()
    } else {
        format!("https://{s}")
    };
    let url = Url::parse(&with_scheme).with_context(|| format!("invalid seed {s:?}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("seed {s:?} is not an http(s) URL");
    }
    Ok(url)
}

pub fn origin_of(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn robots_allow(robot: &Option<Robot>, url: &Url) -> bool {
    robot.as_ref().is_none_or(|r| r.allowed(url.as_str()))
}

fn domain_matches(host: &str, domain: &str) -> bool {
    let domain = domain.trim_start_matches('.').to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn looks_like_page(url: &Url) -> bool {
    let path = url.path().to_ascii_lowercase();
    match path.rsplit_once('.') {
        Some((_, ext)) if !ext.contains('/') => !SKIP_EXTENSIONS.contains(&ext),
        _ => true,
    }
}

impl Crawler {
    pub fn new(config: CrawlConfig, detector: Arc<Detector>, db: Db) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(&config.user_agent)
            .timeout(config.timeout)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::limited(8))
            .pool_max_idle_per_host(2)
            .build()
            .context("building HTTP client")?;
        Ok(Crawler {
            config,
            client,
            detector,
            db,
            shutdown: Arc::new(AtomicBool::new(false)),
            stats: Stats::default(),
            events: None,
        })
    }

    /// Send a [`CrawlEvent`] for every site to `tx`.
    pub fn with_events(mut self, tx: tokio::sync::mpsc::UnboundedSender<CrawlEvent>) -> Self {
        self.events = Some(tx);
        self
    }

    fn emit(&self, event: CrawlEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(event);
        }
    }

    /// Counters for this crawler so far.
    pub fn summary(&self) -> CrawlSummary {
        CrawlSummary {
            sites_crawled: self.stats.crawled.load(Ordering::Relaxed),
            sites_failed: self.stats.failed.load(Ordering::Relaxed),
            pages_fetched: self.stats.pages.load(Ordering::Relaxed),
            sites_discovered: self.stats.discovered.load(Ordering::Relaxed),
        }
    }

    /// A flag that, once set, makes workers stop after their current site.
    pub fn shutdown_handle(&self) -> Arc<AtomicBool> {
        self.shutdown.clone()
    }

    pub fn host_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        if self
            .config
            .deny_domains
            .iter()
            .any(|d| domain_matches(&host, d))
        {
            return false;
        }
        self.config.allow_domains.is_empty()
            || self
                .config
                .allow_domains
                .iter()
                .any(|d| domain_matches(&host, d))
    }

    /// Add seed URLs to the frontier (re-queuing them if already crawled).
    pub async fn add_seeds(&self, seeds: &[Url]) -> Result<usize> {
        let items: Vec<(String, String, u32)> = seeds
            .iter()
            .filter(|u| self.host_allowed(u.host_str().unwrap_or_default()))
            .map(|u| (origin_of(u), u.to_string(), 0))
            .collect();
        self.db.call(move |c| db::enqueue(c, &items, true)).await
    }

    /// Crawl until the frontier is exhausted, `max_sites` is reached or a
    /// shutdown is requested.
    pub async fn run(self: Arc<Self>) -> Result<CrawlSummary> {
        let reset = self.db.call(db::reset_active).await?;
        if reset > 0 {
            info!("resuming: {reset} interrupted site(s) returned to the queue");
        }
        // Number of sites started; checking it against max_sites and claiming
        // the next site happen under one lock, so idle workers polling for work
        // never count against the limit.
        let started = Arc::new(tokio::sync::Mutex::new(0usize));
        let active = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::new();
        for id in 0..self.config.concurrency.max(1) {
            let this = self.clone();
            let started = started.clone();
            let active = active.clone();
            workers.push(tokio::spawn(async move {
                this.worker(id, started, active).await
            }));
        }
        for w in workers {
            w.await??;
        }
        Ok(self.summary())
    }

    async fn worker(
        &self,
        id: usize,
        started: Arc<tokio::sync::Mutex<usize>>,
        active: Arc<AtomicUsize>,
    ) -> Result<()> {
        loop {
            if self.shutdown.load(Ordering::Relaxed) {
                return Ok(());
            }
            // Count as active before claiming, so that another worker seeing an
            // empty queue does not conclude the crawl is over while we may be
            // about to add to it.
            active.fetch_add(1, Ordering::SeqCst);
            let job = {
                let mut started = started.lock().await;
                if self.config.max_sites.is_some_and(|max| *started >= max) {
                    active.fetch_sub(1, Ordering::SeqCst);
                    return Ok(());
                }
                let job = self.db.call(db::claim_next).await?;
                if job.is_some() {
                    *started += 1;
                }
                job
            };
            match job {
                Some((origin, url, depth)) => {
                    debug!(worker = id, %origin, "claimed");
                    if let Err(e) = self.crawl_site(&origin, &url, depth).await {
                        warn!(%origin, "crawl failed: {e:#}");
                        self.emit(CrawlEvent::Failed {
                            origin: origin.clone(),
                            error: format!("{e:#}"),
                        });
                    }
                    let o = origin.clone();
                    self.db.call(move |c| db::finish_frontier(c, &o)).await?;
                    active.fetch_sub(1, Ordering::SeqCst);
                }
                None => {
                    let still_active = active.fetch_sub(1, Ordering::SeqCst) - 1;
                    if still_active == 0 {
                        // Nobody is crawling, so nobody can add work: done.
                        let pending = self.db.call(db::pending_count).await?;
                        if pending == 0 {
                            return Ok(());
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }

    /// Crawl one site and store the result.
    pub async fn crawl_site(&self, origin: &str, start_url: &str, depth: u32) -> Result<()> {
        let start = Url::parse(start_url)?;
        let host = start.host_str().unwrap_or_default().to_string();

        let mut robot = self.robots_for(origin).await;
        let mut record = SiteRecord {
            origin: origin.to_string(),
            host: host.clone(),
            ..Default::default()
        };

        if !robots_allow(&robot, &start) {
            return self
                .store_failed(record, "disallowed by robots.txt".into())
                .await;
        }

        // --- start page -----------------------------------------------------
        let first = match self.fetch_and_scan(&start).await {
            Ok(p) => p,
            Err(e) => return self.store_failed(record, format!("{e:#}")).await,
        };

        // Redirected to another origin (e.g. example.com -> www.example.com):
        // index the site under its final origin.
        let final_origin = origin_of(&first.0.url);
        if final_origin != origin {
            let final_host = first.0.url.host_str().unwrap_or_default().to_string();
            if !self.host_allowed(&final_host) {
                info!("{origin}: redirects to {final_origin}, which is not an allowed domain");
                self.emit(CrawlEvent::Skipped {
                    origin: origin.to_string(),
                    reason: format!("redirects to {final_origin}, which is not an allowed domain"),
                });
                return Ok(());
            }
            record.origin = final_origin.clone();
            record.host = final_host;
            let (o, u) = (final_origin.clone(), first.0.url.to_string());
            let ours = self
                .db
                .call(move |c| db::claim_alias(c, &o, &u, depth))
                .await?;
            if !ours {
                info!("{origin}: redirects to {final_origin}, which is already crawled");
                self.emit(CrawlEvent::Skipped {
                    origin: origin.to_string(),
                    reason: format!("redirects to {final_origin}, which is already crawled"),
                });
                return Ok(());
            }
            // From here on the site is the redirect target, so its own
            // robots.txt (and Crawl-delay) applies.
            robot = self.robots_for(&final_origin).await;
            if !robots_allow(&robot, &first.0.url) {
                return self
                    .store_failed(record, "disallowed by robots.txt".into())
                    .await;
            }
        }
        let site_origin = record.origin.clone();
        let delay = robot
            .as_ref()
            .and_then(|r| r.delay)
            .map(|d| Duration::from_secs_f32(d.clamp(0.0, 10.0)))
            .unwrap_or(Duration::ZERO)
            .max(self.config.delay);

        // An error page (often a CDN or WAF block) is fingerprinted from what
        // it sent, but not crawled further: its links are not the site's.
        if first.0.status >= 400 {
            let (page, hits) = first;
            record.final_url = Some(page.url.to_string());
            record.status = Some(page.status);
            record.title = page.title;
            record.description = page.description;
            record.language = page.language;
            record.pages_crawled = 1;
            record.technologies = self.detector.detect_site([hits]);
            self.stats.pages.fetch_add(1, Ordering::Relaxed);
            return self
                .store_failed(record, format!("HTTP {}", page.status))
                .await;
        }

        let (first_page, first_hits) = first;
        let mut pages = vec![first_page];
        let mut hits = vec![first_hits];

        // --- a few more same-site pages ---------------------------------------
        let mut seen: HashSet<String> = pages.iter().map(|p| p.url.to_string()).collect();
        seen.insert(start.to_string());
        let mut candidates: Vec<Url> = pages[0]
            .links
            .iter()
            .filter(|u| origin_of(u) == site_origin && looks_like_page(u))
            .filter(|u| seen.insert(u.to_string()))
            .cloned()
            .collect();
        // Prefer short, shallow paths (/about, /blog) over deep ones.
        candidates.sort_by_key(|u| {
            (
                u.path().matches('/').count(),
                u.query().is_some(),
                u.as_str().len(),
            )
        });
        for url in candidates
            .into_iter()
            .take(self.config.pages_per_site.saturating_sub(1))
        {
            if self.shutdown.load(Ordering::Relaxed) || !robots_allow(&robot, &url) {
                continue;
            }
            tokio::time::sleep(delay).await;
            match self.fetch_and_scan(&url).await {
                // Skip error pages, and pages that redirected off the site or
                // to a path robots.txt disallows.
                Ok((p, _)) if p.status >= 400 => debug!(%url, "subpage: HTTP {}", p.status),
                Ok((p, _)) if origin_of(&p.url) != site_origin || !robots_allow(&robot, &p.url) => {
                    debug!(%url, "subpage redirected to {}", p.url)
                }
                Ok((p, d)) => {
                    pages.push(p);
                    hits.push(d);
                }
                Err(e) => debug!(%url, "subpage failed: {e:#}"),
            }
        }
        // Resolved over all pages at once, so a `requires` can be met by
        // another page of the site.
        let detections = self.detector.detect_site(hits);

        let home = &pages[0];
        record.final_url = Some(home.url.to_string());
        record.status = Some(home.status);
        record.title = home.title.clone();
        record.description = home.description.clone();
        record.language = home.language.clone();
        record.pages_crawled = pages.len() as u32;
        let mut body = String::new();
        for p in &pages {
            if !body.is_empty() {
                body.push_str(" \n ");
                if !p.title.is_empty() && p.title != home.title {
                    body.push_str(&p.title);
                    body.push(' ');
                }
            }
            body.push_str(&p.text);
        }
        truncate_at_char(&mut body, 48 * 1024);
        record.body = body;
        record.technologies = detections;

        let summary: Vec<String> = record
            .technologies
            .iter()
            .map(|d| {
                if d.version.is_empty() {
                    d.name.clone()
                } else {
                    format!("{} {}", d.name, d.version)
                }
            })
            .collect();
        let n = self.stats.crawled.fetch_add(1, Ordering::Relaxed) + 1;
        self.stats.pages.fetch_add(pages.len(), Ordering::Relaxed);
        info!(
            "[{n}] {} ({} page{}): {}",
            record.origin,
            pages.len(),
            if pages.len() == 1 { "" } else { "s" },
            if summary.is_empty() {
                "no technologies detected".to_string()
            } else {
                summary.join(", ")
            }
        );

        // --- discover external sites ---------------------------------------------
        let mut external: Vec<(String, String, u32)> = Vec::new();
        if self.config.follow_external && depth < self.config.max_depth {
            let mut origins = BTreeSet::new();
            for p in &pages {
                for link in &p.links {
                    let Some(h) = link.host_str() else { continue };
                    let o = origin_of(link);
                    if o == site_origin || o == origin || !self.host_allowed(h) {
                        continue;
                    }
                    if origins.insert(o.clone()) {
                        // Crawl the external site from its root.
                        let root = format!("{o}/");
                        external.push((o, root, depth + 1));
                    }
                    if external.len() >= self.config.max_external_per_site {
                        break;
                    }
                }
            }
        }

        let origin_owned = origin.to_string();
        let crawled_origin = record.origin.clone();
        let page_count = pages.len();
        let r = record;
        let added = self
            .db
            .call(move |c| {
                db::store_site(c, &r)?;
                if r.origin != origin_owned {
                    db::finish_frontier(c, &r.origin)?;
                }
                db::enqueue(c, &external, false)
            })
            .await?;
        self.stats.discovered.fetch_add(added, Ordering::Relaxed);
        self.emit(CrawlEvent::Crawled {
            origin: crawled_origin,
            pages: page_count,
            technologies: summary,
            discovered: added,
        });
        Ok(())
    }

    /// The robots.txt rules for `origin`, unless robots.txt is ignored.
    async fn robots_for(&self, origin: &str) -> Option<Robot> {
        if self.config.respect_robots {
            self.fetch_robots(origin).await
        } else {
            None
        }
    }

    /// Store a site that could not be crawled, with `error`, and report it.
    async fn store_failed(&self, mut record: SiteRecord, error: String) -> Result<()> {
        self.stats.failed.fetch_add(1, Ordering::Relaxed);
        info!("{}: {error}", record.origin);
        record.error = Some(error.clone());
        let origin = record.origin.clone();
        self.db.call(move |c| db::store_site(c, &record)).await?;
        self.emit(CrawlEvent::Failed { origin, error });
        Ok(())
    }

    async fn fetch_robots(&self, origin: &str) -> Option<Robot> {
        let url = format!("{origin}/robots.txt");
        let resp = self.client.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None; // 4xx: no rules; 5xx: be lenient
        }
        let bytes = read_limited(resp, 512 * 1024).await.ok()?;
        match Robot::new("techscan", &bytes) {
            Ok(r) => Some(r),
            Err(e) => {
                debug!(%origin, "unparseable robots.txt: {e}");
                None
            }
        }
    }

    /// Fetch a URL, parse it and detect its technologies. The HTML is parsed
    /// once and shared between page extraction and `dom` rules.
    pub async fn fetch_and_detect(&self, url: &Url) -> Result<(Page, Vec<Detection>)> {
        let (page, hits) = self.fetch_and_scan(url).await?;
        Ok((page, self.detector.detect_site([hits])))
    }

    /// Fetch and parse a URL and match it against the rules, leaving
    /// `implies`/`requires`/`excludes` to be resolved for the whole site.
    async fn fetch_and_scan(&self, url: &Url) -> Result<(Page, PageHits)> {
        let (final_url, status, headers, body) = self.fetch_raw(url).await?;
        let detector = self.detector.clone();
        tokio::task::spawn_blocking(move || {
            let (page, doc) = Page::parse(final_url, status, headers, &body);
            let hits = detector.scan_with_doc(&page, &doc);
            (page, hits)
        })
        .await
        .context("parsing page")
    }

    /// Fetch a URL and turn it into a [`Page`].
    pub async fn fetch_page(&self, url: &Url) -> Result<Page> {
        let (final_url, status, headers, body) = self.fetch_raw(url).await?;
        tokio::task::spawn_blocking(move || Page::from_parts(final_url, status, headers, &body))
            .await
            .context("parsing page")
    }

    async fn fetch_raw(
        &self,
        url: &Url,
    ) -> Result<(Url, u16, HashMap<String, Vec<String>>, String)> {
        let resp = self
            .client
            .get(url.as_str())
            .header(
                reqwest::header::ACCEPT,
                "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
            )
            .header(reqwest::header::ACCEPT_LANGUAGE, "en;q=0.9,*;q=0.5")
            .send()
            .await
            .map_err(|e| anyhow!(describe_reqwest_error(&e)))?;
        let final_url = resp.url().clone();
        let status = resp.status().as_u16();
        let mut headers: HashMap<String, Vec<String>> = HashMap::new();
        for (k, v) in resp.headers() {
            headers
                .entry(k.as_str().to_ascii_lowercase())
                .or_default()
                .push(String::from_utf8_lossy(v.as_bytes()).into_owned());
        }
        let content_type = headers
            .get("content-type")
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        // Error responses are returned too: a 403 or 503 from a CDN or WAF
        // still identifies it. Callers decide what to do with the status.
        let is_html = content_type.is_empty() || content_type.contains("html");
        let body = if is_html {
            let bytes = read_limited(resp, self.config.max_body_bytes).await?;
            decode_html(&bytes, &content_type)
        } else if status >= 400 {
            String::new()
        } else {
            bail!("not an HTML page ({content_type})");
        };
        Ok((final_url, status, headers, body))
    }
}

/// Read at most `limit` bytes of a response body (truncating, not failing).
async fn read_limited(resp: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let room = limit.saturating_sub(out.len());
        out.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

fn describe_reqwest_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_connect() {
        "connection failed".into()
    } else if e.is_redirect() {
        "too many redirects".into()
    } else {
        // Include the root cause, which is usually the informative part.
        let mut msg = e.to_string();
        let mut src = std::error::Error::source(e);
        while let Some(s) = src {
            msg = format!("{msg}: {s}");
            src = s.source();
        }
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_and_origins() {
        let u = parse_seed("Example.com/blog").unwrap();
        assert_eq!(u.as_str(), "https://example.com/blog");
        assert_eq!(origin_of(&u), "https://example.com");
        assert_eq!(
            origin_of(&parse_seed("http://a.example:8080/x").unwrap()),
            "http://a.example:8080"
        );
        assert!(parse_seed("ftp://x.example").is_err());
    }

    #[test]
    fn domain_filters() {
        let c = Crawler::new(
            CrawlConfig {
                allow_domains: vec!["example.com".into()],
                deny_domains: vec!["bad.example.com".into()],
                ..Default::default()
            },
            Arc::new(Detector::new(
                crate::fingerprints::RuleSet::load_core().unwrap(),
            )),
            Db::open_in_memory().unwrap(),
        )
        .unwrap();
        assert!(c.host_allowed("example.com"));
        assert!(c.host_allowed("www.example.com"));
        assert!(!c.host_allowed("notexample.com"));
        assert!(!c.host_allowed("x.bad.example.com"));
    }

    #[test]
    fn page_like_urls() {
        assert!(looks_like_page(
            &Url::parse("https://a.example/about").unwrap()
        ));
        assert!(looks_like_page(
            &Url::parse("https://a.example/index.php?x=1").unwrap()
        ));
        assert!(looks_like_page(
            &Url::parse("https://a.example/v1.2/docs").unwrap()
        ));
        assert!(!looks_like_page(
            &Url::parse("https://a.example/logo.PNG").unwrap()
        ));
        assert!(!looks_like_page(
            &Url::parse("https://a.example/file.pdf").unwrap()
        ));
    }
}

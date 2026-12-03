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
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use texting_robots::Robot;
use tracing::{debug, info, warn};
use url::{Host, Url};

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
    /// Connect to loopback, private, link-local and other non-public
    /// addresses. Off by default, so links on crawled pages cannot point the
    /// crawler at internal services (or cloud metadata endpoints).
    pub allow_private_addresses: bool,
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
            allow_private_addresses: false,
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
    policy: Arc<UrlPolicy>,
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

/// Whether a crawler of the public web may connect to `ip`. Loopback,
/// private, link-local (including the 169.254.169.254 cloud metadata
/// endpoint), carrier-grade NAT, multicast, documentation and reserved
/// ranges are not public.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19)))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(v4.into());
            }
            let s = v6.segments();
            // NAT64 (64:ff9b::/96) reaches the IPv4 address it embeds.
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [hi, lo] = [s[6], s[7]];
                let v4 = std::net::Ipv4Addr::from(((hi as u32) << 16) | lo as u32);
                return is_public_ip(v4.into());
            }
            !(s[..6] == [0; 6] // ::, ::1 and IPv4-compatible
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
        }
    }
}

/// Which URLs the crawler may request: checked before every request and on
/// every redirect hop. Host names are checked against the domain lists here;
/// the addresses they resolve to are filtered by [`PublicResolver`].
#[derive(Debug, Clone)]
struct UrlPolicy {
    allow_domains: Vec<String>,
    deny_domains: Vec<String>,
    allow_private_addresses: bool,
}

impl UrlPolicy {
    fn host_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        if self.deny_domains.iter().any(|d| domain_matches(&host, d)) {
            return false;
        }
        self.allow_domains.is_empty() || self.allow_domains.iter().any(|d| domain_matches(&host, d))
    }

    fn check(&self, url: &Url) -> std::result::Result<(), String> {
        let host = url.host_str().unwrap_or_default();
        if !self.host_allowed(host) {
            return Err(format!("{host} is not an allowed domain"));
        }
        let ip: Option<IpAddr> = match url.host() {
            Some(Host::Ipv4(a)) => Some(a.into()),
            Some(Host::Ipv6(a)) => Some(a.into()),
            _ => None,
        };
        if let Some(ip) = ip
            && !self.allow_private_addresses
            && !is_public_ip(ip)
        {
            return Err(format!("{host} is a private or reserved address"));
        }
        Ok(())
    }
}

/// DNS resolution that drops non-public addresses (see [`is_public_ip`]), so
/// a public-looking name cannot lead the crawler to an internal host. Proxy
/// hosts from the environment are exempt: with a proxy, the crawler
/// connects to the proxy rather than to the site.
struct PublicResolver {
    proxy_hosts: Vec<String>,
}

impl PublicResolver {
    fn new() -> Self {
        let proxy_hosts = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
            .iter()
            .flat_map(|v| [v.to_string(), v.to_ascii_lowercase()])
            .filter_map(|v| std::env::var(v).ok())
            .filter_map(|p| {
                let p = if p.contains("://") {
                    p
                } else {
                    format!("http://{p}")
                };
                Url::parse(&p).ok()?.host_str().map(str::to_ascii_lowercase)
            })
            .collect();
        PublicResolver { proxy_hosts }
    }
}

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let exempt = self.proxy_hosts.contains(&host);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| exempt || is_public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} resolves to a private or reserved address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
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
        let policy = Arc::new(UrlPolicy {
            allow_domains: config.allow_domains.clone(),
            deny_domains: config.deny_domains.clone(),
            allow_private_addresses: config.allow_private_addresses,
        });
        // Check every hop, so a redirect cannot pass through a denied domain
        // or an internal address on its way somewhere allowed.
        let hops = policy.clone();
        let redirects = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 8 {
                return attempt.error("too many redirects");
            }
            match hops.check(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(e) => attempt.error(format!("redirect refused: {e}")),
            }
        });
        let mut builder = reqwest::Client::builder()
            .user_agent(&config.user_agent)
            .timeout(config.timeout)
            .connect_timeout(Duration::from_secs(10))
            .redirect(redirects)
            .pool_max_idle_per_host(2);
        if !config.allow_private_addresses {
            builder = builder.dns_resolver(PublicResolver::new());
        }
        let client = builder.build().context("building HTTP client")?;
        Ok(Crawler {
            config,
            policy,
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
        self.policy.host_allowed(host)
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
                    if link.host_str().is_none() {
                        continue;
                    }
                    let o = origin_of(link);
                    if o == site_origin || o == origin || self.policy.check(link).is_err() {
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
        let url = Url::parse(&format!("{origin}/robots.txt")).ok()?;
        self.policy.check(&url).ok()?;
        let resp = self.client.get(url).send().await.ok()?;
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
        self.policy.check(url).map_err(|e| anyhow!(e))?;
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
    let root = || {
        let mut src: Option<&dyn std::error::Error> = std::error::Error::source(e);
        let mut last = None;
        while let Some(s) = src {
            last = Some(s.to_string());
            src = s.source();
        }
        last
    };
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_redirect() {
        root().unwrap_or_else(|| "redirect failed".into())
    } else if e.is_connect() {
        match root() {
            // Say why when it is our own refusal (see `PublicResolver`).
            Some(r) if r.contains("private or reserved") => r,
            _ => "connection failed".into(),
        }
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

    #[test]
    fn public_ip_ranges() {
        let public = [
            "93.184.216.34",
            "1.1.1.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ];
        let internal = [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254", // cloud metadata
            "100.64.0.1",      // carrier-grade NAT
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
        ];
        for ip in public {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip} is public");
        }
        for ip in internal {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip} is internal");
        }
    }

    #[test]
    fn url_policy_checks_domains_and_ip_literals() {
        let policy = UrlPolicy {
            allow_domains: vec![],
            deny_domains: vec!["bad.example".into()],
            allow_private_addresses: false,
        };
        let check = |u: &str| policy.check(&Url::parse(u).unwrap());
        assert!(check("https://example.com/").is_ok());
        assert!(check("https://x.bad.example/").is_err());
        assert!(check("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(check("http://[::1]:8080/").is_err());
        assert!(check("http://10.0.0.1/").is_err());
        // Names are resolved (and filtered) when connecting, not here.
        assert!(check("http://localhost/").is_ok());
        let open = UrlPolicy {
            allow_private_addresses: true,
            ..policy
        };
        assert!(open.check(&Url::parse("http://10.0.0.1/").unwrap()).is_ok());
    }
}

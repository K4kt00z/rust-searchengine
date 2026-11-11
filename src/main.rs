use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing::info;

use techscan::crawler::{self, CrawlConfig, Crawler};
use techscan::db::{self, Db};
use techscan::detector::Detector;
use techscan::fingerprints::RuleSet;
use techscan::search::Query;

#[derive(Parser)]
#[command(
    name = "techscan",
    version,
    about = "Crawl the web and index the technologies websites are built with"
)]
struct Cli {
    /// SQLite database file holding the index.
    #[arg(
        long,
        global = true,
        env = "TECHSCAN_DB",
        default_value = "techscan.db"
    )]
    db: PathBuf,
    /// Use a custom fingerprint file instead of the built-in rules.
    #[arg(long, global = true, env = "TECHSCAN_RULES")]
    rules: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Crawl sites starting from seed URLs (and/or resume the saved frontier).
    Crawl {
        /// Seed URLs or domains, e.g. `example.com https://blog.example.org`.
        seeds: Vec<String>,
        /// File with one seed per line (`#` comments allowed).
        #[arg(short = 'f', long)]
        seeds_file: Option<PathBuf>,
        /// Sites crawled in parallel.
        #[arg(short, long, default_value_t = 16)]
        concurrency: usize,
        /// Stop after this many sites (0 = no limit).
        #[arg(short = 'n', long, default_value_t = 100)]
        max_sites: usize,
        /// How many hops away from the seeds to follow links to other sites.
        #[arg(short = 'd', long, default_value_t = 2)]
        max_depth: u32,
        /// Pages fetched per site (the start page plus same-site links).
        #[arg(short, long, default_value_t = 3)]
        pages_per_site: usize,
        /// Only crawl the seeds; do not follow links to other sites.
        #[arg(long)]
        no_follow: bool,
        /// Max new sites enqueued from each crawled site.
        #[arg(long, default_value_t = 25)]
        max_links_per_site: usize,
        /// Only crawl hosts within these domains (repeatable).
        #[arg(long = "allow-domain")]
        allow_domains: Vec<String>,
        /// Never crawl hosts within these domains (repeatable).
        #[arg(long = "deny-domain")]
        deny_domains: Vec<String>,
        /// Per-request timeout in seconds.
        #[arg(long, default_value_t = 15)]
        timeout: u64,
        /// Minimum delay between requests to the same site, in milliseconds.
        #[arg(long, default_value_t = 500)]
        delay_ms: u64,
        /// Ignore robots.txt (please only do this for sites you own).
        #[arg(long)]
        ignore_robots: bool,
        #[arg(long, default_value = crawler::DEFAULT_USER_AGENT)]
        user_agent: String,
    },
    /// Fetch one URL and print the detected technologies (nothing is stored).
    Detect {
        url: String,
        /// Print JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Search the index from the command line.
    Search {
        /// Query, e.g. `tech:wordpress cat:analytics recipes`.
        query: Vec<String>,
        #[arg(short, long, default_value_t = 20)]
        limit: u32,
        #[arg(long)]
        json: bool,
    },
    /// Show technology usage across the index.
    Technologies {
        /// Include technologies that were never seen.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Index statistics.
    Stats,
    /// Run the web search UI and JSON API.
    Serve {
        #[arg(short, long, env = "TECHSCAN_ADDR", default_value = "127.0.0.1:8080")]
        addr: SocketAddr,
    },
}

fn load_rules(path: Option<&PathBuf>) -> Result<RuleSet> {
    match path {
        Some(p) => RuleSet::load_file(p),
        None => RuleSet::load_default(),
    }
}

fn read_seeds(args: &[String], file: Option<&PathBuf>) -> Result<Vec<url::Url>> {
    let mut raw: Vec<String> = args.to_vec();
    if let Some(f) = file {
        let text =
            std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        raw.extend(
            text.lines()
                .map(|l| l.split('#').next().unwrap_or("").trim().to_string())
                .filter(|l| !l.is_empty()),
        );
    }
    raw.iter().map(|s| crawler::parse_seed(s)).collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "techscan=info,warn".into()),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let rules = load_rules(cli.rules.as_ref())?;

    match cli.command {
        Command::Crawl {
            seeds,
            seeds_file,
            concurrency,
            max_sites,
            max_depth,
            pages_per_site,
            no_follow,
            max_links_per_site,
            allow_domains,
            deny_domains,
            timeout,
            delay_ms,
            ignore_robots,
            user_agent,
        } => {
            let db = Db::open(&cli.db)?;
            db.with(|c| db::sync_rules(c, &rules))?;
            let config = CrawlConfig {
                user_agent,
                concurrency,
                max_sites: (max_sites > 0).then_some(max_sites),
                max_depth,
                pages_per_site: pages_per_site.max(1),
                follow_external: !no_follow,
                max_external_per_site: max_links_per_site,
                timeout: Duration::from_secs(timeout),
                delay: Duration::from_millis(delay_ms),
                respect_robots: !ignore_robots,
                allow_domains,
                deny_domains,
                ..Default::default()
            };
            let crawler = Arc::new(Crawler::new(
                config,
                Arc::new(Detector::new(rules)),
                db.clone(),
            )?);
            let seeds = read_seeds(&seeds, seeds_file.as_ref())?;
            if !seeds.is_empty() {
                let n = crawler.add_seeds(&seeds).await?;
                info!("queued {n} seed site(s)");
            }
            let pending = db.with(db::pending_count)?;
            if pending == 0 {
                bail!(
                    "nothing to crawl: pass seed URLs (e.g. `techscan crawl example.com`) or --seeds-file"
                );
            }
            let shutdown = crawler.shutdown_handle();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    eprintln!("\nstopping after in-flight sites finish (Ctrl-C again to abort)…");
                    shutdown.store(true, Ordering::Relaxed);
                    let _ = tokio::signal::ctrl_c().await;
                    std::process::exit(130);
                }
            });
            let summary = crawler.run().await?;
            let pending = db.with(db::pending_count)?;
            info!(
                "done: {} site(s) indexed, {} failed, {} page(s) fetched, {} new site(s) discovered, {} still queued",
                summary.sites_crawled,
                summary.sites_failed,
                summary.pages_fetched,
                summary.sites_discovered,
                pending
            );
        }

        Command::Detect { url, json } => {
            let url = crawler::parse_seed(&url)?;
            let config = CrawlConfig::default();
            let crawler = Crawler::new(
                config,
                Arc::new(Detector::new(rules.clone())),
                Db::open_in_memory()?,
            )?;
            let page = crawler.fetch_page(&url).await?;
            let detector = Detector::new(rules);
            let detections = detector.detect(&page);
            if json {
                println!("{}", serde_json::to_string_pretty(&detections)?);
            } else {
                println!("{}  (HTTP {}, \"{}\")", page.url, page.status, page.title);
                if detections.is_empty() {
                    println!("  no technologies detected");
                }
                for d in &detections {
                    println!(
                        "  {:<28} {:<12} {:>4}%  {:<36} {}",
                        d.name,
                        d.version,
                        d.confidence,
                        d.categories.join(", "),
                        d.evidence.join("; ")
                    );
                }
            }
        }

        Command::Search { query, limit, json } => {
            let db = Db::open(&cli.db)?;
            let q = Query::parse(&query.join(" "));
            let results = db.with(|c| db::search(c, &q, 1, limit.clamp(1, 1000)))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                println!("{} matching site(s)\n", results.total);
                for s in &results.sites {
                    println!("{}  {}", s.origin, s.title);
                    let techs: Vec<String> = s
                        .technologies
                        .iter()
                        .map(|t| {
                            if t.version.is_empty() {
                                t.name.clone()
                            } else {
                                format!("{} {}", t.name, t.version)
                            }
                        })
                        .collect();
                    println!("    {}\n", techs.join(", "));
                }
                if !results.tech_facets.is_empty() {
                    let top: Vec<String> = results
                        .tech_facets
                        .iter()
                        .take(10)
                        .map(|f| format!("{} ({})", f.name, f.count))
                        .collect();
                    println!("Top technologies: {}", top.join(", "));
                }
            }
        }

        Command::Technologies { all, json } => {
            let db = Db::open(&cli.db)?;
            db.with(|c| db::sync_rules(c, &rules))?;
            let techs = db.with(|c| db::technology_counts(c, all))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&techs)?);
            } else {
                for t in techs {
                    println!("{:>6}  {:<30} {}", t.sites, t.name, t.categories.join(", "));
                }
            }
        }

        Command::Stats => {
            let db = Db::open(&cli.db)?;
            let s = db.with(|c| db::stats(c))?;
            println!("{}", serde_json::to_string_pretty(&s)?);
        }

        Command::Serve { addr } => {
            let db = Db::open(&cli.db)?;
            db.with(|c| db::sync_rules(c, &rules))?;
            techscan::web::serve(db, addr).await?;
        }
    }
    Ok(())
}

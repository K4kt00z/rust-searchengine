use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};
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
    /// Fingerprints to use: `bundled` (default, ~7,700 technologies from
    /// Wappalyzer), `core` (techscan's own ~300, faster startup) or a JSON file.
    #[arg(long, global = true, env = "TECHSCAN_RULES")]
    rules: Option<PathBuf>,
    /// Open the terminal UI: search, browse technologies and run crawls.
    /// Use alone (`techscan --tui`) or with `crawl` to watch that crawl in it.
    #[arg(long, global = true)]
    tui: bool,
    #[command(subcommand)]
    command: Option<Command>,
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
        /// Allow connecting to loopback, private and link-local addresses
        /// (e.g. to crawl an intranet). Off by default, so crawled pages
        /// cannot send the crawler to internal services.
        #[arg(long)]
        allow_private: bool,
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
    /// Convert Wappalyzer-format rules (e.g. a clone of
    /// https://github.com/enthec/webappanalyzer) into a techscan rules file.
    /// Use the result with `--rules <FILE>`.
    ImportWappalyzer {
        /// Directory containing categories.json and technologies/ (or src/ with them).
        dir: PathBuf,
        /// Output file.
        #[arg(short, long, default_value = "rules.json")]
        output: PathBuf,
        /// Do not add techscan's built-in technologies missing from the source.
        #[arg(long)]
        no_builtin: bool,
        /// Print the import report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the web search UI and JSON API.
    Serve {
        #[arg(short, long, env = "TECHSCAN_ADDR", default_value = "127.0.0.1:8080")]
        addr: SocketAddr,
    },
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

/// Load rules with a note on stderr, since the bundled set takes a moment and
/// the TUI shows nothing until it is ready.
fn load_rules_for_tui(spec: Option<&std::path::Path>) -> Result<RuleSet> {
    eprint!("Loading technology rules…");
    let rules = RuleSet::load(spec)?;
    eprint!("\r\x1b[2K");
    Ok(rules)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Log lines would garble the TUI, so it gets no log output.
    if !cli.tui {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "techscan=info,warn".into()),
            )
            .with_target(false)
            .init();
    }

    let Some(command) = cli.command else {
        if cli.tui {
            let rules = load_rules_for_tui(cli.rules.as_deref())?;
            let db = Db::open(&cli.db)?;
            db.with(|c| db::sync_rules(c, &rules))?;
            let detector = Arc::new(Detector::new(rules));
            return techscan::tui::run(db, detector, CrawlConfig::default(), Default::default())
                .await;
        }
        Cli::command().print_help()?;
        return Ok(());
    };
    if cli.tui && !matches!(command, Command::Crawl { .. }) {
        bail!("--tui works on its own (`techscan --tui`) or with `crawl`");
    }

    // Importing does not need (and must not depend on) a loaded rule set.
    if let Command::ImportWappalyzer {
        dir,
        output,
        no_builtin,
        json,
    } = &command
    {
        let started = std::time::Instant::now();
        let (doc, report) = techscan::wappalyzer::import(dir, !no_builtin)?;
        std::fs::write(output, serde_json::to_string_pretty(&doc)?)
            .with_context(|| format!("writing {}", output.display()))?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "Imported {} technologies in {} categories from {}",
                report.source_technologies,
                report.categories,
                dir.display()
            );
            println!(
                "  patterns kept: {}, dropped (invalid regex): {}",
                report.patterns_kept, report.patterns_dropped
            );
            println!(
                "  DOM selectors dropped: {}, DOM property checks dropped: {}",
                report.selectors_dropped, report.dom_property_checks_dropped
            );
            println!(
                "  references to unknown technologies dropped: {}",
                report.references_dropped
            );
            if !report.unsupported_fields.is_empty() {
                let f: Vec<String> = report
                    .unsupported_fields
                    .iter()
                    .map(|(k, v)| format!("{k} ({v})"))
                    .collect();
                println!("  browser-only fields skipped: {}", f.join(", "));
            }
            if !report.unknown_fields.is_empty() {
                let f: Vec<String> = report
                    .unknown_fields
                    .iter()
                    .map(|(k, v)| format!("{k} ({v})"))
                    .collect();
                println!("  unknown fields skipped: {}", f.join(", "));
            }
            println!(
                "  {} technologies have no statically detectable signal (only reachable via implies)",
                report.without_static_signals
            );
            if report.builtin_added + report.builtin_merged > 0 {
                println!(
                    "  built-in techscan rules: {} technologies added, {} enriched with extra patterns",
                    report.builtin_added, report.builtin_merged
                );
            }
            println!(
                "Wrote {} technologies to {} in {:.1}s. Use it with: techscan --rules {} <command>",
                report.output_technologies,
                output.display(),
                started.elapsed().as_secs_f32(),
                output.display()
            );
        }
        return Ok(());
    }

    // Loaded only by the commands that need it: compiling the bundled set
    // takes a while, and `search`/`stats` only read the index.
    let load_rules = || {
        if cli.tui {
            load_rules_for_tui(cli.rules.as_deref())
        } else {
            RuleSet::load(cli.rules.as_deref())
        }
    };

    match command {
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
            allow_private,
            user_agent,
        } => {
            let rules = load_rules()?;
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
                allow_private_addresses: allow_private,
                ..Default::default()
            };
            let seeds = read_seeds(&seeds, seeds_file.as_ref())?;
            if cli.tui {
                let startup = techscan::tui::Startup {
                    seeds,
                    start_crawl: true,
                };
                return techscan::tui::run(db, Arc::new(Detector::new(rules)), config, startup)
                    .await;
            }
            let crawler = Arc::new(Crawler::new(
                config,
                Arc::new(Detector::new(rules)),
                db.clone(),
            )?);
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
            let rules = load_rules()?;
            // One URL you typed yourself (and no links followed), so local
            // and intranet addresses are fine.
            let config = CrawlConfig {
                allow_private_addresses: true,
                ..Default::default()
            };
            let crawler = Crawler::new(
                config,
                Arc::new(Detector::new(rules)),
                Db::open_in_memory()?,
            )?;
            let (page, detections) = crawler.fetch_and_detect(&url).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&detections)?);
            } else {
                println!("{}  (HTTP {}, \"{}\")", page.url, page.status, page.title);
                if detections.is_empty() {
                    println!("  no technologies detected");
                }
                let width = |f: &dyn Fn(&techscan::detector::Detection) -> usize, min: usize| {
                    detections.iter().map(f).max().unwrap_or(0).max(min)
                };
                let name_w = width(&|d| d.name.chars().count(), 12);
                let ver_w = width(&|d| d.version.chars().count(), 7);
                let cat_w = width(&|d| d.categories.join(", ").chars().count(), 10);
                for d in &detections {
                    println!(
                        "  {:<name_w$} {:<ver_w$} {:>4}%  {:<cat_w$} {}",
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
            let results = db.read(|c| db::search(c, &q, 1, limit.clamp(1, 1000)))?;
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
            let rules = load_rules()?;
            let db = Db::open(&cli.db)?;
            db.with(|c| db::sync_rules(c, &rules))?;
            let techs = db.read(|c| db::technology_counts(c, all))?;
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
            let s = db.read(db::stats)?;
            println!("{}", serde_json::to_string_pretty(&s)?);
        }

        Command::ImportWappalyzer { .. } => unreachable!("handled above"),

        Command::Serve { addr } => {
            let rules = load_rules()?;
            let db = Db::open(&cli.db)?;
            db.with(|c| db::sync_rules(c, &rules))?;
            techscan::web::serve(db, addr).await?;
        }
    }
    Ok(())
}

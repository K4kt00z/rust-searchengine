# AGENTS.md

Guidance for AI coding agents (and humans) working on **techscan**. It's a Rust
web crawler and search engine that indexes the technologies websites are built
with: CMS, JS frameworks, servers, analytics and so on. `README.md` covers the
user-facing side. This file covers what you need to change the code safely.

## Commands

The toolchain is Rust 2024 edition and needs Rust 1.89 or newer (the code
uses let-chains, and `rusqlite` requires 1.89). That minimum is declared as
`rust-version` in `Cargo.toml`, and CI tests it. Building also needs a C
compiler, because SQLite and the TLS library are compiled from source.

| Command | What it does |
|---|---|
| `cargo build` | Builds a debug binary |
| `cargo test` | Runs the full suite in about 5 s, with no network needed |
| `cargo clippy --all-targets` | Must stay at zero warnings |
| `cargo fmt` | Formats the code |
| `cargo run -- --rules core --tui` | Runs the TUI; the `core` rule set loads instantly |
| `cargo run --release --example bench_detect -- data/wappalyzer.json wordpress.org` | Measures detection speed (needs network) |
| `cargo run --example lint_rules -- data/technologies.json [Name…]` | Validates rules and shows what the prefilter keys on (should report no problems) |

Before you finish a change, make sure `cargo fmt`, `cargo clippy --all-targets`
and `cargo test` are all clean.
CI (`.github/workflows/ci.yml`) runs the same checks on every push and pull
request, with clippy warnings as errors, plus the test suite on Rust 1.89.

## Layout

| Path | Responsibility |
|---|---|
| `src/main.rs` | CLI (clap): `crawl`, `detect`, `search`, `technologies`, `stats`, `serve`, `import-wappalyzer`, plus the global `--tui`, `--db` and `--rules` |
| `src/crawler.rs` | Site-by-site crawler: robots.txt, same-site sub-pages, external link discovery, `CrawlEvent`s |
| `src/page.rs` | Parses a response into a `Page` (headers, cookies, meta, script URLs, inline JS/CSS, links, text) |
| `src/fingerprints.rs` | Rule format, compiled `Pattern`s (`regex`, with a `fancy-regex` fallback), `RuleSet` loading and validation |
| `src/detector.rs` | Runs rules against a page: literal prefilters, implies, requires and excludes, merging across pages |
| `src/db.rs` | SQLite schema, frontier, site storage, FTS5 search with facets |
| `src/search.rs` | Query language (`tech:`, `cat:`, `site:`, `lang:`, negation, free text) |
| `src/web.rs` | axum HTML UI and JSON API |
| `src/tui/` | ratatui app: `app.rs` holds state and keys, `ui.rs` draws, `input.rs` is the line editor, `mod.rs` runs the event loop |
| `src/wappalyzer.rs` | Converts Wappalyzer-format rules into techscan's format |
| `data/technologies.json` | techscan's own hand-written rules (~300). **The source of truth you edit.** |
| `data/wappalyzer.json` | **Generated** default rule set (~7,700). Never edit it by hand. |
| `scripts/update-rules.sh` | Regenerates `data/wappalyzer.json` from upstream plus `technologies.json` |
| `tests/crawl_e2e.rs` | End-to-end tests against local axum servers, plus the web UI and API |

How a site gets crawled: `Crawler::crawl_site` calls `fetch_and_scan` for
each page. That function parses the HTML once with `Page::parse` and passes the
DOM to `Detector::scan_with_doc`, which returns the page's direct matches
(`PageHits`). `Detector::detect_site` then combines all pages and resolves
`implies`, `requires` and `excludes` once for the whole site, so they can span
pages. Finally `db::store_site` saves the site and `db::enqueue` queues the
external sites it links to.

## Fingerprint rules

For the full step-by-step workflow (gathering evidence, writing, linting,
testing, pinned regeneration, verifying), follow
`.claude/skills/add-detection-rule/SKILL.md`. Claude Code loads it
automatically as the `add-detection-rule` skill. The essentials:

- Add or fix a technology in `data/technologies.json`. Then run
  `scripts/update-rules.sh`, because the bundled file embeds those rules. The
  script clones upstream from GitHub, so it needs network.
- The format is documented at the top of `src/fingerprints.rs`; `README.md`
  has examples. The patterns are regexes inside JSON, so escape them twice: a
  version capture is written `"\\;version:\\1"` and a literal dot is `"\\."`.
- `RuleSet::from_json` validates the whole file. Unknown `implies`, `excludes`
  or `requires` targets, bad regexes and invalid selectors are errors, not
  warnings.
- Detection is static: no JavaScript runs. Prefer signals that exist in the
  raw response, such as script URLs, meta tags, headers and markup.
- Regenerate pinned to the upstream commit recorded in the file's `$comment`
  (`scripts/update-rules.sh <commit>`), so the diff only contains your change.
  Bump upstream in a separate commit.
- `data/wappalyzer.json` must stay reproducible from the script. Running it
  twice against the same upstream commit gives byte-identical output, so
  don't add anything nondeterministic to the importer.

## Invariants: keep these true

- **Detection speed.** Patterns for `html`, `inlineJs`, `text`, `css` and
  `scripts` go through `FieldIndex` in `detector.rs`. That index finds the
  literals each regex requires, scans the haystack once with Aho-Corasick, and
  runs only the regexes whose literals appeared. Don't add per-pattern loops
  over big haystacks. `dom` rules are prefiltered the same way by `DomIndex`.
  After touching the detector, check speed with `bench_detect`: a 512 KB page
  with the bundled set should take about 25 ms. Prefilters may only skip work,
  never matches. Check that against real saved pages with
  `TECHSCAN_PAGES=<dir of .html files> cargo test --release prefilter_is_sound -- --ignored`.
- **HTML size limits.** `Page::html` holds the whole document and feeds the
  DOM and the `dom` prefilter. Only regex `html` patterns are limited, to
  `Page::html_for_patterns()` (the first 512 KB). Keep the DOM and its
  prefilter reading the same text.
- **Parse once.** Reuse the `Html` from `Page::parse`. Don't parse the page
  again inside the detector.
- **Database access.** In async code, go through `Db::call`, which runs on the
  blocking pool. Use `Db::with` only in sync contexts (CLI paths, TUI handlers,
  tests). Queries that only read (search, stats, site pages) use `Db::read` /
  `Db::call_read` instead: a separate read-only connection that, thanks to WAL,
  never waits behind crawl writes. Keep the TUI and web UI reads on it. The schema in `db.rs` uses `CREATE … IF NOT EXISTS` and there are no
  migrations. A change to existing tables breaks users' existing
  `techscan.db` files, so add a migration or flag it.
- **The `max_sites` limit is exact.** In `Crawler::worker`, checking the limit
  and claiming the next site happen under one lock. An idle worker must never
  use up a slot. `max_sites_is_exact_and_events_are_sent` in
  `tests/crawl_e2e.rs` guards this.
- **Politeness.** Respect robots.txt (including Crawl-delay) and keep a delay
  between requests to the same site. Don't weaken these defaults.
- **No requests to internal addresses.** Unless `allow_private_addresses` is
  set (`--allow-private`), `UrlPolicy::check` rejects IP-literal URLs that
  aren't public and `PublicResolver` drops private addresses from DNS
  answers. Every request and every redirect hop goes through the policy, which
  also applies the domain filters. Send new kinds of request through
  `Crawler::client` and `policy.check` too.
- **The web UI escapes everything.** All page content goes through `esc()` and
  `urlenc()` in `web.rs`. Crawled titles and descriptions are untrusted input.
- **The TUI prints nothing outside the terminal app.** No tracing subscriber is
  installed in `--tui` mode, because log lines would garble the screen. Report
  progress through `CrawlEvent` or `App::set_flash` instead. Printable keys go
  to the focused text field (see `App::typing`), so new global shortcuts must
  not use plain characters while a field is focused.

## Testing notes

- Unit tests load `RuleSet::load_core()`. It's fast, and assertions can depend
  on exact names and categories. The end-to-end crawl test uses the bundled
  set on purpose. Wappalyzer's categories differ from ours; for example,
  Next.js is also filed under "Web servers".
- Tests must not touch the internet. Serve fixtures from local axum servers
  bound to `127.0.0.1:0`, as `tests/crawl_e2e.rs` does. Crawls of those
  servers need `allow_private_addresses: true` in their `CrawlConfig`.
- TUI logic is tested without a terminal. `app.rs` tests drive
  `App::on_key`; `ui.rs` tests render to ratatui's `TestBackend` and check the
  screen text.
- The regex crates are optimised even in dev builds (see `Cargo.toml`).
  Without that, loading the ~8,000 bundled patterns makes each test binary
  take about 18 s.

## Housekeeping

- Don't commit index databases (`*.db`), `/rules.json` or a
  `/webappanalyzer` clone. They are all gitignored.
- The project is GPL-3.0-or-later. The bundled fingerprints come from
  enthec/webappanalyzer (GPL-3.0); keep the attribution in `data/README.md`
  intact.
- Update `README.md` when you change user-facing behaviour: CLI flags, the
  query syntax, TUI keys or the rule format.

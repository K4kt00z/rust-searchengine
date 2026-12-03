# techscan

A web crawler and search engine written in Rust whose main job is to index the
**technologies websites are built with**: CMS, JavaScript frameworks, web
frameworks, UI kits, web servers, CDNs, hosting, analytics, tag managers and
more. Each site is stored together with its tech stack (with versions where
they can be detected), and you search by stack, by text, or both.

```
$ techscan detect wordpress.org
https://wordpress.org/  (HTTP 200, "Blog Tool, Publishing Platform, and CMS | WordPress.org")
  WordPress                    7.2           100%  CMS, Blogs                 header[link]; meta[generator]; script src; html
  PHP                                        100%  Programming languages      implied by WordPress
  MySQL                                      100%  Databases                  implied by WordPress
  Nginx                                      100%  Web servers                header[server]
  Google Tag Manager                         100%  Tag managers               inline script; html
  ...
```

## Quick start

```bash
cargo build --release
```

```bash
./target/release/techscan crawl wordpress.org vuejs.org svelte.dev -n 200
```

```bash
./target/release/techscan serve    # http://127.0.0.1:8080
```

```bash
./target/release/techscan search 'tech:wordpress@6 -tech:jquery'
```

Or do everything from the terminal UI:

```bash
./target/release/techscan --tui
```

## How it works

| Piece | File | What it does |
|---|---|---|
| Fingerprints | `data/wappalyzer.json`, `data/technologies.json`, `src/fingerprints.rs` | ~7,700 bundled technologies (Wappalyzer-derived) plus techscan's own rules |
| Wappalyzer import | `src/wappalyzer.rs` | Converts Wappalyzer-format rules into techscan's format |
| Page parsing | `src/page.rs` | Extracts headers, cookies, `<meta>`, script URLs, inline JS, links and text |
| Detection | `src/detector.rs` | Matches rules, extracts versions, follows `implies` / `excludes` |
| Crawler | `src/crawler.rs` | Concurrent, polite, robots.txt aware, resumable |
| Index | `src/db.rs` | SQLite: sites, technologies, categories, FTS5 full-text index, crawl frontier |
| Query language | `src/search.rs` | `tech:`, `cat:`, `site:`, `lang:`, negation, free text |
| Web UI + API | `src/web.rs` | axum server with faceted search UI and JSON endpoints |
| Terminal UI | `src/tui/` | ratatui app: search, technologies, crawl control |

### Crawling

The unit of work is a **site** (an origin like `https://example.com`). For
each site the crawler:

1. fetches `robots.txt` and honours `Disallow` and `Crawl-delay`;
2. fetches the start page plus a few short same-site links (`--pages-per-site`,
   default 3), one at a time with a delay between them (`--delay-ms`);
3. runs detection on every page and combines the results (e.g. analytics that
   only load on `/about` still count, and a plugin seen on `/blog` can satisfy
   a `requires` on a CMS only identified on `/`);
4. stores the site, its technologies and its text in the index;
5. adds the external sites it links to into the frontier, up to `--max-depth`
   hops from the seeds and `--max-links-per-site` per page.

If the start page redirects to another origin (`example.com` →
`www.example.com`), the site is indexed under that origin, provided it passes
`--allow-domain`/`--deny-domain`, and that origin's own `robots.txt` applies.
Pages are decoded using the charset from the `Content-Type` header or a
`<meta>` tag, falling back to UTF-8.

A start page that answers with an HTTP error (often a 403 or 503 from a CDN or
bot protection) is still fingerprinted from its headers and body, then stored
as failed without following its links. Search for such sites with `errors:yes`,
e.g. `tech:cloudflare errors:yes`.

Many sites are crawled in parallel (`--concurrency`). The frontier is stored in
SQLite, so a crawl stopped with Ctrl-C (or killed) picks up where it left off
when you run `techscan crawl` again. Passing a seed that was already crawled
queues it again, which refreshes its entry.

Useful flags:

```
-n, --max-sites <N>        stop after N sites (0 = run until the frontier is empty)
-d, --max-depth <N>        link hops away from the seeds (default 2)
-c, --concurrency <N>      sites crawled in parallel (default 16)
-f, --seeds-file <FILE>    one seed per line, see seeds.example.txt
    --no-follow            only crawl the seeds themselves
    --allow-domain <D>     stay inside these domains (repeatable)
    --deny-domain <D>      never crawl these domains (repeatable)
    --allow-private        allow loopback/private/link-local addresses (e.g. an intranet)
```

The crawler only connects to public addresses unless you pass
`--allow-private`: a page cannot send it to `localhost`, your LAN or a cloud
metadata endpoint, either by linking to an IP address or through a name that
resolves to one. Domain filters and these address checks apply to every
redirect hop. (Behind an HTTP proxy the proxy resolves names, so only IP
addresses in URLs are checked locally.) `techscan detect` fetches the one URL
you give it, so local addresses work there.

### Detection

Rules use the Wappalyzer fingerprint conventions. Here is a rule from
techscan's own `data/technologies.json`:

```json
"WordPress": {
  "cats": ["CMS", "Blogs"],
  "website": "https://wordpress.org",
  "meta":    { "generator": "^WordPress(?: ([\\d.]+))?\;version:\\1" },
  "scripts": ["/wp-(?:content|includes)/"],
  "html":    ["<link[^>]+/wp-(?:content|includes)/"],
  "headers": { "link": "rel=\"https://api\\.w\\.org/\"" },
  "cookies": { "wordpress_*": "" },
  "implies": ["PHP", "MySQL"]
}
```

| Field | Matched against |
|---|---|
| `headers` | response header values (name is case-insensitive; `""` = header present) |
| `cookies` | `Set-Cookie` names (`name*` = prefix) and values |
| `meta` | `<meta name/property/http-equiv>` content |
| `scripts` | absolute `<script src>` URLs |
| `inlineJs` | the contents of inline `<script>` tags |
| `html` | raw HTML (first 512 KB) |
| `text` | the page's visible text |
| `css` | the contents of inline `<style>` tags |
| `dom` | CSS selectors: a list (element exists), or `{"selector": {"exists": "", "attributes": {"href": "pattern"}, "text": "pattern"}}` |
| `url` | the final page URL |
| `implies` / `excludes` | other technologies (`"PHP\\;confidence:50"`, `"Magento\\;version:2"`) |
| `requires` / `requiresCategory` | only report this technology alongside one of these |

Patterns are case-insensitive regular expressions. They can end with
`\;version:\1` to build a version from capture groups (`\1?yes:no` ternaries
work too) and `\;confidence:50` to count as weaker evidence. A technology's
confidence is the sum of its matches, capped at 100. Patterns are compiled with
the linear-time `regex` crate; the few that need look-around fall back to
`fancy-regex`.

Detection is static: JavaScript is not executed, so
technologies that only show up at runtime with no trace in the HTML, headers or
script URLs are not detected.

Detection stays fast with thousands of rules. The regexes for the big
haystacks (HTML, inline scripts, text, CSS, script URLs) are prefiltered:
the literal strings each regex requires go into one Aho-Corasick automaton,
each haystack is scanned once, and only regexes whose literals appear are run.
`dom` selectors are prefiltered the same way, and the page's HTML is parsed only
once. With the full ~7,700-technology Wappalyzer set, parsing a 512 KB page and
running detection on it takes about 25 ms.

### Rule sets

The binary ships with two rule sets, chosen with `--rules` (or
`TECHSCAN_RULES`):

| `--rules` | Technologies | |
|---|---|---|
| `bundled` (default) | ~7,700 | [Wappalyzer](https://github.com/enthec/webappanalyzer)-derived rules merged with techscan's own; about 1.7 s to load |
| `core` | ~300 | Only techscan's own rules (`data/technologies.json`); loads almost instantly |
| `path/to/rules.json` | any | Your own file |

The bundled set (`data/wappalyzer.json`) is generated from
[enthec/webappanalyzer](https://github.com/enthec/webappanalyzer), the
community continuation of Wappalyzer, whose own rules have been closed since
2023 (GPL-3.0; see [data/README.md](data/README.md) for attribution). To
refresh it from upstream, or after editing `data/technologies.json`, run:

```bash
scripts/update-rules.sh
```

The script clones upstream and runs `techscan import-wappalyzer`, which can
also convert any Wappalyzer-format directory:

```bash
techscan import-wappalyzer path/to/webappanalyzer -o rules.json
```

The importer maps their schema onto techscan's (numeric category ids become
names, `scriptSrc` becomes `scripts`, `scripts` becomes `inlineJs`). It also
merges in techscan's own rules: technologies they lack are added, and shared
ones gain techscan's static patterns. That matters because many of their rules
lean on JavaScript globals, for example Next.js's `__NEXT_DATA__`. It prints a
report:

```
Imported 7699 technologies in 109 categories
  patterns kept: 8195, dropped (invalid regex): 0
  DOM selectors dropped: 1, DOM property checks dropped: 2
  browser-only fields skipped: certIssuer (6), dns (145), js (3363), probe (3), robots (1), xhr (147)
  1048 technologies have no statically detectable signal (only reachable via implies)
  built-in techscan rules: 29 technologies added, 213 enriched with extra patterns
```

Fields that need a real browser or extra lookups (`js`, `xhr`, `dns`,
`certIssuer`, `probe`) are skipped. Technologies detected *only* through
them won't show up. That covers about 1,050 technologies, mostly SaaS widgets
whose only trace is a JavaScript global.

Use the same `--rules` for `crawl` and `serve`, so that categories and
technology links match what the crawler stored.

### Searching

```
tech:wordpress                  sites using WordPress
tech:"google analytics"         names with spaces; tech:google-analytics and tech:next.js work too
tech:react@18                   version prefix (18, 18.2, 18.2.0, …)
-tech:jquery                    exclude a technology
cat:cms  cat:"web servers"      by category, -cat:analytics to exclude
site:example.com                a host and all its subdomains
lang:de                         <html lang> prefix
errors:yes                      include sites that failed to crawl
recipes "olive oil" -pizza blog*   full text over host, title, description, page text
```

Filters combine with AND. Text queries are ranked with BM25 (host and title
weigh most). Without text, results are ordered by how many technologies were
detected. The UI and API also return **facets**: the most common technologies
and categories among *all* matching sites. So `cat:ecommerce` tells you which
shop platforms appear most in your index, and `tech:shopify` tells you what
Shopify stores tend to pair it with.

### Web UI and JSON API

`techscan serve --addr 127.0.0.1:8080` starts:

| Route | |
|---|---|
| `/` | Search UI with facets; click any badge to narrow the search |
| `/site/{host}` | One site's stack with versions, confidence and evidence |
| `/technologies` | Every detected technology by category, with site counts |
| `/api/search?q=…&page=1&per_page=20` | Search results + facets as JSON |
| `/api/sites/{host}` | One site as JSON |
| `/api/technologies[?all=true]` | Technology usage counts |
| `/api/stats` | Index statistics |

### Terminal UI

`techscan --tui` opens a full-screen terminal app with three tabs:

- **1 Search**: search as you type, with technology and category facets (Enter
  adds or removes one as a filter, `-` excludes it), paged results with
  colour-coded technologies, and a details pane showing each technology's
  version, categories, confidence and evidence.
- **2 Technologies**: every technology in the index with site counts and share.
  Filter with `/`, and press Enter to search for sites using one.
- **3 Crawl**: type sites to crawl and press Enter. The crawl runs in the
  background with a live log while you keep searching. `r` resumes the queue
  and `s` stops gracefully.

Press `?` for all key bindings. `techscan crawl <seeds> [options] --tui` opens
the TUI with that crawl already running and its settings applied. The usual
`--db` and `--rules` options work too, e.g. `techscan --rules core --tui`
starts instantly.

### Other commands

```
techscan detect <url> [--json]       one-off detection, nothing stored
techscan technologies [--all]        usage counts across the index
techscan stats                       index statistics
techscan import-wappalyzer <dir>     convert Wappalyzer-format rules (see Rule sets)
```

The database defaults to `./techscan.db` (`--db` or `TECHSCAN_DB` to
change it).

## Development

```bash
cargo test
```

The tests include an end-to-end crawl (`tests/crawl_e2e.rs`) that serves two
fake sites locally, a WordPress blog and a Next.js app, then checks that the
link between them is followed, `robots.txt` is honoured, sub-page detections
are merged and every query form returns the right sites.

To add or fix detection rules, follow `.claude/skills/add-detection-rule/SKILL.md`.
It is written for Claude Code but reads fine as a checklist. It uses two
helper commands. `lint_rules` validates rules and shows which literals each
pattern's prefilter keys on:

```bash
cargo run --example lint_rules -- data/technologies.json Astro
```

`prefilter_is_sound` checks, on saved real pages, that the prefilters never
skip a pattern that matches:

```bash
TECHSCAN_PAGES=dir/with/html/files cargo test --release prefilter_is_sound -- --ignored
```

To benchmark detection speed for a rule set against live pages:

```bash
cargo run --release --example bench_detect -- rules.json wordpress.org www.bbc.com
```

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). The bundled fingerprints in
`data/wappalyzer.json` come from Wappalyzer / webappanalyzer (GPL-3.0); see
[data/README.md](data/README.md).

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

## How it works

| Piece | File | What it does |
|---|---|---|
| Fingerprints | `data/technologies.json`, `src/fingerprints.rs` | ~300 technology rules, compiled into the binary |
| Page parsing | `src/page.rs` | Extracts headers, cookies, `<meta>`, script URLs, inline JS, links and text |
| Detection | `src/detector.rs` | Matches rules, extracts versions, follows `implies` / `excludes` |
| Crawler | `src/crawler.rs` | Concurrent, polite, robots.txt aware, resumable |
| Index | `src/db.rs` | SQLite: sites, technologies, categories, FTS5 full-text index, crawl frontier |
| Query language | `src/search.rs` | `tech:`, `cat:`, `site:`, `lang:`, negation, free text |
| Web UI + API | `src/web.rs` | axum server with faceted search UI and JSON endpoints |

### Crawling

The unit of work is a **site** (an origin like `https://example.com`). For
each site the crawler:

1. fetches `robots.txt` and honours `Disallow` and `Crawl-delay`;
2. fetches the start page plus a few short same-site links (`--pages-per-site`,
   default 3), one at a time with a delay between them (`--delay-ms`);
3. runs detection on every page and merges the results (e.g. analytics that
   only load on `/about` still count);
4. stores the site, its technologies and its text in the index;
5. adds the external sites it links to into the frontier, up to `--max-depth`
   hops from the seeds and `--max-links-per-site` per page.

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
```

### Detection

Rules use the same conventions as Wappalyzer-style fingerprints, so they are
easy to read and extend:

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
| `url` | the final page URL |
| `implies` / `excludes` | other technologies |

Patterns are case-insensitive regular expressions (Rust `regex` syntax, so no
look-around). They can end with `\;version:\1` to build a version from capture
groups and `\;confidence:50` to count as weaker evidence. A technology's
confidence is the sum of its matches, capped at 100.

To use your own rules without rebuilding, pass `--rules my-rules.json` (or set
`TECHSCAN_RULES`). Detection is static: JavaScript is not executed, so
technologies that only show up at runtime with no trace in the HTML, headers or
script URLs are not detected.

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

### Other commands

```
techscan detect <url> [--json]       one-off detection, nothing stored
techscan technologies [--all]        usage counts across the index
techscan stats                       index statistics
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

## License

GPL-3.0-or-later, see [LICENSE](LICENSE).

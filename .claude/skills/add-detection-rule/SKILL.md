---
name: add-detection-rule
description: Add or fix techscan technology detection rules (fingerprints) end to end. Covers finding static signals on real sites, writing the rule in data/technologies.json, linting it, adding a test, regenerating the bundled data/wappalyzer.json pinned to its upstream commit, and verifying. Use this whenever someone wants techscan to detect a new technology (CMS, framework, library, analytics, CDN, host, widget…), pick up a technology's version, or fix a false positive or false negative ("techscan doesn't see that X uses Astro", "it says WordPress but the site isn't"). Also use it for wrong categories, or when any change touches data/technologies.json or data/wappalyzer.json, even if the user doesn't say "rule" or "fingerprint".
---

# Adding or fixing a detection rule

techscan detects technologies **statically**. It sees the response headers,
cookies, raw HTML (including the DOM), `<meta>` tags, `<script src>` URLs,
inline `<script>`/`<style>` contents, visible text and the final URL. It
doesn't run JavaScript. A good rule matches something that technology
reliably puts in the raw response, and that nothing else does.

There are two rule files. Only one of them is edited by hand:

- `data/technologies.json` holds techscan's own rules, about 300 of them.
  **Edit this one.**
- `data/wappalyzer.json` is the default, bundled set of about 7,700. It is
  generated from upstream Wappalyzer rules merged with `technologies.json`.
  **Never edit it by hand**; regenerate it as in step 6.

## 1. Collect evidence from real pages

Look at what the sites actually send before writing any pattern. Guessing
from memory produces rules that look plausible but never match.

```bash
cargo run -q --release -- detect https://example-site.com
```

```bash
curl -sIL -A "Mozilla/5.0" https://example-site.com
```

```bash
curl -sL -A "Mozilla/5.0" https://example-site.com -o page.html
```

The first command shows what is detected today, and why. The others save the
headers and HTML to inspect. Put the saved page in a scratch directory, not in
the repo.

- Check **at least two sites** that use the technology. A signal seen on only
  one site may be that site's own customisation.
- For a false positive, also save the page that was wrongly matched. The
  `detect` output shows the evidence (`html`, `script src`,
  `meta[generator]`…), which points at the offending pattern.
- Look for signals in roughly this order of reliability:
  1. Vendor headers (`x-powered-by`, `x-generator`, `server`, custom
     `x-<vendor>-*` headers) and vendor cookies.
  2. `<meta name="generator">`, which often carries the version.
  3. Script or asset URLs on the vendor's CDN or in its install paths, such as
     `cdn.shopify.com` or `/wp-content/`. These often carry versions too.
  4. Distinctive markup: ids, data attributes and class prefixes the
     framework emits. Use `dom` selectors or `html` regexes for these.
  5. Inline script globals that appear literally in the HTML, such as
     `window.__NUXT__` or `self.__next_f.push`. Use `inlineJs` for these.
- Signals that only exist after JavaScript runs can't be used, no matter how
  reliable they are in a browser. If a technology has no static trace, say so
  rather than writing a weak rule.

## 2. Check whether the technology already exists

Search both files. Names match case-insensitively but must otherwise be
exact.

```bash
grep -n -i '^    "astro": {' data/technologies.json data/wappalyzer.json
```

| Where it exists | What to do |
|---|---|
| In `technologies.json` | Edit that entry. |
| Only in `wappalyzer.json` (from upstream) | Add an entry with **exactly the same name** to `technologies.json`, containing only your new patterns. The importer merges them into the upstream rule. Upstream's categories win, so copy those. |
| Nowhere | Add a new entry to `technologies.json`. |

To see an existing rule and what its patterns key on, use the linter (see
step 4):

```bash
cargo run -q --example lint_rules -- bundled Astro
```

Reuse existing category names so facets stay consistent. This lists them:

```bash
python3 -c "import json;print(sorted({c for t in json.load(open('data/technologies.json'))['technologies'].values() for c in t['cats']}))"
```

## 3. Write the rule

The format is documented at the top of `src/fingerprints.rs`. Keep entries in
alphabetical order (the file is sorted by lower-case name) and use 2-space
indentation like the rest of the file.

```json
"Astro": {
  "cats": ["Static site generators", "JavaScript frameworks"],
  "website": "https://astro.build",
  "meta": { "generator": "^Astro v?([\\d.]+)\\;version:\\1" },
  "html": ["<astro-island", "astro-cid-"],
  "scripts": ["/_astro/"],
  "implies": ["Node.js\\;confidence:50"]
}
```

| Field | Matched against |
|---|---|
| `headers`, `cookies`, `meta` | maps of name → pattern; `""` means "present". `name*` is a cookie prefix |
| `scripts` | absolute `<script src>` URLs |
| `inlineJs`, `css` | inline `<script>` / `<style>` contents |
| `html` | raw HTML (first 512 KB) |
| `text` | visible text |
| `dom` | CSS selectors, either a list or `{"sel": {"exists": "", "attributes": {"href": "re"}, "text": "re"}}` |
| `url` | final page URL |
| `implies`, `excludes`, `requires`, `requiresCategory` | other technologies or categories |

How to write patterns, and why each point matters:

- **They are regexes inside JSON, so escape them twice.** A literal dot is
  `\\.`, a digit class is `\\d` and a version capture is `\\;version:\\1`.
  A single backslash either fails to load or silently means something else.
- **Make every pattern contain a distinctive literal of 3 or more
  characters**, such as `astro-cid-`, `/_astro/` or `cdn.shopify.com`. The
  detector only runs a regex when its required literals appear on the page.
  A pattern built only from classes and wildcards, or keyed on something
  every page has (`<script`, `class="`, `.js`), runs against every page of
  every crawl.
- **Matching is case-insensitive.** Rust's `regex` crate has no look-around.
  Look-around still loads, via a slower backtracking fallback, so avoid it;
  most of the time a more specific literal does the same job.
- **Capture versions where they are exposed:** `jquery[.-]([\\d.]+)(?:\\.min)?\\.js\\;version:\\1`.
  A ternary like `\\1?yes:no` also works.
- **Weaker evidence gets `\\;confidence:N`.** A technology's confidence is
  the sum of its matching patterns, capped at 100. Use 25–50 for signals
  that hint but don't prove, such as a generic `#root` div or a common
  cookie name.
- **Imply what the technology always brings:** WordPress implies PHP and
  MySQL, and Next.js implies React. Don't imply things that are merely
  common.
- **Don't match the vendor's own marketing domain** in `html` (for example
  `"shopify.com"`). Many sites merely link to vendors. Prefer CDN hosts and
  install paths over the vendor's domain.

## 4. Lint the rule

```bash
cargo run -q --example lint_rules -- data/technologies.json Astro
```

This loads the file, which validates regexes, selectors and references. It
then lists every pattern with the engine it uses and the literals the
prefilter keys on. Fix anything it flags:

- `NO LITERALS: runs against every page`: add a distinctive literal.
- `weak prefilter`: the best literal is very short or ubiquitous, so tighten
  it.
- `uses look-around`: rewrite it without look-around.
- `can never be detected`: the technology has no signals and nothing implies
  it.

Running the linter without names checks the whole file, which should say
`no problems found`. Don't run it on `bundled` without names expecting zero:
about 1,050 upstream technologies only have browser-only signals.

## 5. Add a test

Add tests to the `tests` module in `src/detector.rs`. Its helpers are
`detector()` (core rules), `page(url, headers, html)`, `find(&d, name)` and
`names(&d)`. Build fixtures from trimmed-down snippets of the real pages you
saved in step 1, not invented markup. Write a positive case and, when there's
a plausible look-alike, a negative one:

```rust
#[test]
fn astro_site() {
    let html = r#"<html><head><meta name="generator" content="Astro v4.15.2">
        <script type="module" src="/_astro/hoisted.abc123.js"></script></head>
        <body><astro-island uid="x"></astro-island></body></html>"#;
    let d = detector().detect(&page("https://a.example/", &[], html));
    assert_eq!(find(&d, "Astro").version, "4.15.2");
}

#[test]
fn astro_not_matched_on_blog_posts_about_astro() {
    let html = r#"<html><body><p>We migrated our site to Astro last year.</p></body></html>"#;
    let d = detector().detect(&page("https://b.example/", &[], html));
    assert!(!names(&d).contains(&"Astro"));
}
```

## 6. Regenerate the bundled rules, pinned

The bundled file embeds `technologies.json`, so regenerate it. **Pin it to
the upstream commit it was last built from.** Otherwise unrelated upstream
changes land in your diff. The commit is recorded in the file's `$comment`.
The script clones upstream from GitHub, so it needs network.

```bash
scripts/update-rules.sh "$(grep -o 'commit [0-9a-f]\{40\}' data/wappalyzer.json | head -1 | cut -d' ' -f2)"
```

Then check that the diff touches only the technologies you changed:

```bash
git diff --stat data/wappalyzer.json
```

```bash
git diff data/wappalyzer.json | head -80
```

For a technology that exists upstream, your patterns should appear inside
upstream's entry. Bumping to the latest upstream is a separate, deliberate
change: run `scripts/update-rules.sh` with no argument, in its own commit.

## 7. Verify

```bash
cargo fmt && cargo clippy --all-targets && cargo test
```

Re-run detection on the real sites from step 1 with a release build, so the
regenerated bundled rules are embedded:

```bash
cargo run -q --release -- detect https://example-site.com
```

The technology should appear, with a version if one is exposed. For a
false-positive fix, it should no longer appear on the wrongly matched site.

If you added many `html` or `dom` patterns, check that the prefilters stay
sound on the pages you saved. This fails if they ever skip a pattern that
actually matches:

```bash
TECHSCAN_PAGES=/path/to/saved/pages cargo test --release prefilter_is_sound -- --ignored
```

## 8. Wrap up

Commit `data/technologies.json`, the regenerated `data/wappalyzer.json` and
the test together. They only make sense as a unit. In your summary, tell the
user:

- which signals the rule uses, and on which sites you confirmed them;
- what the rule can't see, such as versions that are never exposed or
  JavaScript-only installs;
- whether the bundled diff contained anything beyond the intended
  technology.

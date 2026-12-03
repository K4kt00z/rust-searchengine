//! HTTP front end: an HTML search UI and a JSON API.
//!
//! * `GET /?q=tech:wordpress cat:analytics&page=2`  – search page
//! * `GET /site/{host}`                             – one site and its stack
//! * `GET /technologies`                            – every technology seen, by category
//! * `GET /api/search?q=..&page=..&per_page=..`     – JSON search
//! * `GET /api/sites/{host}`                        – JSON site
//! * `GET /api/technologies`                        – JSON technology usage counts
//! * `GET /api/stats`                               – JSON index statistics

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;

use anyhow::Result;
use axum::extract::{Path, Query as QueryParams, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use crate::db::{self, Db, Facet, SearchResults, SiteSummary, SiteTech};
use crate::search::Query;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(search_page))
        .route("/site/{host}", get(site_page))
        .route("/technologies", get(technologies_page))
        .route("/api/search", get(api_search))
        .route("/api/sites/{host}", get(api_site))
        .route("/api/technologies", get(api_technologies))
        .route("/api/stats", get(api_stats))
        .with_state(state)
}

pub async fn serve(db: Db, addr: SocketAddr) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("listening on http://{}", listener.local_addr()?);
    axum::serve(listener, router(AppState { db }))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

struct AppError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(e: E) -> Self {
        AppError(e.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!("request failed: {:#}", self.0);
        let msg = format!("{:#}", self.0);
        // FTS syntax errors are user errors.
        let status = if msg.contains("fts5") {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        (status, msg).into_response()
    }
}

type AppResult<T> = std::result::Result<T, AppError>;

// ---------------------------------------------------------------------------
// JSON API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SearchParams {
    #[serde(default)]
    q: String,
    page: Option<u32>,
    per_page: Option<u32>,
}

async fn run_search(db: &Db, params: SearchParams) -> AppResult<(Query, SearchResults)> {
    let query = Query::parse(&params.q);
    let page = params.page.unwrap_or(1).max(1);
    let per_page = params.per_page.unwrap_or(20).clamp(1, 100);
    let q = query.clone();
    let results = db
        .call_read(move |c| db::search(c, &q, page, per_page))
        .await?;
    Ok((query, results))
}

async fn api_search(
    State(st): State<AppState>,
    QueryParams(p): QueryParams<SearchParams>,
) -> AppResult<Response> {
    let (query, results) = run_search(&st.db, p).await?;
    Ok(Json(serde_json::json!({ "query": query, "results": results })).into_response())
}

async fn api_site(State(st): State<AppState>, Path(host): Path<String>) -> AppResult<Response> {
    let site = st.db.call_read(move |c| db::get_site(c, &host)).await?;
    Ok(match site {
        Some(s) => Json(s).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "site not found"})),
        )
            .into_response(),
    })
}

#[derive(Deserialize)]
struct TechParams {
    #[serde(default)]
    all: bool,
}

async fn api_technologies(
    State(st): State<AppState>,
    QueryParams(p): QueryParams<TechParams>,
) -> AppResult<Response> {
    let techs = st
        .db
        .call_read(move |c| db::technology_counts(c, p.all))
        .await?;
    Ok(Json(techs).into_response())
}

async fn api_stats(State(st): State<AppState>) -> AppResult<Response> {
    let stats = st.db.call_read(db::stats).await?;
    Ok(Json(stats).into_response())
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn urlenc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Quote a filter value if it contains spaces.
fn filter_value(name: &str) -> String {
    if name.contains(char::is_whitespace) {
        format!("\"{name}\"")
    } else {
        name.to_string()
    }
}

fn tech_filter(name: &str) -> String {
    format!("tech:{}", filter_value(name))
}

fn cat_filter(name: &str) -> String {
    format!("cat:{}", filter_value(name))
}

/// Append a filter to the current query unless it is already there.
fn add_to_query(q: &str, filter: &str) -> String {
    if q.split_whitespace().any(|t| t.eq_ignore_ascii_case(filter)) || q.contains(filter) {
        q.to_string()
    } else if q.trim().is_empty() {
        filter.to_string()
    } else {
        format!("{} {filter}", q.trim())
    }
}

/// Stable hue per category so badges are colour coded.
fn hue(category: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for b in category.bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    h % 360
}

fn badge(t: &SiteTech, current_q: &str) -> String {
    let cat = t.categories.first().map(String::as_str).unwrap_or("Other");
    let href = format!(
        "/?q={}",
        urlenc(&add_to_query(current_q, &tech_filter(&t.name)))
    );
    let version = if t.version.is_empty() {
        String::new()
    } else {
        format!(" <span class=\"ver\">{}</span>", esc(&t.version))
    };
    let title = format!(
        "{} — {} (confidence {}%) {}",
        t.name,
        t.categories.join(", "),
        t.confidence,
        t.evidence
    );
    format!(
        "<a class=\"badge\" style=\"--h:{}\" href=\"{}\" title=\"{}\">{}{}</a>",
        hue(cat),
        esc(&href),
        esc(&title),
        esc(&t.name),
        version
    )
}

fn layout(title: &str, q: &str, body: &str) -> Html<String> {
    Html(format!(
        r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{ --bg:#f7f7f9; --fg:#1d1d24; --muted:#6a6a78; --card:#fff; --line:#e3e3ea; --accent:#3b5bdb; --badge-l:92%; --badge-fg-l:28%; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#14141a; --fg:#e6e6ee; --muted:#9a9aab; --card:#1d1d26; --line:#2e2e3a; --accent:#8ea2ff; --badge-l:24%; --badge-fg-l:82%; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--fg); font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
a {{ color:var(--accent); text-decoration:none; }} a:hover {{ text-decoration:underline; }}
header {{ background:var(--card); border-bottom:1px solid var(--line); padding:14px 16px; }}
.wrap {{ max-width:1200px; margin:0 auto; }}
header .wrap {{ display:flex; gap:16px; align-items:center; flex-wrap:wrap; }}
.logo {{ font-weight:700; font-size:20px; color:var(--fg); }} .logo span {{ color:var(--accent); }}
form.search {{ flex:1; display:flex; gap:8px; min-width:260px; }}
form.search input {{ flex:1; padding:9px 12px; font-size:15px; border:1px solid var(--line); border-radius:8px; background:var(--bg); color:var(--fg); }}
form.search button {{ padding:9px 16px; border:0; border-radius:8px; background:var(--accent); color:#fff; font-weight:600; cursor:pointer; }}
nav a {{ margin-left:12px; color:var(--muted); }}
main {{ padding:20px 16px; }}
.cols {{ display:grid; grid-template-columns: 260px 1fr; gap:24px; }}
@media (max-width: 800px) {{ .cols {{ grid-template-columns: 1fr; }} aside {{ order:2; }} }}
aside h3 {{ font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin:18px 0 6px; }}
aside ul {{ list-style:none; padding:0; margin:0; }}
aside li {{ display:flex; justify-content:space-between; gap:8px; padding:2px 0; font-size:14px; }}
aside li .n {{ color:var(--muted); font-variant-numeric:tabular-nums; }}
.meta {{ color:var(--muted); font-size:14px; margin-bottom:12px; }}
.result {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin-bottom:12px; overflow-wrap:anywhere; }}
.result h2 {{ font-size:17px; margin:0 0 2px; }}
.result .host {{ color:var(--muted); font-size:13px; }}
.result p {{ margin:6px 0 8px; font-size:14px; }}
.badges {{ display:flex; flex-wrap:wrap; gap:6px; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:12.5px; background:hsl(var(--h) 70% var(--badge-l)); color:hsl(var(--h) 60% var(--badge-fg-l)); }}
.badge:hover {{ text-decoration:none; filter:brightness(.95); }}
.badge .ver {{ opacity:.75; }}
.pager {{ display:flex; gap:12px; margin-top:16px; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
th, td {{ text-align:left; padding:8px 12px; border-bottom:1px solid var(--line); font-size:14px; vertical-align:top; }}
th {{ font-size:12px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }}
.err {{ color:#c92a2a; }}
.help {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:16px 20px; }}
.help code {{ background:var(--bg); padding:1px 5px; border-radius:4px; }}
.catgrid {{ columns: 3 300px; column-gap:24px; }}
.catgrid section {{ break-inside:avoid; margin-bottom:18px; background:var(--card); border:1px solid var(--line); border-radius:10px; padding:10px 14px; }}
.catgrid h2 {{ font-size:15px; margin:0 0 6px; }}
</style></head><body>
<header><div class="wrap">
<a class="logo" href="/">tech<span>scan</span></a>
<form class="search" action="/" method="get"><input name="q" value="{q}" placeholder="tech:wordpress cat:analytics recipes" autofocus><button>Search</button></form>
<nav><a href="/technologies">Technologies</a><a href="/api/stats">API</a></nav>
</div></header>
<main><div class="wrap">{body}</div></main>
</body></html>"##,
        title = esc(title),
        q = esc(q),
        body = body
    ))
}

fn facet_list(title: &str, facets: &[Facet], q: &str, make_filter: fn(&str) -> String) -> String {
    if facets.is_empty() {
        return String::new();
    }
    let mut out = format!("<h3>{}</h3><ul>", esc(title));
    for f in facets {
        let href = format!("/?q={}", urlenc(&add_to_query(q, &make_filter(&f.name))));
        let _ = write!(
            out,
            "<li><a href=\"{}\">{}</a><span class=\"n\">{}</span></li>",
            esc(&href),
            esc(&f.name),
            f.count
        );
    }
    out.push_str("</ul>");
    out
}

fn site_card(s: &SiteSummary, q: &str) -> String {
    let title = if s.title.is_empty() {
        s.host.clone()
    } else {
        s.title.clone()
    };
    let mut desc = s.description.clone();
    if desc.chars().count() > 240 {
        desc = desc.chars().take(240).collect::<String>() + "…";
    }
    let badges: String = s.technologies.iter().map(|t| badge(t, q)).collect();
    let error = s
        .error
        .as_ref()
        .map(|e| format!("<p class=\"err\">{}</p>", esc(e)))
        .unwrap_or_default();
    format!(
        r#"<div class="result"><h2><a href="/site/{host_enc}">{title}</a></h2>
<div class="host"><a href="{url}" rel="nofollow noopener" target="_blank">{origin}</a> · {n} technologies</div>
{desc}{error}<div class="badges">{badges}</div></div>"#,
        host_enc = esc(&urlenc(&s.host)),
        title = esc(&title),
        url = esc(s.final_url.as_deref().unwrap_or(&s.origin)),
        origin = esc(&s.origin),
        n = s.technologies.len(),
        desc = if desc.is_empty() {
            String::new()
        } else {
            format!("<p>{}</p>", esc(&desc))
        },
        error = error,
        badges = badges
    )
}

const HELP: &str = r#"<div class="help"><h2>Search websites by the technology they are built with</h2>
<p>Combine free text with filters:</p><ul>
<li><code>tech:wordpress</code> — sites using WordPress (<code>tech:"google analytics"</code>, <code>tech:next.js</code>)</li>
<li><code>tech:react@18</code> — a version prefix</li>
<li><code>-tech:jquery</code> — exclude a technology</li>
<li><code>cat:cms</code>, <code>cat:"javascript frameworks"</code>, <code>-cat:analytics</code> — by category</li>
<li><code>site:example.com</code> — a host and its subdomains · <code>lang:de</code> — page language</li>
<li><code>recipes "olive oil" -pizza blog*</code> — full text over title, description, body and host</li>
</ul></div>"#;

async fn search_page(
    State(st): State<AppState>,
    QueryParams(p): QueryParams<SearchParams>,
) -> AppResult<Response> {
    let raw_q = p.q.clone();
    let stats = st.db.call_read(db::stats).await?;
    let (_query, results) = match run_search(&st.db, p).await {
        Ok(r) => r,
        Err(e) => {
            let body = format!(
                "<p class=\"err\">Invalid query: {}</p>{HELP}",
                esc(&format!("{:#}", e.0))
            );
            return Ok(layout("techscan", &raw_q, &body).into_response());
        }
    };
    let mut body = String::from("<div class=\"cols\"><aside>");
    body.push_str(&facet_list(
        "Technologies",
        &results.tech_facets,
        &raw_q,
        tech_filter,
    ));
    body.push_str(&facet_list(
        "Categories",
        &results.category_facets,
        &raw_q,
        cat_filter,
    ));
    body.push_str("</aside><section>");
    let _ = write!(
        body,
        "<div class=\"meta\">{} matching site{} · {} sites indexed · {} technologies seen</div>",
        results.total,
        if results.total == 1 { "" } else { "s" },
        stats.sites,
        stats.technologies_seen
    );
    if raw_q.trim().is_empty() && stats.sites == 0 {
        body.push_str(
            "<p>The index is empty. Run <code>techscan crawl example.com</code> first.</p>",
        );
    }
    if raw_q.trim().is_empty() {
        body.push_str(HELP);
        body.push_str("<br>");
    }
    for s in &results.sites {
        body.push_str(&site_card(s, &raw_q));
    }
    let pages = (results.total + results.per_page as i64 - 1) / results.per_page as i64;
    if pages > 1 {
        body.push_str("<div class=\"pager\">");
        let link = |n: u32| format!("/?q={}&page={n}", urlenc(&raw_q));
        if results.page > 1 {
            let _ = write!(
                body,
                "<a href=\"{}\">← Previous</a>",
                esc(&link(results.page - 1))
            );
        }
        let _ = write!(body, "<span>Page {} of {pages}</span>", results.page);
        if (results.page as i64) < pages {
            let _ = write!(
                body,
                "<a href=\"{}\">Next →</a>",
                esc(&link(results.page + 1))
            );
        }
        body.push_str("</div>");
    }
    body.push_str("</section></div>");
    let title = if raw_q.is_empty() {
        "techscan".to_string()
    } else {
        format!("{raw_q} – techscan")
    };
    Ok(layout(&title, &raw_q, &body).into_response())
}

async fn site_page(State(st): State<AppState>, Path(host): Path<String>) -> AppResult<Response> {
    let h = host.clone();
    let Some(site) = st.db.call_read(move |c| db::get_site(c, &h)).await? else {
        let body = format!("<p>No site <b>{}</b> in the index.</p>", esc(&host));
        return Ok((StatusCode::NOT_FOUND, layout("Not found", "", &body)).into_response());
    };
    let mut body = site_card(&site, "");
    body.push_str("<table><tr><th>Technology</th><th>Version</th><th>Categories</th><th>Confidence</th><th>Evidence</th></tr>");
    for t in &site.technologies {
        let name = match &t.website {
            Some(w) => format!(
                "{} <a href=\"{}\" rel=\"nofollow noopener\" target=\"_blank\">↗</a>",
                badge(t, ""),
                esc(w)
            ),
            None => badge(t, ""),
        };
        let cats: Vec<String> = t
            .categories
            .iter()
            .map(|c| {
                format!(
                    "<a href=\"/?q={}\">{}</a>",
                    esc(&urlenc(&cat_filter(c))),
                    esc(c)
                )
            })
            .collect();
        let _ = write!(
            body,
            "<tr><td>{name}</td><td>{}</td><td>{}</td><td>{}%</td><td>{}</td></tr>",
            esc(&t.version),
            cats.join(", "),
            t.confidence,
            esc(&t.evidence)
        );
    }
    body.push_str("</table>");
    let _ = write!(
        body,
        "<p class=\"meta\">{} page(s) crawled · HTTP {} · language {} · <a href=\"/api/sites/{}\">JSON</a></p>",
        site.pages_crawled,
        site.status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "–".into()),
        esc(if site.language.is_empty() {
            "–"
        } else {
            &site.language
        }),
        esc(&urlenc(&site.host))
    );
    Ok(layout(&site.host, "", &body).into_response())
}

async fn technologies_page(State(st): State<AppState>) -> AppResult<Response> {
    let techs = st.db.call_read(|c| db::technology_counts(c, false)).await?;
    let mut by_cat: BTreeMap<String, Vec<(String, i64)>> = BTreeMap::new();
    for t in &techs {
        for c in &t.categories {
            by_cat
                .entry(c.clone())
                .or_default()
                .push((t.name.clone(), t.sites));
        }
    }
    let mut body = format!(
        "<p class=\"meta\">{} technologies detected across the index.</p>",
        techs.len()
    );
    if techs.is_empty() {
        body.push_str("<p>Nothing indexed yet.</p>");
    }
    body.push_str("<div class=\"catgrid\">");
    for (cat, list) in by_cat {
        let _ = write!(
            body,
            "<section><h2><a href=\"/?q={}\">{}</a></h2><ul style=\"list-style:none;padding:0;margin:0\">",
            esc(&urlenc(&cat_filter(&cat))),
            esc(&cat)
        );
        for (name, n) in list {
            let _ = write!(
                body,
                "<li style=\"display:flex;justify-content:space-between\"><a href=\"/?q={}\">{}</a><span class=\"meta\" style=\"margin:0\">{n}</span></li>",
                esc(&urlenc(&tech_filter(&name))),
                esc(&name)
            );
        }
        body.push_str("</ul></section>");
    }
    body.push_str("</div>");
    Ok(layout("Technologies – techscan", "", &body).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_building() {
        assert_eq!(add_to_query("", "tech:PHP"), "tech:PHP");
        assert_eq!(add_to_query("foo", "tech:PHP"), "foo tech:PHP");
        assert_eq!(add_to_query("foo tech:PHP", "tech:PHP"), "foo tech:PHP");
        assert_eq!(tech_filter("Google Analytics"), "tech:\"Google Analytics\"");
        assert_eq!(
            esc("<a href=\"x\">'&"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;"
        );
    }
}

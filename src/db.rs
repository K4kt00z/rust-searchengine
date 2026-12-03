//! SQLite storage: crawl frontier, sites, detected technologies and a FTS5
//! full-text index.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Serialize;

use crate::detector::Detection;
use crate::fingerprints::{RuleSet, category_rank, tech_rank};
use crate::search::{Query, slug};

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS technologies (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    slug        TEXT NOT NULL,
    website     TEXT,
    description TEXT
);

CREATE TABLE IF NOT EXISTS categories (
    id      INTEGER PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    slug    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS technologies_slug ON technologies(slug);
CREATE INDEX IF NOT EXISTS categories_slug ON categories(slug);

CREATE TABLE IF NOT EXISTS technology_categories (
    tech_id INTEGER NOT NULL REFERENCES technologies(id) ON DELETE CASCADE,
    cat_id  INTEGER NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
    PRIMARY KEY (tech_id, cat_id)
);

CREATE TABLE IF NOT EXISTS sites (
    id            INTEGER PRIMARY KEY,
    origin        TEXT NOT NULL UNIQUE,   -- scheme://host[:port]
    host          TEXT NOT NULL,
    final_url     TEXT,
    status        INTEGER,
    title         TEXT,
    description   TEXT,
    language      TEXT,
    pages_crawled INTEGER NOT NULL DEFAULT 0,
    tech_count    INTEGER NOT NULL DEFAULT 0,
    error         TEXT,
    crawled_at    INTEGER NOT NULL        -- unix seconds
);
CREATE INDEX IF NOT EXISTS sites_host ON sites(host);

CREATE TABLE IF NOT EXISTS site_technologies (
    site_id    INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    tech_id    INTEGER NOT NULL REFERENCES technologies(id) ON DELETE CASCADE,
    version    TEXT NOT NULL DEFAULT '',
    confidence INTEGER NOT NULL,
    evidence   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (site_id, tech_id)
);
CREATE INDEX IF NOT EXISTS site_technologies_tech ON site_technologies(tech_id, site_id);

CREATE VIRTUAL TABLE IF NOT EXISTS sites_fts USING fts5(
    host, title, description, body, technologies,
    tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS frontier (
    origin   TEXT PRIMARY KEY,
    url      TEXT NOT NULL,
    depth    INTEGER NOT NULL,
    state    TEXT NOT NULL DEFAULT 'pending',  -- pending | active | done
    added_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS frontier_state ON frontier(state, depth, added_at);
"#;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A cheaply clonable handle to the database. Writes go through
/// [`Db::call`] (or [`Db::with`] in sync code); queries that only read go
/// through [`Db::call_read`] (or [`Db::read`]).
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    /// A second, read-only connection to the same file. In WAL mode readers
    /// and the writer do not block each other, so searches from the TUI or
    /// web UI do not wait behind crawl writes. `None` for an in-memory
    /// database, which uses `conn` for both.
    reader: Option<Arc<Mutex<Connection>>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Db> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        // The writer creates the schema and switches to WAL first.
        let mut db = Self::init(conn)?;
        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening {} for reading", path.display()))?;
        reader.busy_timeout(std::time::Duration::from_secs(10))?;
        db.reader = Some(Arc::new(Mutex::new(reader)));
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Db> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Db> {
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.execute_batch(SCHEMA).context("creating schema")?;
        Ok(Db {
            conn: Arc::new(Mutex::new(conn)),
            reader: None,
        })
    }

    /// Run `f` with exclusive access to the connection (synchronously).
    pub fn with<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T>) -> Result<T> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut conn)
    }

    /// Run `f` on the blocking thread pool.
    pub async fn call<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.with(f)).await?
    }

    /// Run a read-only query `f` (synchronously) on the reader connection,
    /// which does not wait for writes in progress.
    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let conn = self.reader.as_ref().unwrap_or(&self.conn);
        let conn = conn.lock().unwrap_or_else(|e| e.into_inner());
        f(&conn)
    }

    /// Run a read-only query `f` on the blocking thread pool.
    pub async fn call_read<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T> + Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.read(f)).await?
    }
}

/// Make sure every technology and category in the rule set exists in the DB.
pub fn sync_rules(conn: &mut Connection, rules: &RuleSet) -> Result<()> {
    let tx = conn.transaction()?;
    {
        let mut ins_tech = tx.prepare(
            "INSERT INTO technologies(name, slug, website, description) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET slug = excluded.slug, website = excluded.website,
                description = excluded.description",
        )?;
        let mut ins_cat = tx.prepare(
            "INSERT INTO categories(name, slug) VALUES (?1, ?2) ON CONFLICT(name) DO NOTHING",
        )?;
        let mut link = tx.prepare(
            "INSERT OR IGNORE INTO technology_categories(tech_id, cat_id)
             SELECT t.id, c.id FROM technologies t, categories c WHERE t.name = ?1 AND c.name = ?2",
        )?;
        for t in &rules.technologies {
            ins_tech.execute(params![t.name, slug(&t.name), t.website, t.description])?;
            for c in &t.categories {
                ins_cat.execute(params![c, slug(c)])?;
                link.execute(params![t.name, c])?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

// --------------------------------------------------------------------------
// Frontier
// --------------------------------------------------------------------------

/// Add origins to the frontier. When `force` is set, already crawled origins
/// are re-queued (used for explicit seeds).
pub fn enqueue(
    conn: &mut Connection,
    items: &[(String, String, u32)],
    force: bool,
) -> Result<usize> {
    let tx = conn.transaction()?;
    let mut added = 0;
    {
        let sql = if force {
            "INSERT INTO frontier(origin, url, depth, state, added_at) VALUES (?1, ?2, ?3, 'pending', ?4)
             ON CONFLICT(origin) DO UPDATE SET state = 'pending', depth = MIN(depth, excluded.depth), url = excluded.url
             WHERE state != 'active'"
        } else {
            "INSERT OR IGNORE INTO frontier(origin, url, depth, state, added_at) VALUES (?1, ?2, ?3, 'pending', ?4)"
        };
        let mut stmt = tx.prepare(sql)?;
        let ts = now();
        for (origin, url, depth) in items {
            added += stmt.execute(params![origin, url, depth, ts])?;
        }
    }
    tx.commit()?;
    Ok(added)
}

/// Atomically claim the next pending origin (shallowest first, then FIFO).
pub fn claim_next(conn: &mut Connection) -> Result<Option<(String, String, u32)>> {
    conn.query_row(
        "UPDATE frontier SET state = 'active'
         WHERE origin = (SELECT origin FROM frontier WHERE state = 'pending' ORDER BY depth, added_at, rowid LIMIT 1)
         RETURNING origin, url, depth",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(Into::into)
}

pub fn finish_frontier(conn: &mut Connection, origin: &str) -> Result<()> {
    conn.execute(
        "UPDATE frontier SET state = 'done' WHERE origin = ?1",
        params![origin],
    )?;
    Ok(())
}

/// Claim `origin` on behalf of a site whose start page redirected to it.
/// Returns false if it is already being crawled, or was crawled before and
/// this is not a seed (depth 0, which always refreshes).
pub fn claim_alias(conn: &mut Connection, origin: &str, url: &str, depth: u32) -> Result<bool> {
    let tx = conn.transaction()?;
    let state: Option<String> = tx
        .query_row(
            "SELECT state FROM frontier WHERE origin = ?1",
            params![origin],
            |r| r.get(0),
        )
        .optional()?;
    let ours = match state.as_deref() {
        Some("active") => false,
        Some("done") if depth > 0 => false,
        Some(_) => {
            tx.execute(
                "UPDATE frontier SET state = 'active' WHERE origin = ?1",
                params![origin],
            )?;
            true
        }
        None => {
            tx.execute(
                "INSERT INTO frontier(origin, url, depth, state, added_at) VALUES (?1, ?2, ?3, 'active', ?4)",
                params![origin, url, depth, now()],
            )?;
            true
        }
    };
    tx.commit()?;
    Ok(ours)
}

/// Return origins left `active` by an interrupted crawl to `pending`.
pub fn reset_active(conn: &mut Connection) -> Result<usize> {
    Ok(conn.execute(
        "UPDATE frontier SET state = 'pending' WHERE state = 'active'",
        [],
    )?)
}

pub fn pending_count(conn: &mut Connection) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM frontier WHERE state = 'pending'",
        [],
        |r| r.get(0),
    )?)
}

// --------------------------------------------------------------------------
// Sites
// --------------------------------------------------------------------------

/// Everything the crawler learned about one site.
#[derive(Debug, Clone, Default)]
pub struct SiteRecord {
    pub origin: String,
    pub host: String,
    pub final_url: Option<String>,
    pub status: Option<u16>,
    pub title: String,
    pub description: String,
    pub language: String,
    pub body: String,
    pub pages_crawled: u32,
    pub error: Option<String>,
    pub technologies: Vec<Detection>,
}

pub fn store_site(conn: &mut Connection, site: &SiteRecord) -> Result<i64> {
    let tx = conn.transaction()?;
    let id: i64 = tx.query_row(
        "INSERT INTO sites(origin, host, final_url, status, title, description, language, pages_crawled, tech_count, error, crawled_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(origin) DO UPDATE SET host = excluded.host, final_url = excluded.final_url, status = excluded.status,
            title = excluded.title, description = excluded.description, language = excluded.language,
            pages_crawled = excluded.pages_crawled, tech_count = excluded.tech_count, error = excluded.error,
            crawled_at = excluded.crawled_at
         RETURNING id",
        params![
            site.origin,
            site.host,
            site.final_url,
            site.status,
            site.title,
            site.description,
            site.language,
            site.pages_crawled,
            site.technologies.len() as i64,
            site.error,
            now()
        ],
        |r| r.get(0),
    )?;
    tx.execute(
        "DELETE FROM site_technologies WHERE site_id = ?1",
        params![id],
    )?;
    {
        let mut ins = tx.prepare(
            "INSERT INTO site_technologies(site_id, tech_id, version, confidence, evidence)
             SELECT ?1, id, ?3, ?4, ?5 FROM technologies WHERE name = ?2",
        )?;
        for d in &site.technologies {
            ins.execute(params![
                id,
                d.name,
                d.version,
                d.confidence,
                d.evidence.join("; ")
            ])?;
        }
    }
    let tech_text = site
        .technologies
        .iter()
        .flat_map(|d| {
            std::iter::once(d.name.as_str()).chain(d.categories.iter().map(String::as_str))
        })
        .collect::<Vec<_>>()
        .join(" ");
    tx.execute("DELETE FROM sites_fts WHERE rowid = ?1", params![id])?;
    tx.execute(
        "INSERT INTO sites_fts(rowid, host, title, description, body, technologies) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![id, site.host, site.title, site.description, site.body, tech_text],
    )?;
    tx.commit()?;
    Ok(id)
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteTech {
    pub name: String,
    pub categories: Vec<String>,
    pub version: String,
    pub confidence: u8,
    pub evidence: String,
    pub website: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteSummary {
    pub id: i64,
    pub origin: String,
    pub host: String,
    pub final_url: Option<String>,
    pub status: Option<u16>,
    pub title: String,
    pub description: String,
    pub language: String,
    pub pages_crawled: u32,
    pub error: Option<String>,
    pub crawled_at: i64,
    pub technologies: Vec<SiteTech>,
}

fn load_site_techs(conn: &Connection, site_id: i64) -> Result<Vec<SiteTech>> {
    let mut stmt = conn.prepare_cached(
        "SELECT t.name, st.version, st.confidence, st.evidence, t.website,
                (SELECT group_concat(c.name, '|') FROM technology_categories tc JOIN categories c ON c.id = tc.cat_id
                  WHERE tc.tech_id = t.id)
         FROM site_technologies st JOIN technologies t ON t.id = st.tech_id
         WHERE st.site_id = ?1",
    )?;
    let mut techs = stmt
        .query_map(params![site_id], |r| {
            let cats: Option<String> = r.get(5)?;
            Ok(SiteTech {
                name: r.get(0)?,
                version: r.get(1)?,
                confidence: r.get(2)?,
                evidence: r.get(3)?,
                website: r.get(4)?,
                categories: cats
                    .map(|c| c.split('|').map(str::to_string).collect())
                    .unwrap_or_default(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for t in &mut techs {
        t.categories.sort_by_key(|c| (category_rank(c), c.clone()));
    }
    techs.sort_by(|a, b| {
        tech_rank(&a.categories)
            .cmp(&tech_rank(&b.categories))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(techs)
}

const SITE_COLUMNS: &str = "s.id, s.origin, s.host, s.final_url, s.status, s.title, s.description, s.language, s.pages_crawled, s.error, s.crawled_at";

fn row_to_site(r: &rusqlite::Row) -> rusqlite::Result<SiteSummary> {
    Ok(SiteSummary {
        id: r.get(0)?,
        origin: r.get(1)?,
        host: r.get(2)?,
        final_url: r.get(3)?,
        status: r.get(4)?,
        title: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
        description: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        language: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        pages_crawled: r.get(8)?,
        error: r.get(9)?,
        crawled_at: r.get(10)?,
        technologies: Vec::new(),
    })
}

/// Look a site up by host (e.g. `example.com`) or full origin.
pub fn get_site(conn: &Connection, host_or_origin: &str) -> Result<Option<SiteSummary>> {
    let sql = format!(
        "SELECT {SITE_COLUMNS} FROM sites s WHERE s.origin = ?1 OR s.host = ?1
         ORDER BY (s.origin LIKE 'https:%') DESC LIMIT 1"
    );
    let site = conn
        .query_row(&sql, params![host_or_origin], row_to_site)
        .optional()?;
    match site {
        Some(mut s) => {
            s.technologies = load_site_techs(conn, s.id)?;
            Ok(Some(s))
        }
        None => Ok(None),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TechCount {
    pub name: String,
    pub categories: Vec<String>,
    pub website: Option<String>,
    pub sites: i64,
}

/// Every technology with the number of sites using it (only those seen at
/// least once unless `include_unseen`).
pub fn technology_counts(conn: &Connection, include_unseen: bool) -> Result<Vec<TechCount>> {
    let sql = format!(
        "SELECT t.name, t.website, COUNT(st.site_id) AS n,
                (SELECT group_concat(c.name, '|') FROM technology_categories tc JOIN categories c ON c.id = tc.cat_id
                  WHERE tc.tech_id = t.id)
         FROM technologies t LEFT JOIN site_technologies st ON st.tech_id = t.id
         GROUP BY t.id {}
         ORDER BY n DESC, lower(t.name)",
        if include_unseen { "" } else { "HAVING n > 0" }
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map([], |r| {
            let cats: Option<String> = r.get(3)?;
            Ok(TechCount {
                name: r.get(0)?,
                website: r.get(1)?,
                sites: r.get(2)?,
                categories: cats
                    .map(|c| c.split('|').map(str::to_string).collect())
                    .unwrap_or_default(),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize)]
pub struct Stats {
    pub sites: i64,
    pub sites_with_errors: i64,
    pub detections: i64,
    pub technologies_seen: i64,
    pub frontier_pending: i64,
    pub frontier_done: i64,
}

pub fn stats(conn: &Connection) -> Result<Stats> {
    let q = |sql: &str| -> Result<i64> { Ok(conn.query_row(sql, [], |r| r.get(0))?) };
    Ok(Stats {
        sites: q("SELECT COUNT(*) FROM sites")?,
        sites_with_errors: q("SELECT COUNT(*) FROM sites WHERE error IS NOT NULL")?,
        detections: q("SELECT COUNT(*) FROM site_technologies")?,
        technologies_seen: q("SELECT COUNT(DISTINCT tech_id) FROM site_technologies")?,
        frontier_pending: q("SELECT COUNT(*) FROM frontier WHERE state = 'pending'")?,
        frontier_done: q("SELECT COUNT(*) FROM frontier WHERE state = 'done'")?,
    })
}

// --------------------------------------------------------------------------
// Search
// --------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Facet {
    pub name: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchResults {
    pub total: i64,
    pub page: u32,
    pub per_page: u32,
    pub sites: Vec<SiteSummary>,
    /// Technologies among *all* matching sites, most common first.
    pub tech_facets: Vec<Facet>,
    /// Categories among all matching sites.
    pub category_facets: Vec<Facet>,
}

/// Build the `WHERE` clause shared by the result and facet queries.
fn build_filter(q: &Query) -> (String, Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value;
    let mut clauses: Vec<String> = Vec::new();
    let mut args: Vec<Value> = Vec::new();

    for tf in &q.techs {
        let mut sub = String::from(
            "SELECT st.site_id FROM site_technologies st JOIN technologies t ON t.id = st.tech_id WHERE t.slug = ?",
        );
        args.push(Value::Text(tf.name.clone()));
        if let Some(v) = &tf.version {
            sub.push_str(" AND (st.version = ? OR st.version LIKE ?)");
            args.push(Value::Text(v.clone()));
            args.push(Value::Text(format!("{v}.%")));
        }
        clauses.push(format!(
            "s.id {} ({sub})",
            if tf.negate { "NOT IN" } else { "IN" }
        ));
    }
    for cf in &q.categories {
        clauses.push(format!(
            "s.id {} (SELECT st.site_id FROM site_technologies st
                JOIN technology_categories tc ON tc.tech_id = st.tech_id
                JOIN categories c ON c.id = tc.cat_id WHERE c.slug = ?)",
            if cf.negate { "NOT IN" } else { "IN" }
        ));
        args.push(Value::Text(cf.name.clone()));
    }
    for h in &q.hosts {
        clauses.push("(s.host = ? OR s.host LIKE ?)".into());
        args.push(Value::Text(h.to_lowercase()));
        args.push(Value::Text(format!("%.{}", h.to_lowercase())));
    }
    if let Some(lang) = &q.language {
        clauses.push("(s.language = ? OR s.language LIKE ?)".into());
        args.push(Value::Text(lang.to_lowercase()));
        args.push(Value::Text(format!("{}-%", lang.to_lowercase())));
    }
    if !q.include_errors {
        clauses.push("s.error IS NULL".into());
    }
    if let Some(fts) = q.fts_expression() {
        clauses.push("s.id IN (SELECT rowid FROM sites_fts WHERE sites_fts MATCH ?)".into());
        args.push(Value::Text(fts));
    }
    if let Some(fts) = q.fts_exclusion() {
        clauses.push("s.id NOT IN (SELECT rowid FROM sites_fts WHERE sites_fts MATCH ?)".into());
        args.push(Value::Text(fts));
    }
    let where_sql = if clauses.is_empty() {
        "1".to_string()
    } else {
        clauses.join(" AND ")
    };
    (where_sql, args)
}

pub fn search(conn: &Connection, q: &Query, page: u32, per_page: u32) -> Result<SearchResults> {
    let (where_sql, args) = build_filter(q);
    let params = rusqlite::params_from_iter(args.iter());

    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM sites s WHERE {where_sql}"),
        params.clone(),
        |r| r.get(0),
    )?;

    let page = page.max(1);
    let offset = (page - 1) as i64 * per_page as i64;
    let sql = match q.fts_expression() {
        Some(fts) => {
            // Rank by BM25 when there is a text query. Weights: host, title,
            // description, body, technologies.
            let fts_sql = fts.replace('\'', "''");
            format!(
                "SELECT {SITE_COLUMNS} FROM sites s
                 JOIN (SELECT rowid, bm25(sites_fts, 8.0, 5.0, 3.0, 1.0, 2.0) AS rank FROM sites_fts WHERE sites_fts MATCH '{fts_sql}') f
                   ON f.rowid = s.id
                 WHERE {where_sql}
                 ORDER BY f.rank, s.tech_count DESC LIMIT {per_page} OFFSET {offset}"
            )
        }
        None => format!(
            "SELECT {SITE_COLUMNS} FROM sites s WHERE {where_sql}
             ORDER BY s.tech_count DESC, s.host LIMIT {per_page} OFFSET {offset}"
        ),
    };
    let mut stmt = conn.prepare(&sql)?;
    let mut sites = stmt
        .query_map(params.clone(), row_to_site)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for s in &mut sites {
        s.technologies = load_site_techs(conn, s.id)?;
    }

    let facet = |sql: String| -> Result<Vec<Facet>> {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params.clone(), |r| {
                Ok(Facet {
                    name: r.get(0)?,
                    count: r.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    };
    let tech_facets = facet(format!(
        "SELECT t.name, COUNT(*) AS n FROM site_technologies st JOIN technologies t ON t.id = st.tech_id
         WHERE st.site_id IN (SELECT s.id FROM sites s WHERE {where_sql})
         GROUP BY t.id ORDER BY n DESC, lower(t.name) LIMIT 40"
    ))?;
    let category_facets = facet(format!(
        "SELECT c.name, COUNT(DISTINCT st.site_id) AS n FROM site_technologies st
         JOIN technology_categories tc ON tc.tech_id = st.tech_id JOIN categories c ON c.id = tc.cat_id
         WHERE st.site_id IN (SELECT s.id FROM sites s WHERE {where_sql})
         GROUP BY c.id ORDER BY n DESC, lower(c.name) LIMIT 40"
    ))?;

    Ok(SearchResults {
        total,
        page,
        per_page,
        sites,
        tech_facets,
        category_facets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det(name: &str, cats: &[&str], version: &str) -> Detection {
        Detection {
            name: name.into(),
            categories: cats.iter().map(|s| s.to_string()).collect(),
            version: version.into(),
            confidence: 100,
            evidence: vec!["test".into()],
        }
    }

    fn setup() -> Db {
        let db = Db::open_in_memory().unwrap();
        let rules = RuleSet::load_core().unwrap();
        db.with(|c| sync_rules(c, &rules)).unwrap();
        db.with(|c| {
            store_site(
                c,
                &SiteRecord {
                    origin: "https://blog.example".into(),
                    host: "blog.example".into(),
                    title: "My cooking blog".into(),
                    body: "recipes for pasta and bread".into(),
                    language: "en-us".into(),
                    pages_crawled: 1,
                    technologies: vec![
                        det("WordPress", &["CMS", "Blogs"], "6.4.2"),
                        det("PHP", &["Programming languages"], "8.2"),
                        det("jQuery", &["JavaScript libraries"], "3.7.1"),
                    ],
                    ..Default::default()
                },
            )?;
            store_site(
                c,
                &SiteRecord {
                    origin: "https://app.example".into(),
                    host: "app.example".into(),
                    title: "Pasta planner app".into(),
                    language: "de".into(),
                    pages_crawled: 1,
                    technologies: vec![
                        det("Next.js", &["Web frameworks", "JavaScript frameworks"], ""),
                        det("React", &["JavaScript frameworks"], "18.2.0"),
                    ],
                    ..Default::default()
                },
            )?;
            store_site(
                c,
                &SiteRecord {
                    origin: "https://old.example".into(),
                    host: "old.example".into(),
                    title: "Old wordpress".into(),
                    technologies: vec![det("WordPress", &["CMS", "Blogs"], "4.9")],
                    ..Default::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
        db
    }

    fn hosts(r: &SearchResults) -> Vec<&str> {
        let mut h: Vec<&str> = r.sites.iter().map(|s| s.host.as_str()).collect();
        h.sort();
        h
    }

    fn run(db: &Db, q: &str) -> SearchResults {
        db.with(|c| search(c, &Query::parse(q), 1, 20)).unwrap()
    }

    #[test]
    fn search_by_tech_category_and_text() {
        let db = setup();
        assert_eq!(
            hosts(&run(&db, "tech:wordpress")),
            ["blog.example", "old.example"]
        );
        assert_eq!(hosts(&run(&db, "tech:wordpress@6")), ["blog.example"]);
        assert_eq!(
            hosts(&run(&db, "cat:\"javascript frameworks\"")),
            ["app.example"]
        );
        assert_eq!(hosts(&run(&db, "pasta")), ["app.example", "blog.example"]);
        assert_eq!(hosts(&run(&db, "pasta -tech:react")), ["blog.example"]);
        assert_eq!(hosts(&run(&db, "pasta -planner")), ["blog.example"]);
        assert_eq!(hosts(&run(&db, "tech:vue.js")), Vec::<&str>::new());
        assert_eq!(hosts(&run(&db, "tech:next-js")), ["app.example"]);
        assert_eq!(hosts(&run(&db, "lang:en")), ["blog.example"]);
        assert_eq!(hosts(&run(&db, "site:example tech:react")), ["app.example"]);
        // Technologies are part of the text index too.
        assert_eq!(hosts(&run(&db, "react")), ["app.example"]);
        let all = run(&db, "");
        assert_eq!(all.total, 3);
        assert_eq!(all.tech_facets[0].name, "WordPress");
        assert_eq!(all.tech_facets[0].count, 2);
        // Category facet counts distinct sites.
        let cms = all
            .category_facets
            .iter()
            .find(|f| f.name == "CMS")
            .unwrap();
        assert_eq!(cms.count, 2);
    }

    #[test]
    fn restore_replaces_technologies() {
        let db = setup();
        db.with(|c| {
            store_site(
                c,
                &SiteRecord {
                    origin: "https://old.example".into(),
                    host: "old.example".into(),
                    technologies: vec![det("Ghost", &["CMS", "Blogs"], "5.0")],
                    ..Default::default()
                },
            )
        })
        .unwrap();
        assert_eq!(hosts(&run(&db, "tech:wordpress")), ["blog.example"]);
        let s = db.with(|c| get_site(c, "old.example")).unwrap().unwrap();
        assert_eq!(s.technologies.len(), 1);
        assert_eq!(s.technologies[0].name, "Ghost");
    }

    #[test]
    fn frontier_claims_in_order() {
        let db = Db::open_in_memory().unwrap();
        db.with(|c| {
            enqueue(
                c,
                &[
                    ("https://b".into(), "https://b/".into(), 1),
                    ("https://a".into(), "https://a/".into(), 0),
                ],
                false,
            )?;
            assert_eq!(claim_next(c)?.unwrap().0, "https://a");
            assert_eq!(claim_next(c)?.unwrap().0, "https://b");
            assert!(claim_next(c)?.is_none());
            // Without force, a done origin is not re-queued; with force it is.
            finish_frontier(c, "https://a")?;
            assert_eq!(
                enqueue(c, &[("https://a".into(), "https://a/".into(), 0)], false)?,
                0
            );
            assert_eq!(
                enqueue(c, &[("https://a".into(), "https://a/".into(), 0)], true)?,
                1
            );
            assert_eq!(reset_active(c)?, 1); // https://b was still active
            assert_eq!(pending_count(c)?, 2);
            Ok(())
        })
        .unwrap();
    }

    /// Readers (the TUI, the web UI) use their own connection, so a crawl
    /// holding the writer does not stall them, and they see only committed data.
    #[test]
    fn reads_do_not_wait_for_the_writer() {
        use std::sync::mpsc;
        use std::time::Duration;
        let dir = std::env::temp_dir().join(format!("techscan-db-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("index.db")).unwrap();

        let (held_tx, held_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let w = db.clone();
        let writer = std::thread::spawn(move || {
            w.with(|c| {
                let tx = c.transaction()?;
                tx.execute(
                    "INSERT INTO sites(origin, host, crawled_at) VALUES ('https://a.example', 'a.example', 0)",
                    [],
                )?;
                held_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                tx.commit()?;
                Ok(())
            })
        });
        held_rx.recv().unwrap();

        let (done_tx, done_rx) = mpsc::channel();
        let r = db.clone();
        std::thread::spawn(move || done_tx.send(r.read(stats).map(|s| s.sites)));
        let during = done_rx.recv_timeout(Duration::from_secs(3));
        release_tx.send(()).unwrap();
        writer.join().unwrap().unwrap();
        let during = during.expect("read blocked behind the writer").unwrap();
        assert_eq!(during, 0, "uncommitted rows must not be visible");
        assert_eq!(db.read(stats).unwrap().sites, 1);

        // An in-memory database has one connection for both.
        let mem = Db::open_in_memory().unwrap();
        assert_eq!(mem.read(stats).unwrap().sites, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

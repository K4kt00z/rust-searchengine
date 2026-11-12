//! TUI state and input handling (no drawing; see `ui.rs`).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::widgets::{ListState, TableState};
use tokio::sync::mpsc::UnboundedSender;

use crate::crawler::{self, CrawlConfig, CrawlEvent, CrawlSummary, Crawler};
use crate::db::{self, Db, SearchResults, Stats, TechCount};
use crate::detector::Detector;
use crate::search::Query;

use super::input::LineInput;

/// Wait this long after the last keystroke before searching.
const SEARCH_DEBOUNCE: Duration = Duration::from_millis(150);
/// How often index statistics (and, during a crawl, results) refresh.
const REFRESH_EVERY: Duration = Duration::from_secs(2);
const LOG_LINES: usize = 500;
pub const PER_PAGE: u32 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Search,
    Technologies,
    Crawl,
}

impl Tab {
    pub const ALL: [Tab; 3] = [Tab::Search, Tab::Technologies, Tab::Crawl];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Search => "Search",
            Tab::Technologies => "Technologies",
            Tab::Crawl => "Crawl",
        }
    }
}

/// Which part of the Search tab has the keyboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Query,
    Results,
    Facets,
    Details,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Crawled,
    Failed,
    Skipped,
    Info,
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    /// Time since the crawl started.
    pub at: Duration,
    pub kind: LogKind,
    pub origin: String,
    pub text: String,
}

/// A crawl running in the background.
pub struct RunningCrawl {
    pub crawler: Arc<Crawler>,
    pub shutdown: Arc<AtomicBool>,
    pub started: Instant,
    pub stopping: bool,
}

/// Messages from background tasks to the UI.
pub enum Message {
    Crawl(CrawlEvent),
    CrawlDone(Result<CrawlSummary, String>),
}

pub struct App {
    pub db: Db,
    detector: Arc<Detector>,
    pub crawl_config: CrawlConfig,
    messages: UnboundedSender<Message>,

    pub tab: Tab,
    pub show_help: bool,
    pub should_quit: bool,
    pub flash: Option<(String, Instant)>,
    pub stats: Option<Stats>,
    last_refresh: Instant,

    // Search tab
    pub query: LineInput,
    pub focus: Focus,
    pub results: Option<SearchResults>,
    pub search_error: Option<String>,
    pub page: u32,
    pub results_state: ListState,
    /// Index into tech facets followed by category facets.
    pub facet_index: usize,
    pub detail_scroll: u16,
    query_edited_at: Option<Instant>,
    results_stale: bool,

    // Technologies tab
    pub techs: Vec<TechCount>,
    pub tech_filter: LineInput,
    pub tech_filter_focused: bool,
    pub techs_state: TableState,

    // Crawl tab
    pub seeds: LineInput,
    pub seeds_focused: bool,
    pub crawl: Option<RunningCrawl>,
    pub last_summary: Option<CrawlSummary>,
    pub log: VecDeque<LogEntry>,
    log_epoch: Instant,
    restart_when_done: bool,
}

impl App {
    pub fn new(
        db: Db,
        detector: Arc<Detector>,
        crawl_config: CrawlConfig,
        messages: UnboundedSender<Message>,
    ) -> App {
        let mut app = App {
            db,
            detector,
            crawl_config,
            messages,
            tab: Tab::Search,
            show_help: false,
            should_quit: false,
            flash: None,
            stats: None,
            last_refresh: Instant::now(),
            query: LineInput::default(),
            focus: Focus::Query,
            results: None,
            search_error: None,
            page: 1,
            results_state: ListState::default(),
            facet_index: 0,
            detail_scroll: 0,
            query_edited_at: None,
            results_stale: false,
            techs: Vec::new(),
            tech_filter: LineInput::default(),
            tech_filter_focused: false,
            techs_state: TableState::default(),
            seeds: LineInput::default(),
            seeds_focused: true,
            crawl: None,
            last_summary: None,
            log: VecDeque::new(),
            log_epoch: Instant::now(),
            restart_when_done: false,
        };
        app.refresh_stats();
        app.run_search();
        app
    }

    pub fn set_flash(&mut self, msg: impl Into<String>) {
        self.flash = Some((msg.into(), Instant::now()));
    }

    // -----------------------------------------------------------------------
    // Data
    // -----------------------------------------------------------------------

    fn refresh_stats(&mut self) {
        self.stats = self.db.with(|c| db::stats(c)).ok();
        self.last_refresh = Instant::now();
    }

    pub fn run_search(&mut self) {
        let query = Query::parse(self.query.value());
        let page = self.page;
        match self.db.with(|c| db::search(c, &query, page, PER_PAGE)) {
            Ok(r) => {
                // A page past the end (e.g. after narrowing the query): go back to 1.
                if r.sites.is_empty() && r.total > 0 && self.page > 1 {
                    self.page = 1;
                    return self.run_search();
                }
                let sel = self.results_state.selected().unwrap_or(0);
                self.results_state
                    .select((!r.sites.is_empty()).then(|| sel.min(r.sites.len() - 1)));
                let facets = r.tech_facets.len() + r.category_facets.len();
                self.facet_index = self.facet_index.min(facets.saturating_sub(1));
                self.results = Some(r);
                self.search_error = None;
            }
            Err(e) => {
                let msg = format!("{e:#}");
                self.search_error = Some(if msg.contains("fts5") {
                    "Incomplete or invalid text query".into()
                } else {
                    msg
                });
            }
        }
        self.query_edited_at = None;
        self.results_stale = false;
    }

    /// Run the current query from page 1, keeping the first result selected.
    fn search_from_start(&mut self) {
        self.page = 1;
        self.results_state.select(Some(0));
        self.detail_scroll = 0;
        self.run_search();
    }

    fn load_techs(&mut self) {
        if let Ok(t) = self.db.with(|c| db::technology_counts(c, false)) {
            self.techs = t;
        }
        let n = self.filtered_techs().len();
        let sel = self.techs_state.selected().unwrap_or(0);
        self.techs_state.select((n > 0).then(|| sel.min(n - 1)));
    }

    pub fn filtered_techs(&self) -> Vec<&TechCount> {
        let f = self.tech_filter.value().to_lowercase();
        self.techs
            .iter()
            .filter(|t| {
                f.is_empty()
                    || t.name.to_lowercase().contains(&f)
                    || t.categories.iter().any(|c| c.to_lowercase().contains(&f))
            })
            .collect()
    }

    pub fn selected_site(&self) -> Option<&db::SiteSummary> {
        let r = self.results.as_ref()?;
        r.sites.get(self.results_state.selected()?)
    }

    /// (is_category, name) of the facet at `facet_index`.
    pub fn selected_facet(&self) -> Option<(bool, String)> {
        let r = self.results.as_ref()?;
        let i = self.facet_index;
        if let Some(f) = r.tech_facets.get(i) {
            return Some((false, f.name.clone()));
        }
        r.category_facets
            .get(i - r.tech_facets.len())
            .map(|f| (true, f.name.clone()))
    }

    pub fn total_pages(&self) -> u32 {
        self.results
            .as_ref()
            .map(|r| (r.total as u32).div_ceil(PER_PAGE).max(1))
            .unwrap_or(1)
    }

    // -----------------------------------------------------------------------
    // Timers and background messages
    // -----------------------------------------------------------------------

    pub fn on_tick(&mut self) {
        if let Some(t) = self.query_edited_at
            && t.elapsed() >= SEARCH_DEBOUNCE
        {
            self.search_from_start();
        }
        if self.last_refresh.elapsed() >= REFRESH_EVERY {
            self.refresh_stats();
            if self.results_stale && self.query_edited_at.is_none() {
                self.run_search();
            }
            if self.tab == Tab::Technologies {
                self.load_techs();
            }
        }
        if self
            .flash
            .as_ref()
            .is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(5))
        {
            self.flash = None;
        }
    }

    fn log(&mut self, kind: LogKind, origin: impl Into<String>, text: impl Into<String>) {
        if self.log.len() >= LOG_LINES {
            self.log.pop_front();
        }
        self.log.push_back(LogEntry {
            at: self.log_epoch.elapsed(),
            kind,
            origin: origin.into(),
            text: text.into(),
        });
    }

    pub fn on_message(&mut self, msg: Message) {
        match msg {
            Message::Crawl(ev) => {
                self.results_stale = true;
                match ev {
                    CrawlEvent::Crawled {
                        origin,
                        pages,
                        technologies,
                        ..
                    } => {
                        let techs = if technologies.is_empty() {
                            "no technologies detected".to_string()
                        } else {
                            technologies.join(", ")
                        };
                        let s = if pages == 1 { "" } else { "s" };
                        self.log(
                            LogKind::Crawled,
                            origin,
                            format!("({pages} page{s}) {techs}"),
                        );
                    }
                    CrawlEvent::Failed { origin, error } => {
                        self.log(LogKind::Failed, origin, error)
                    }
                    CrawlEvent::Skipped { origin, reason } => {
                        self.log(LogKind::Skipped, origin, reason)
                    }
                }
            }
            Message::CrawlDone(result) => {
                let stopped = self.crawl.as_ref().is_some_and(|c| c.stopping);
                self.crawl = None;
                match result {
                    Ok(s) => {
                        let text = format!(
                            "{} {} site(s) crawled, {} failed, {} page(s), {} new site(s) discovered",
                            if stopped { "Stopped:" } else { "Finished:" },
                            s.sites_crawled,
                            s.sites_failed,
                            s.pages_fetched,
                            s.sites_discovered
                        );
                        self.log(LogKind::Info, "", text.clone());
                        self.set_flash(text);
                        self.last_summary = Some(s);
                    }
                    Err(e) => {
                        self.log(
                            LogKind::Failed,
                            "",
                            format!("crawl stopped with an error: {e}"),
                        );
                        self.set_flash(format!("Crawl error: {e}"));
                    }
                }
                self.refresh_stats();
                self.run_search();
                if std::mem::take(&mut self.restart_when_done) && !stopped {
                    self.start_crawl();
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Crawling
    // -----------------------------------------------------------------------

    /// Queue the seeds typed in the Crawl tab and start crawling.
    pub fn submit_seeds(&mut self) {
        let mut seeds = Vec::new();
        for raw in self
            .seeds
            .value()
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|s| !s.is_empty())
        {
            match crawler::parse_seed(raw) {
                Ok(u) => seeds.push(u),
                Err(e) => {
                    self.set_flash(format!("{e:#}"));
                    return;
                }
            }
        }
        if !seeds.is_empty() {
            match self.queue_seeds(&seeds) {
                Ok(n) => {
                    self.seeds.clear();
                    self.set_flash(format!("Queued {n} site(s)"));
                }
                Err(e) => {
                    self.set_flash(format!("Could not queue seeds: {e:#}"));
                    return;
                }
            }
        }
        if self.crawl.is_some() {
            // Workers may finish before reaching the new seeds; run again then.
            self.restart_when_done = true;
        } else {
            self.start_crawl();
        }
    }

    pub fn queue_seeds(&mut self, seeds: &[url::Url]) -> anyhow::Result<usize> {
        let items: Vec<(String, String, u32)> = seeds
            .iter()
            .map(|u| (crawler::origin_of(u), u.to_string(), 0))
            .collect();
        let n = self.db.with(|c| db::enqueue(c, &items, true))?;
        self.refresh_stats();
        Ok(n)
    }

    /// Start (or resume) crawling the frontier in the background.
    pub fn start_crawl(&mut self) {
        if self.crawl.is_some() {
            return;
        }
        let pending = self.db.with(db::pending_count).unwrap_or(0);
        if pending == 0 {
            self.set_flash("Nothing queued: type sites to crawl and press Enter");
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let crawler = match Crawler::new(
            self.crawl_config.clone(),
            self.detector.clone(),
            self.db.clone(),
        ) {
            Ok(c) => Arc::new(c.with_events(tx)),
            Err(e) => {
                self.set_flash(format!("Could not start crawler: {e:#}"));
                return;
            }
        };
        let messages = self.messages.clone();
        let forward = messages.clone();
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                if forward.send(Message::Crawl(ev)).is_err() {
                    break;
                }
            }
        });
        let runner = crawler.clone();
        tokio::spawn(async move {
            let result = runner.run().await.map_err(|e| format!("{e:#}"));
            let _ = messages.send(Message::CrawlDone(result));
        });
        if self.log.is_empty() {
            self.log_epoch = Instant::now();
        }
        self.log(
            LogKind::Info,
            "",
            format!("Crawl started, {pending} site(s) queued"),
        );
        self.crawl = Some(RunningCrawl {
            shutdown: crawler.shutdown_handle(),
            crawler,
            started: Instant::now(),
            stopping: false,
        });
    }

    pub fn stop_crawl(&mut self) {
        if let Some(c) = &mut self.crawl
            && !c.stopping
        {
            c.shutdown.store(true, Ordering::Relaxed);
            c.stopping = true;
            self.restart_when_done = false;
            self.set_flash("Stopping after the sites in progress finish…");
        }
    }

    // -----------------------------------------------------------------------
    // Keys
    // -----------------------------------------------------------------------

    /// Is a text field capturing printable keys right now?
    pub fn typing(&self) -> bool {
        match self.tab {
            Tab::Search => self.focus == Focus::Query,
            Tab::Technologies => self.tech_filter_focused,
            Tab::Crawl => self.seeds_focused,
        }
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        self.tab = tab;
        match tab {
            Tab::Technologies => self.load_techs(),
            Tab::Search => {
                if self.results_stale {
                    self.run_search();
                }
            }
            Tab::Crawl => {}
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('q')) {
            self.should_quit = true;
            return;
        }
        if self.show_help {
            // Any key closes the help.
            self.show_help = false;
            return;
        }
        match key.code {
            KeyCode::F(1) => return self.switch_tab(Tab::Search),
            KeyCode::F(2) => return self.switch_tab(Tab::Technologies),
            KeyCode::F(3) => return self.switch_tab(Tab::Crawl),
            _ => {}
        }
        if !self.typing() {
            match key.code {
                KeyCode::Char('q') => {
                    self.should_quit = true;
                    return;
                }
                KeyCode::Char('?') => {
                    self.show_help = true;
                    return;
                }
                KeyCode::Char('1') => return self.switch_tab(Tab::Search),
                KeyCode::Char('2') => return self.switch_tab(Tab::Technologies),
                KeyCode::Char('3') => return self.switch_tab(Tab::Crawl),
                _ => {}
            }
        }
        match self.tab {
            Tab::Search => self.on_search_key(key),
            Tab::Technologies => self.on_techs_key(key),
            Tab::Crawl => self.on_crawl_key(key),
        }
    }

    fn move_selection(state: &mut ListState, len: usize, delta: isize) {
        if len == 0 {
            state.select(None);
            return;
        }
        let cur = state.selected().unwrap_or(0) as isize;
        state.select(Some((cur + delta).clamp(0, len as isize - 1) as usize));
    }

    fn on_search_key(&mut self, key: KeyEvent) {
        let n_results = self.results.as_ref().map_or(0, |r| r.sites.len());
        let n_facets = self
            .results
            .as_ref()
            .map_or(0, |r| r.tech_facets.len() + r.category_facets.len());
        match self.focus {
            Focus::Query => match key.code {
                KeyCode::Enter => {
                    self.search_from_start();
                    self.focus = Focus::Results;
                }
                KeyCode::Esc | KeyCode::Down | KeyCode::Tab => {
                    if self.query_edited_at.is_some() {
                        self.search_from_start();
                    }
                    self.focus = Focus::Results;
                }
                KeyCode::BackTab => self.focus = Focus::Facets,
                _ => {
                    if self.query.handle(key) {
                        self.query_edited_at = Some(Instant::now());
                    }
                }
            },
            Focus::Results => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    Self::move_selection(&mut self.results_state, n_results, 1);
                    self.detail_scroll = 0;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    if self.results_state.selected().unwrap_or(0) == 0 {
                        self.focus = Focus::Query;
                    } else {
                        Self::move_selection(&mut self.results_state, n_results, -1);
                        self.detail_scroll = 0;
                    }
                }
                KeyCode::Home | KeyCode::Char('g') => {
                    Self::move_selection(&mut self.results_state, n_results, -(n_results as isize));
                }
                KeyCode::End | KeyCode::Char('G') => {
                    Self::move_selection(&mut self.results_state, n_results, n_results as isize);
                }
                KeyCode::PageDown | KeyCode::Char('n') => {
                    if self.page < self.total_pages() {
                        self.page += 1;
                        self.results_state.select(Some(0));
                        self.run_search();
                    }
                }
                KeyCode::PageUp | KeyCode::Char('p') => {
                    if self.page > 1 {
                        self.page -= 1;
                        self.results_state.select(Some(0));
                        self.run_search();
                    }
                }
                KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                    if n_results > 0 {
                        self.focus = Focus::Details;
                    }
                }
                KeyCode::Left | KeyCode::Char('h') | KeyCode::Tab => self.focus = Focus::Facets,
                KeyCode::BackTab | KeyCode::Char('/') | KeyCode::Char('i') => {
                    self.focus = Focus::Query
                }
                KeyCode::Char('c') => {
                    self.query.clear();
                    self.search_from_start();
                }
                _ => {}
            },
            Focus::Facets => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.facet_index = (self.facet_index + 1).min(n_facets.saturating_sub(1));
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.facet_index = self.facet_index.saturating_sub(1)
                }
                KeyCode::Enter => self.toggle_facet(false),
                KeyCode::Char('-') | KeyCode::Char('x') => self.toggle_facet(true),
                KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab | KeyCode::Esc => {
                    self.focus = Focus::Results
                }
                KeyCode::BackTab | KeyCode::Char('/') | KeyCode::Char('i') => {
                    self.focus = Focus::Query
                }
                KeyCode::Char('c') => {
                    self.query.clear();
                    self.search_from_start();
                }
                _ => {}
            },
            Focus::Details => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    self.detail_scroll = self.detail_scroll.saturating_add(1)
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.detail_scroll = self.detail_scroll.saturating_sub(1)
                }
                KeyCode::PageDown => self.detail_scroll = self.detail_scroll.saturating_add(10),
                KeyCode::PageUp => self.detail_scroll = self.detail_scroll.saturating_sub(10),
                KeyCode::Esc
                | KeyCode::Left
                | KeyCode::Char('h')
                | KeyCode::Enter
                | KeyCode::BackTab => self.focus = Focus::Results,
                KeyCode::Tab => self.focus = Focus::Query,
                KeyCode::Char('/') | KeyCode::Char('i') => self.focus = Focus::Query,
                _ => {}
            },
        }
    }

    /// Add the selected facet to the query as a filter (or exclusion), or
    /// remove it if it is already there.
    fn toggle_facet(&mut self, negate: bool) {
        let Some((is_cat, name)) = self.selected_facet() else {
            return;
        };
        let value = if name.contains(char::is_whitespace) {
            format!("\"{name}\"")
        } else {
            name
        };
        let filter = format!(
            "{}{}:{}",
            if negate { "-" } else { "" },
            if is_cat { "cat" } else { "tech" },
            value
        );
        let q = self.query.value().to_string();
        let new_q = if q.contains(&filter) {
            q.replace(&filter, "")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        } else if q.trim().is_empty() {
            filter
        } else {
            format!("{} {filter}", q.trim())
        };
        self.query.set(new_q);
        self.facet_index = 0;
        self.search_from_start();
    }

    fn on_techs_key(&mut self, key: KeyEvent) {
        let n = self.filtered_techs().len();
        if self.tech_filter_focused {
            match key.code {
                KeyCode::Enter | KeyCode::Esc | KeyCode::Down | KeyCode::Tab => {
                    self.tech_filter_focused = false
                }
                _ => {
                    if self.tech_filter.handle(key) {
                        self.techs_state.select((n > 0).then_some(0));
                        let n = self.filtered_techs().len();
                        self.techs_state.select((n > 0).then_some(0));
                    }
                }
            }
            return;
        }
        let sel = self.techs_state.selected().unwrap_or(0);
        let set = |state: &mut TableState, i: usize| state.select((n > 0).then(|| i.min(n - 1)));
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => set(&mut self.techs_state, sel + 1),
            KeyCode::Up | KeyCode::Char('k') => {
                if sel == 0 {
                    self.tech_filter_focused = true;
                } else {
                    set(&mut self.techs_state, sel - 1);
                }
            }
            KeyCode::PageDown => set(&mut self.techs_state, sel + 20),
            KeyCode::PageUp => set(&mut self.techs_state, sel.saturating_sub(20)),
            KeyCode::Home | KeyCode::Char('g') => set(&mut self.techs_state, 0),
            KeyCode::End | KeyCode::Char('G') => set(&mut self.techs_state, n),
            KeyCode::Char('/') | KeyCode::Char('i') | KeyCode::Tab | KeyCode::BackTab => {
                self.tech_filter_focused = true
            }
            KeyCode::Esc => {
                self.tech_filter.clear();
                self.load_techs();
            }
            KeyCode::Enter => {
                let name = self.filtered_techs().get(sel).map(|t| t.name.clone());
                if let Some(name) = name {
                    let value = if name.contains(char::is_whitespace) {
                        format!("\"{name}\"")
                    } else {
                        name
                    };
                    self.query.set(format!("tech:{value}"));
                    self.focus = Focus::Results;
                    self.tab = Tab::Search;
                    self.search_from_start();
                }
            }
            _ => {}
        }
    }

    fn on_crawl_key(&mut self, key: KeyEvent) {
        if self.seeds_focused {
            match key.code {
                KeyCode::Enter => self.submit_seeds(),
                KeyCode::Esc | KeyCode::Tab | KeyCode::BackTab | KeyCode::Down => {
                    self.seeds_focused = false
                }
                _ => {
                    self.seeds.handle(key);
                }
            }
            return;
        }
        match key.code {
            KeyCode::Char('s') | KeyCode::Char('x') => self.stop_crawl(),
            KeyCode::Char('r') | KeyCode::Enter => self.start_crawl(),
            KeyCode::Char('/')
            | KeyCode::Char('i')
            | KeyCode::Char('a')
            | KeyCode::Tab
            | KeyCode::BackTab
            | KeyCode::Up => self.seeds_focused = true,
            KeyCode::Char('C') => {
                self.log.clear();
                self.log_epoch = Instant::now();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::detector::Detection;
    use crate::fingerprints::RuleSet;

    pub(crate) fn test_app() -> (App, tokio::sync::mpsc::UnboundedReceiver<Message>) {
        let db = Db::open_in_memory().unwrap();
        let rules = RuleSet::load_core().unwrap();
        let det = |name: &str, cats: &[&str], version: &str| Detection {
            name: name.into(),
            categories: cats.iter().map(|c| c.to_string()).collect(),
            version: version.into(),
            confidence: 100,
            evidence: vec!["test".into()],
        };
        db.with(|c| {
            db::sync_rules(c, &rules)?;
            db::store_site(
                c,
                &db::SiteRecord {
                    origin: "https://blog.example".into(),
                    host: "blog.example".into(),
                    title: "Cooking Blog".into(),
                    description: "Recipes for bread".into(),
                    technologies: vec![
                        det("WordPress", &["CMS", "Blogs"], "6.5"),
                        det("PHP", &["Programming languages"], ""),
                        det("Google Analytics", &["Analytics"], ""),
                    ],
                    ..Default::default()
                },
            )?;
            db::store_site(
                c,
                &db::SiteRecord {
                    origin: "https://app.example".into(),
                    host: "app.example".into(),
                    title: "Pasta Planner".into(),
                    technologies: vec![
                        det("Next.js", &["Web frameworks"], ""),
                        det("React", &["JavaScript frameworks"], "18.3.1"),
                    ],
                    ..Default::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let app = App::new(
            db,
            Arc::new(Detector::new(rules)),
            CrawlConfig::default(),
            tx,
        );
        (app, rx)
    }

    pub(crate) fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    pub(crate) fn type_str(app: &mut App, s: &str) {
        for c in s.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn hosts(app: &App) -> Vec<String> {
        let mut h: Vec<String> = app
            .results
            .as_ref()
            .unwrap()
            .sites
            .iter()
            .map(|s| s.host.clone())
            .collect();
        h.sort();
        h
    }

    #[test]
    fn search_typing_and_navigation() {
        let (mut app, _rx) = test_app();
        assert_eq!(hosts(&app), ["app.example", "blog.example"]);
        assert_eq!(app.focus, Focus::Query);
        // Typing '1' / 'q' inside the query must not switch tabs or quit.
        type_str(&mut app, "tech:wordpress q1");
        assert_eq!(app.tab, Tab::Search);
        assert!(!app.should_quit);
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.focus, Focus::Results);
        assert_eq!(hosts(&app), ["blog.example"]);
        assert_eq!(app.selected_site().unwrap().title, "Cooking Blog");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.focus, Focus::Details);
        press(&mut app, KeyCode::Esc);
        // 'c' clears the query.
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(hosts(&app), ["app.example", "blog.example"]);
        press(&mut app, KeyCode::Char('2'));
        assert_eq!(app.tab, Tab::Technologies);
        press(&mut app, KeyCode::Char('q'));
        assert!(app.should_quit);
    }

    #[test]
    fn debounced_search_and_invalid_query() {
        let (mut app, _rx) = test_app();
        type_str(&mut app, "pasta");
        app.query_edited_at = Some(Instant::now() - SEARCH_DEBOUNCE);
        app.on_tick();
        assert_eq!(hosts(&app), ["app.example"]);
        app.query.set("\"");
        app.run_search();
        assert!(
            app.search_error.is_none(),
            "a lone quote is dropped by the parser"
        );
    }

    #[test]
    fn facets_toggle_filters() {
        let (mut app, _rx) = test_app();
        press(&mut app, KeyCode::Esc); // to results
        press(&mut app, KeyCode::Left); // to facets
        assert_eq!(app.focus, Focus::Facets);
        let (is_cat, name) = app.selected_facet().unwrap();
        assert!(!is_cat);
        press(&mut app, KeyCode::Enter);
        let expected = if name.contains(' ') {
            format!("tech:\"{name}\"")
        } else {
            format!("tech:{name}")
        };
        assert_eq!(app.query.value(), expected);
        assert_eq!(app.results.as_ref().unwrap().total, 1);
        // Selecting the same facet again removes it.
        let idx = app
            .results
            .as_ref()
            .unwrap()
            .tech_facets
            .iter()
            .position(|f| f.name == name)
            .unwrap();
        app.facet_index = idx;
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.query.value(), "");
        assert_eq!(app.results.as_ref().unwrap().total, 2);
        // Excluding a category.
        let cms = app.results.as_ref().unwrap().tech_facets.len()
            + app
                .results
                .as_ref()
                .unwrap()
                .category_facets
                .iter()
                .position(|f| f.name == "CMS")
                .unwrap();
        app.facet_index = cms;
        press(&mut app, KeyCode::Char('-'));
        assert_eq!(app.query.value(), "-cat:CMS");
        assert_eq!(hosts(&app), ["app.example"]);
    }

    #[test]
    fn technologies_tab_jumps_to_search() {
        let (mut app, _rx) = test_app();
        press(&mut app, KeyCode::F(2));
        assert_eq!(app.tab, Tab::Technologies);
        assert_eq!(app.techs.len(), 5);
        press(&mut app, KeyCode::Char('/'));
        type_str(&mut app, "google");
        assert_eq!(app.filtered_techs().len(), 1);
        press(&mut app, KeyCode::Enter); // leave filter
        press(&mut app, KeyCode::Enter); // search the technology
        assert_eq!(app.tab, Tab::Search);
        assert_eq!(app.query.value(), "tech:\"Google Analytics\"");
        assert_eq!(hosts(&app), ["blog.example"]);
    }

    #[tokio::test]
    async fn crawl_tab_validates_and_queues() {
        let (mut app, _rx) = test_app();
        // The query field has focus at start, so '3' would be typed: use F3.
        press(&mut app, KeyCode::F(3));
        assert_eq!(app.tab, Tab::Crawl);
        assert!(app.seeds_focused);
        type_str(&mut app, "ftp://nope");
        press(&mut app, KeyCode::Enter);
        assert!(app.flash.as_ref().unwrap().0.contains("not an http"));
        assert!(app.crawl.is_none());
        // Nothing queued: starting is refused with a hint.
        app.seeds.clear();
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('r'));
        assert!(app.flash.as_ref().unwrap().0.contains("Nothing queued"));
        // Crawl events end up in the log.
        app.on_message(Message::Crawl(CrawlEvent::Crawled {
            origin: "https://x.example".into(),
            pages: 2,
            technologies: vec!["WordPress 6.5".into()],
            discovered: 3,
        }));
        app.on_message(Message::Crawl(CrawlEvent::Failed {
            origin: "https://y.example".into(),
            error: "timed out".into(),
        }));
        assert_eq!(app.log.len(), 2);
        assert_eq!(app.log[0].text, "(2 pages) WordPress 6.5");
        assert_eq!(app.log[1].kind, LogKind::Failed);
    }
}

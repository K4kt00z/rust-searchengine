//! Drawing. Everything here is a pure function of [`App`] state.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, Wrap,
};

use crate::db::{Facet, SiteSummary, SiteTech};

use super::app::{App, Focus, LogKind, Tab};
use super::input::LineInput;

const ACCENT: Color = Color::Cyan;
const MUTED: Color = Color::DarkGray;
const PALETTE: [Color; 10] = [
    Color::Cyan,
    Color::Green,
    Color::Yellow,
    Color::Magenta,
    Color::Blue,
    Color::LightRed,
    Color::LightGreen,
    Color::LightBlue,
    Color::LightMagenta,
    Color::LightYellow,
];

/// A stable colour per category, so technologies are colour coded.
pub fn category_color(category: &str) -> Color {
    let mut h: u32 = 2166136261;
    for b in category.bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    PALETTE[h as usize % PALETTE.len()]
}

fn tech_color(t: &SiteTech) -> Color {
    category_color(t.categories.first().map(String::as_str).unwrap_or(""))
}

fn block(title: &str, focused: bool) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(if focused {
            BorderType::Thick
        } else {
            BorderType::Rounded
        })
        .border_style(Style::new().fg(if focused { ACCENT } else { MUTED }))
        .title(Span::styled(
            format!(" {title} "),
            if focused {
                Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            },
        ))
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(f.area());
    draw_header(f, header, app);
    match app.tab {
        Tab::Search => draw_search(f, body, app),
        Tab::Technologies => draw_technologies(f, body, app),
        Tab::Crawl => draw_crawl(f, body, app),
    }
    draw_footer(f, footer, app);
    if app.show_help {
        draw_help(f, f.area());
    }
}

fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let mut spans = vec![
        Span::styled(
            " techscan ",
            Style::new().fg(Color::Black).bg(ACCENT).bold(),
        ),
        Span::raw(" "),
    ];
    for (i, tab) in Tab::ALL.iter().enumerate() {
        let label = format!(" {} {} ", i + 1, tab.title());
        spans.push(if *tab == app.tab {
            Span::styled(
                label,
                Style::new()
                    .fg(ACCENT)
                    .add_modifier(Modifier::BOLD | Modifier::REVERSED),
            )
        } else {
            Span::styled(label, Style::new().fg(Color::Gray))
        });
        spans.push(Span::raw(" "));
    }
    f.render_widget(Line::from(spans), area);

    let mut right = Vec::new();
    if let Some(c) = &app.crawl {
        let s = c.crawler.summary();
        right.push(Span::styled(
            format!(
                "{} crawling · {} done · ",
                if c.stopping { "◌" } else { "●" },
                s.sites_crawled + s.sites_failed
            ),
            Style::new().fg(Color::Green),
        ));
    }
    if let Some(s) = &app.stats {
        right.push(Span::styled(
            format!(
                "{} sites · {} technologies seen ",
                s.sites, s.technologies_seen
            ),
            Style::new().fg(MUTED),
        ));
    }
    f.render_widget(Line::from(right).alignment(Alignment::Right), area);
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App) {
    if let Some((msg, _)) = &app.flash {
        f.render_widget(
            Line::from(Span::styled(
                format!(" {msg}"),
                Style::new().fg(Color::Yellow),
            )),
            area,
        );
        return;
    }
    let hints: &[(&str, &str)] = match (app.tab, app.focus) {
        (Tab::Search, Focus::Query) => &[
            ("Enter", "search"),
            ("Tab/Esc", "results"),
            ("F1-F3", "tabs"),
            ("Ctrl-C", "quit"),
        ],
        (Tab::Search, Focus::Results) => &[
            ("↑↓", "select"),
            ("Enter", "details"),
            ("←", "facets"),
            ("n/p", "page"),
            ("/", "edit query"),
            ("c", "clear"),
            ("1-3", "tabs"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (Tab::Search, Focus::Facets) => &[
            ("↑↓", "select"),
            ("Enter", "filter / unfilter"),
            ("-", "exclude"),
            ("→", "results"),
            ("/", "edit query"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (Tab::Search, Focus::Details) => &[
            ("↑↓", "scroll"),
            ("Esc", "back"),
            ("/", "edit query"),
            ("q", "quit"),
        ],
        (Tab::Technologies, _) if app.tech_filter_focused => {
            &[("Enter/Esc", "done"), ("Ctrl-C", "quit")]
        }
        (Tab::Technologies, _) => &[
            ("↑↓", "select"),
            ("Enter", "search sites using it"),
            ("/", "filter"),
            ("Esc", "clear filter"),
            ("1-3", "tabs"),
            ("q", "quit"),
        ],
        (Tab::Crawl, _) if app.seeds_focused => &[
            ("Enter", "queue & crawl"),
            ("Esc", "leave field"),
            ("F1-F3", "tabs"),
            ("Ctrl-C", "quit"),
        ],
        (Tab::Crawl, _) => &[
            ("/", "add sites"),
            ("r", "start/resume"),
            ("s", "stop"),
            ("C", "clear log"),
            ("1-3", "tabs"),
            ("q", "quit"),
        ],
    };
    let mut spans = vec![Span::raw(" ")];
    for (k, v) in hints {
        spans.push(Span::styled(*k, Style::new().fg(ACCENT).bold()));
        spans.push(Span::styled(format!(" {v}   "), Style::new().fg(MUTED)));
    }
    f.render_widget(Line::from(spans), area);
}

/// Draw a text field; places the terminal cursor when focused.
fn draw_input(
    f: &mut Frame,
    area: Rect,
    title: &str,
    input: &LineInput,
    focused: bool,
    placeholder: &str,
) {
    let b = block(title, focused);
    let inner = b.inner(area);
    f.render_widget(b, area);
    if input.is_empty() && !focused {
        f.render_widget(
            Paragraph::new(Span::styled(placeholder, Style::new().fg(MUTED).italic())),
            inner,
        );
        return;
    }
    let (visible, col) = input.view(inner.width.saturating_sub(1) as usize);
    f.render_widget(Paragraph::new(visible), inner);
    if focused {
        f.set_cursor_position(Position::new(inner.x + col as u16, inner.y));
    }
}

// ---------------------------------------------------------------------------
// Search tab
// ---------------------------------------------------------------------------

fn draw_search(f: &mut Frame, area: Rect, app: &mut App) {
    let [query_area, rest] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
    draw_input(
        f,
        query_area,
        "Search",
        &app.query,
        app.focus == Focus::Query,
        "tech:wordpress cat:analytics recipes   (press / to type, ? for help)",
    );

    let show_facets = rest.width >= 70;
    let (facets_area, main) = if show_facets {
        let [a, b] = Layout::horizontal([Constraint::Length(30), Constraint::Min(0)]).areas(rest);
        (Some(a), b)
    } else {
        (None, rest)
    };
    let [results_area, details_area] =
        Layout::vertical([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(main);

    if let Some(fa) = facets_area {
        draw_facets(f, fa, app);
    }
    draw_results(f, results_area, app);
    draw_details(f, details_area, app);
}

fn facet_items<'a>(facets: &'a [Facet], width: u16) -> Vec<ListItem<'a>> {
    facets
        .iter()
        .map(|fa| {
            let count = fa.count.to_string();
            let name_w = (width as usize).saturating_sub(count.len() + 4);
            let mut name: String = fa.name.chars().take(name_w).collect();
            let pad = name_w.saturating_sub(unicode_width::UnicodeWidthStr::width(name.as_str()));
            name.push_str(&" ".repeat(pad));
            ListItem::new(Line::from(vec![
                Span::raw(name),
                Span::styled(count, Style::new().fg(MUTED)),
            ]))
        })
        .collect()
}

fn draw_facets(f: &mut Frame, area: Rect, app: &App) {
    let focused = app.focus == Focus::Facets;
    let b = block("Facets", focused);
    let inner = b.inner(area);
    f.render_widget(b, area);
    let Some(r) = &app.results else { return };
    let n_tech = r.tech_facets.len();
    let n_cat = r.category_facets.len();
    // Split the space between the two lists in proportion to their length.
    let avail = inner.height.saturating_sub(2) as usize;
    let tech_h = if n_tech + n_cat == 0 {
        0
    } else {
        ((avail * n_tech).div_ceil(n_tech + n_cat))
            .min(n_tech)
            .max(avail.min(n_tech).min(3))
    };
    let [th, tl, ch, cl] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(tech_h as u16),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(inner);
    let header = |s: &'static str| {
        Line::from(Span::styled(
            s,
            Style::new().fg(MUTED).add_modifier(Modifier::BOLD),
        ))
    };
    let highlight = if focused {
        Style::new().fg(Color::Black).bg(ACCENT)
    } else {
        Style::new().add_modifier(Modifier::BOLD)
    };

    f.render_widget(header("TECHNOLOGIES"), th);
    let mut ts = ListState::default();
    ts.select((app.facet_index < n_tech).then_some(app.facet_index));
    f.render_stateful_widget(
        List::new(facet_items(&r.tech_facets, inner.width)).highlight_style(highlight),
        tl,
        &mut ts,
    );
    f.render_widget(header("CATEGORIES"), ch);
    let mut cs = ListState::default();
    cs.select(app.facet_index.checked_sub(n_tech));
    f.render_stateful_widget(
        List::new(facet_items(&r.category_facets, inner.width)).highlight_style(highlight),
        cl,
        &mut cs,
    );
}

fn tech_spans(techs: &[SiteTech]) -> Vec<Span<'_>> {
    let mut spans = Vec::new();
    for t in techs {
        spans.push(Span::styled(t.name.clone(), Style::new().fg(tech_color(t))));
        if !t.version.is_empty() {
            spans.push(Span::styled(
                format!(" {}", t.version),
                Style::new().fg(MUTED),
            ));
        }
        spans.push(Span::raw("  "));
    }
    spans
}

fn draw_results(f: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.focus == Focus::Results;
    let title = match &app.results {
        Some(r) => format!(
            "Results · {} site{} · page {}/{}",
            r.total,
            if r.total == 1 { "" } else { "s" },
            app.page,
            app.total_pages()
        ),
        None => "Results".into(),
    };
    let b = block(&title, focused);
    if let Some(err) = &app.search_error {
        f.render_widget(
            Paragraph::new(Span::styled(err.clone(), Style::new().fg(Color::Red))).block(b),
            area,
        );
        return;
    }
    let sites: &[SiteSummary] = app
        .results
        .as_ref()
        .map(|r| r.sites.as_slice())
        .unwrap_or(&[]);
    if sites.is_empty() {
        let indexed = app.stats.as_ref().map_or(0, |s| s.sites);
        let msg = if indexed == 0 {
            "The index is empty. Press 3 to open the Crawl tab and add some sites."
        } else {
            "No matching sites."
        };
        f.render_widget(
            Paragraph::new(Span::styled(msg, Style::new().fg(MUTED))).block(b),
            area,
        );
        return;
    }
    let items: Vec<ListItem> = sites
        .iter()
        .map(|s| {
            let title = if s.title.is_empty() {
                s.host.clone()
            } else {
                s.title.clone()
            };
            let mut second = vec![Span::styled(
                format!("{}  ", s.host),
                Style::new().fg(MUTED),
            )];
            if let Some(e) = &s.error {
                second.push(Span::styled(e.clone(), Style::new().fg(Color::Red)));
            }
            second.extend(tech_spans(&s.technologies));
            ListItem::new(Text::from(vec![
                Line::from(Span::raw(title).bold()),
                Line::from(second),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(b)
        .highlight_symbol(if focused { "▌ " } else { "│ " })
        .highlight_style(Style::new().add_modifier(Modifier::BOLD))
        .repeat_highlight_symbol(true);
    f.render_stateful_widget(list, area, &mut app.results_state);
}

fn ago(ts: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(ts);
    let s = (now - ts).max(0);
    match s {
        0..60 => format!("{s}s ago"),
        60..3600 => format!("{}m ago", s / 60),
        3600..86400 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86400),
    }
}

fn draw_details(f: &mut Frame, area: Rect, app: &App) {
    let focused = app.focus == Focus::Details;
    let b = block("Details", focused);
    let Some(s) = app.selected_site() else {
        f.render_widget(b, area);
        return;
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(
            s.final_url.clone().unwrap_or_else(|| s.origin.clone()),
            Style::new().fg(ACCENT).underlined(),
        ),
        Span::styled(
            format!(
                "   {} page(s) · HTTP {} · lang {} · crawled {}",
                s.pages_crawled,
                s.status
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "–".into()),
                if s.language.is_empty() {
                    "–"
                } else {
                    &s.language
                },
                ago(s.crawled_at)
            ),
            Style::new().fg(MUTED),
        ),
    ])];
    if !s.title.is_empty() {
        lines.push(Line::from(Span::raw(s.title.clone()).bold()));
    }
    if !s.description.is_empty() {
        lines.push(Line::from(Span::raw(s.description.clone())));
    }
    if let Some(e) = &s.error {
        lines.push(Line::from(Span::styled(
            format!("Error: {e}"),
            Style::new().fg(Color::Red),
        )));
    }
    lines.push(Line::raw(""));
    let name_w = s
        .technologies
        .iter()
        .map(|t| t.name.chars().count())
        .max()
        .unwrap_or(0)
        .min(28);
    let ver_w = s
        .technologies
        .iter()
        .map(|t| t.version.chars().count())
        .max()
        .unwrap_or(0)
        .min(14);
    for t in &s.technologies {
        let mut spans = vec![
            Span::styled(
                format!("{:<name_w$}  ", t.name),
                Style::new().fg(tech_color(t)).bold(),
            ),
            Span::styled(format!("{:<ver_w$}  ", t.version), Style::new()),
            Span::styled(t.categories.join(", "), Style::new().fg(Color::Gray)),
        ];
        if t.confidence < 100 {
            spans.push(Span::styled(
                format!("  {}%", t.confidence),
                Style::new().fg(Color::Yellow),
            ));
        }
        spans.push(Span::styled(
            format!("  {}", t.evidence),
            Style::new().fg(MUTED),
        ));
        lines.push(Line::from(spans));
    }
    f.render_widget(
        Paragraph::new(lines)
            .block(b)
            .wrap(Wrap { trim: false })
            .scroll((app.detail_scroll, 0)),
        area,
    );
}

// ---------------------------------------------------------------------------
// Technologies tab
// ---------------------------------------------------------------------------

fn draw_technologies(f: &mut Frame, area: Rect, app: &mut App) {
    let [filter_area, table_area] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
    draw_input(
        f,
        filter_area,
        "Filter",
        &app.tech_filter,
        app.tech_filter_focused,
        "press / to filter by name or category",
    );
    let techs = app.filtered_techs();
    let total: i64 = app.stats.as_ref().map_or(0, |s| s.sites).max(1);
    let rows: Vec<Row> = techs
        .iter()
        .map(|t| {
            let color = category_color(t.categories.first().map(String::as_str).unwrap_or(""));
            Row::new(vec![
                Cell::from(Line::from(t.sites.to_string()).alignment(Alignment::Right)),
                Cell::from(
                    Line::from(format!("{:.0}%", t.sites as f64 * 100.0 / total as f64))
                        .alignment(Alignment::Right),
                )
                .style(Style::new().fg(MUTED)),
                Cell::from(Span::styled(t.name.clone(), Style::new().fg(color))),
                Cell::from(Span::styled(
                    t.categories.join(", "),
                    Style::new().fg(Color::Gray),
                )),
            ])
        })
        .collect();
    let title = format!("Technologies · {} shown", techs.len());
    let focused = !app.tech_filter_focused;
    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Percentage(40),
            Constraint::Min(10),
        ],
    )
    .header(
        Row::new(vec!["Sites", "Share", "Technology", "Categories"])
            .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD)),
    )
    .column_spacing(2)
    .block(block(&title, focused))
    .row_highlight_style(if focused {
        Style::new().fg(Color::Black).bg(ACCENT)
    } else {
        Style::new().add_modifier(Modifier::BOLD)
    });
    f.render_stateful_widget(table, table_area, &mut app.techs_state);
}

// ---------------------------------------------------------------------------
// Crawl tab
// ---------------------------------------------------------------------------

fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

fn draw_crawl(f: &mut Frame, area: Rect, app: &App) {
    let [seeds_area, status_area, log_area] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(6),
        Constraint::Min(0),
    ])
    .areas(area);
    draw_input(
        f,
        seeds_area,
        "Sites to crawl",
        &app.seeds,
        app.seeds_focused,
        "press / and type URLs or domains, e.g. wordpress.org vuejs.org",
    );

    let label = |s: &str| Span::styled(format!("{s:<10}"), Style::new().fg(MUTED));
    let mut lines = Vec::new();
    match &app.crawl {
        Some(c) => {
            let (dot, text, color) = if c.stopping {
                ("◌", "stopping", Color::Yellow)
            } else {
                ("●", "running", Color::Green)
            };
            lines.push(Line::from(vec![
                label("Status"),
                Span::styled(format!("{dot} {text}"), Style::new().fg(color).bold()),
                Span::styled(
                    format!("  {}", fmt_duration(c.started.elapsed())),
                    Style::new().fg(MUTED),
                ),
            ]));
            let s = c.crawler.summary();
            lines.push(Line::from(vec![
                label("This run"),
                Span::raw(format!(
                    "{} crawled · {} failed · {} pages · {} new sites found",
                    s.sites_crawled, s.sites_failed, s.pages_fetched, s.sites_discovered
                )),
            ]));
        }
        None => {
            lines.push(Line::from(vec![
                label("Status"),
                Span::styled("○ idle", Style::new().fg(MUTED).bold()),
            ]));
            let last = match &app.last_summary {
                Some(s) => format!(
                    "{} crawled · {} failed · {} pages · {} new sites found",
                    s.sites_crawled, s.sites_failed, s.pages_fetched, s.sites_discovered
                ),
                None => "–".into(),
            };
            lines.push(Line::from(vec![label("Last run"), Span::raw(last)]));
        }
    }
    if let Some(s) = &app.stats {
        lines.push(Line::from(vec![
            label("Queue"),
            Span::raw(format!(
                "{} pending · {} done · {} sites indexed",
                s.frontier_pending, s.frontier_done, s.sites
            )),
        ]));
    }
    let c = &app.crawl_config;
    lines.push(Line::from(vec![
        label("Settings"),
        Span::styled(
            format!(
                "concurrency {} · max sites per run {} · depth {} · pages/site {} · {}",
                c.concurrency,
                c.max_sites
                    .map(|m| m.to_string())
                    .unwrap_or_else(|| "∞".into()),
                c.max_depth,
                c.pages_per_site,
                if c.respect_robots {
                    "robots.txt respected"
                } else {
                    "robots.txt ignored"
                }
            ),
            Style::new().fg(Color::Gray),
        ),
    ]));
    f.render_widget(
        Paragraph::new(lines).block(block("Crawler", false)),
        status_area,
    );

    let b = block("Log", !app.seeds_focused);
    let inner_h = b.inner(log_area).height as usize;
    let lines: Vec<Line> = app
        .log
        .iter()
        .skip(app.log.len().saturating_sub(inner_h))
        .map(|e| {
            let (mark, color) = match e.kind {
                LogKind::Crawled => ("✓", Color::Green),
                LogKind::Failed => ("✗", Color::Red),
                LogKind::Skipped => ("↷", Color::Yellow),
                LogKind::Info => ("•", ACCENT),
            };
            let mut spans = vec![
                Span::styled(format!("{} ", fmt_duration(e.at)), Style::new().fg(MUTED)),
                Span::styled(format!("{mark} "), Style::new().fg(color).bold()),
            ];
            if !e.origin.is_empty() {
                spans.push(Span::styled(format!("{} ", e.origin), Style::new().bold()));
            }
            spans.push(Span::styled(
                e.text.clone(),
                Style::new().fg(if e.kind == LogKind::Failed {
                    Color::Red
                } else {
                    Color::Gray
                }),
            ));
            Line::from(spans)
        })
        .collect();
    if lines.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled(
                "Crawled sites will appear here. The crawl keeps running while you search.",
                Style::new().fg(MUTED),
            ))
            .block(b),
            log_area,
        );
    } else {
        f.render_widget(Paragraph::new(lines).block(b), log_area);
    }
}

// ---------------------------------------------------------------------------
// Help
// ---------------------------------------------------------------------------

fn draw_help(f: &mut Frame, area: Rect) {
    let rows: &[(&str, &str)] = &[
        ("", "Anywhere"),
        ("1 2 3 / F1-F3", "Search · Technologies · Crawl tabs"),
        ("q / Ctrl-C", "quit (q only outside text fields)"),
        ("?", "this help"),
        ("", "Search"),
        ("/  i", "edit the query (search runs as you type)"),
        ("Enter / Esc / Tab", "leave the query field"),
        ("↑↓ j k, n p", "select result, next / previous page"),
        ("Enter / →", "focus the details of the selected site"),
        (
            "← / Tab",
            "facets: Enter adds or removes a filter, - excludes",
        ),
        ("c", "clear the query"),
        ("", "Query syntax"),
        (
            "tech:wordpress",
            "sites using WordPress (tech:\"google analytics\")",
        ),
        ("tech:react@18", "version prefix · -tech:jquery excludes"),
        ("cat:cms", "by category · site:example.com · lang:de"),
        (
            "recipes \"olive oil\"",
            "full text · -word excludes · blog* prefix",
        ),
        ("", "Crawl"),
        ("/ then Enter", "queue sites and start crawling"),
        ("r / s", "start or resume the queue / stop gracefully"),
    ];
    let w = 72.min(area.width.saturating_sub(4));
    let h = (rows.len() as u16 + 4).min(area.height.saturating_sub(2));
    let popup = Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    );
    let lines: Vec<Line> = rows
        .iter()
        .map(|(k, v)| {
            if k.is_empty() {
                Line::from(Span::styled(*v, Style::new().fg(ACCENT).bold()))
            } else {
                Line::from(vec![
                    Span::styled(format!("  {k:<22}"), Style::new().bold()),
                    Span::raw(*v),
                ])
            }
        })
        .collect();
    f.render_widget(Clear, popup);
    f.render_widget(
        Paragraph::new(lines)
            .block(block("Help · any key to close", true))
            .wrap(Wrap { trim: false }),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::app::tests::{press, test_app, type_str};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyCode;

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn renders_every_tab_and_help() {
        let (mut app, _rx) = test_app();
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("1 Search"), "{screen}");
        assert!(screen.contains("Results · 2 sites · page 1/1"), "{screen}");
        assert!(screen.contains("Cooking Blog"));
        assert!(screen.contains("WordPress 6.5"));
        assert!(screen.contains("TECHNOLOGIES"));
        assert!(screen.contains("2 sites · 5 technologies seen"));

        press(&mut app, KeyCode::Esc);
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Details"));
        assert!(screen.contains("crawled"));

        press(&mut app, KeyCode::Char('2'));
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Technologies · 5 shown"), "{screen}");
        assert!(screen.contains("Google Analytics"));

        press(&mut app, KeyCode::Char('3'));
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("○ idle"), "{screen}");
        assert!(screen.contains("Sites to crawl"));

        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('?'));
        let screen = render(&mut app, 120, 32);
        assert!(screen.contains("Query syntax"), "{screen}");
    }

    #[test]
    fn narrow_terminal_hides_facets_and_shows_errors() {
        let (mut app, _rx) = test_app();
        type_str(&mut app, "zzzz-no-match");
        press(&mut app, KeyCode::Enter);
        let screen = render(&mut app, 60, 20);
        assert!(!screen.contains("TECHNOLOGIES"));
        assert!(screen.contains("No matching sites."), "{screen}");
        // Tiny terminals must not panic.
        render(&mut app, 10, 4);
        press(&mut app, KeyCode::Char('?'));
        render(&mut app, 10, 4);
    }
}

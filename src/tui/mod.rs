//! Terminal user interface (`techscan --tui`): search the index, browse
//! technologies and run crawls, all from one screen.

mod app;
mod input;
mod ui;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use ratatui::crossterm::event::{self, Event};
use tokio::sync::mpsc;

use crate::crawler::CrawlConfig;
use crate::db::Db;
use crate::detector::Detector;

pub use app::{App, Message, Tab};

/// What the TUI should do when it opens.
#[derive(Default)]
pub struct Startup {
    /// Seeds to queue (from `techscan crawl <seeds> --tui`).
    pub seeds: Vec<url::Url>,
    /// Start crawling the queue right away.
    pub start_crawl: bool,
}

enum Input {
    Key(event::KeyEvent),
    Resize,
}

/// Run the TUI until the user quits.
pub async fn run(
    db: Db,
    detector: Arc<Detector>,
    crawl_config: CrawlConfig,
    startup: Startup,
) -> Result<()> {
    let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<Message>();
    let mut app = App::new(db, detector, crawl_config, msg_tx);
    if !startup.seeds.is_empty() {
        let n = app.queue_seeds(&startup.seeds)?;
        app.set_flash(format!("Queued {n} site(s)"));
    }
    if startup.start_crawl {
        app.switch_tab(Tab::Crawl);
        app.seeds_focused = false;
        app.start_crawl();
    }

    // Terminal input is read on its own thread: crossterm's reader blocks.
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Input>();
    std::thread::spawn(move || {
        loop {
            let ev = match event::read() {
                Ok(Event::Key(k)) => Input::Key(k),
                Ok(Event::Resize(..)) => Input::Resize,
                Ok(_) => continue,
                Err(_) => break,
            };
            if input_tx.send(ev).is_err() {
                break;
            }
        }
    });

    let mut terminal = ratatui::init();
    let result = async {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            terminal.draw(|f| ui::draw(f, &mut app))?;
            tokio::select! {
                Some(input) = input_rx.recv() => {
                    if let Input::Key(k) = input {
                        app.on_key(k);
                    }
                    // Handle a burst of keys (e.g. a paste) before redrawing.
                    while let Ok(Input::Key(k)) = input_rx.try_recv() {
                        app.on_key(k);
                    }
                }
                Some(msg) = msg_rx.recv() => {
                    app.on_message(msg);
                    while let Ok(msg) = msg_rx.try_recv() {
                        app.on_message(msg);
                    }
                }
                _ = tick.tick() => app.on_tick(),
            }
            if app.should_quit {
                break;
            }
        }
        anyhow::Ok(())
    }
    .await;
    ratatui::restore();
    if let Some(c) = &app.crawl {
        // Interrupted sites go back to the queue on the next run.
        c.shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        eprintln!("Crawl stopped. Resume it with `techscan crawl` or from the Crawl tab.");
    }
    result
}

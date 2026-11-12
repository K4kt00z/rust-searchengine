//! techscan – a web crawler and search engine that indexes which
//! technologies (CMS, JavaScript frameworks, web servers, analytics, CDNs, …)
//! websites are built with.

pub mod crawler;
pub mod db;
pub mod detector;
pub mod fingerprints;
pub mod page;
pub mod search;
pub mod tui;
pub mod wappalyzer;
pub mod web;

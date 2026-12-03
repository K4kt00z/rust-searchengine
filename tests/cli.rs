//! The command-line binary itself.

use std::process::Command;

/// `search` and `stats` only read the index, so they must not load (or even
/// look for) the technology rules, which take a while to compile.
#[test]
fn search_and_stats_do_not_load_rules() {
    let dir = std::env::temp_dir().join(format!("techscan-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("index.db");
    for args in [&["search", "anything"][..], &["stats"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_techscan"))
            .args(args)
            .arg("--db")
            .arg(&db)
            .args(["--rules", "/nonexistent/rules.json"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

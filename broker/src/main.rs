//! `sbbroker.exe` — the CLI wrapper. Parsing and the session itself live in the
//! `sbbroker` library, so the flags and a library caller cannot drift apart.
//!
//! Usage: sbbroker [--policy FILE] [--keep] [--nojob]
//!     [--hit-log PATH] [--dll PATH] [--cwd DIR] [--probe] [--plain]
//!     [--backend broker|psec] [--net]
//!     [--] APP [ARG…]

fn main() {
    // Before any window exists: awareness cannot be raised retroactively.
    sbbroker::gui::become_dpi_aware();

    let cfg = sbbroker::Config::from_env();
    if std::env::var("SBX_WINTEST").is_ok() { sbbroker::wintest(); return; }
    let outcome = cfg.and_then(sbbroker::run);
    match outcome {
        Ok(code) => std::process::exit(code),
        // The error-path purge already ran inside `run`; only the report is left.
        Err(e) => {
            eprintln!("sbbroker: {e}");
            std::process::exit(1);
        }
    }
}

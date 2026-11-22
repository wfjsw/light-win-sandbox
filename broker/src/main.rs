//! `sbbroker.exe` — the CLI wrapper. Parsing and the session itself live in the
//! `sbbroker` library, so the flags and a library caller cannot drift apart.
//!
//! Usage: sbbroker [--policy FILE] [--keep] [--nojob]
//!     [--hit-log PATH] [--dll PATH] [--cwd DIR] [--probe] [--plain]
//!     [--] APP [ARG…]

fn main() {
    let outcome = sbbroker::Config::from_env().and_then(sbbroker::run);
    match outcome {
        Ok(code) => std::process::exit(code),
        // The error-path purge already ran inside `run`; only the report is left.
        Err(e) => {
            eprintln!("sbbroker: {e}");
            std::process::exit(1);
        }
    }
}

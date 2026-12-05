//! API probe: start / wait / close through the Rust API.
//!
//! `cargo build --release --example apitest`
//! `apitest <netmain.exe> <probe dir> <elevated 0|1>`
//!
//! Legs: an allowed IPv4 connect exits 0, a denied one does not, and (elevated
//! only) a WFP start without a system token fails closed.
use std::time::Duration;

use std::ffi::c_void;

use sbbroker::{start, Config, NetMode};

#[link(name = "kernel32")]
extern "system" {
    fn CloseHandle(h: *mut c_void) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn WaitForSingleObject(h: *mut c_void, ms: u32) -> u32;
}

const SYNCHRONIZE: u32 = 0x0010_0000;

fn write_policy(dir: &str, mode: u8) -> std::path::PathBuf {
    let path = std::path::Path::new(dir).join(format!("policy-{mode}.txt"));
    let mut text = String::from("net default deny\n");
    if mode == 0 {
        text.push_str("net 1.1.1.1:443 allow\n");
    }
    text.push_str(&format!("file {dir}\\* allow\n"));
    std::fs::write(&path, text).expect("policy write");
    path
}

fn config(app: &str, dir: &str, mode: u8) -> Config {
    let mut config = Config::default();
    config.app = app.to_string();
    config.app_args = vec!["conn".into(), "1.1.1.1".into(), "443".into()];
    config.policy = Some(write_policy(dir, mode));
    config.level = sbbroker::token::Level::Limited;
    config.net = if mode == 2 { NetMode::Wfp } else { NetMode::Api };
    config
}

fn leg(app: &str, dir: &str, mode: u8) -> bool {
    let mut session = match start(config(app, dir, mode)) {
        Ok(s) => s,
        Err(e) => {
            println!("RESULT FAIL leg={mode} start={e}");
            return false;
        }
    };
    match session.wait(Some(Duration::from_secs(30))) {
        Ok(Some(code)) => {
            let good = (mode == 0 && code == 0) || (mode == 1 && code != 0);
            println!("RESULT {} leg={mode} code={code}", if good { "PASS" } else { "FAIL" });
            good
        }
        Ok(None) => {
            println!("RESULT FAIL leg={mode} timeout");
            false
        }
        Err(e) => {
            println!("RESULT FAIL leg={mode} wait={e}");
            false
        }
    }
}

fn drop_leg(dir: &str) -> bool {
    let mut config = Config::default();
    config.app = r"C:\Windows\System32\cmd.exe".into();
    config.app_args = vec!["/c".into(), "timeout".into(), "/t".into(), "60".into()];
    config.policy = Some(write_policy(dir, 0));
    config.level = sbbroker::token::Level::Limited;
    let session = match start(config) {
        Ok(s) => s,
        Err(e) => {
            println!("RESULT FAIL leg=drop start={e}");
            return false;
        }
    };
    let pid = session.pid();
    let stage = session.staged_dir().to_path_buf();
    let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
    drop(session);
    if handle.is_null() {
        println!("RESULT FAIL leg=drop open pid={pid}");
        return false;
    }
    let waited = unsafe { WaitForSingleObject(handle, 10_000) };
    unsafe { CloseHandle(handle) };
    let stage_gone = !stage.exists();
    let good = waited == 0 && stage_gone;
    println!("RESULT {} leg=drop wait={waited} stage_gone={stage_gone}", if good { "PASS" } else { "FAIL" });
    good
}

fn fail_closed(app: &str, dir: &str) -> bool {
    std::env::set_var("SBX_NO_SYSTEM", "1");
    let outcome = start(config(app, dir, 2));
    match outcome {
        Ok(_) => {
            println!("RESULT FAIL leg=failclosed start succeeded");
            false
        }
        Err(e) => {
            println!("RESULT PASS leg=failclosed err={e}");
            true
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        println!("usage: apitest <netmain> <dir> <elevated 0|1>");
        std::process::exit(2);
    }
    let (app, dir) = (args[1].as_str(), args[2].as_str());
    let mut ok = leg(app, dir, 0);
    ok &= leg(app, dir, 1);
    ok &= drop_leg(dir);
    if args[3] == "1" {
        ok &= fail_closed(app, dir);
    }
    println!("RESULT {}", if ok { "PASS" } else { "FAIL" });
    std::process::exit(if ok { 0 } else { 1 });
}

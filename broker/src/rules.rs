//! Policy rule file. First match wins, patterns are anchored and `*` matches any
//! run of characters, comparison is case-insensitive against the *normalized*
//! path (`paths::normalize`), so a rule sees `C:\Windows\...` and never `\??\`.
//!
//! Three outcomes, and the third one is the interesting one:
//! * `allow` — the broker opens the object with its own (full) token and hands
//!   the worker a duplicate. This is how a sandboxed process gets anything the
//!   lowbox token alone could not.
//! * `deny`  — `STATUS_ACCESS_DENIED`, no handle, regardless of the token.
//! * `pass`  — the hook calls the real API and the lowbox token decides. Nothing
//!   is widened, which is why it is the default: a missing rule degrades to
//!   "as without the broker", never to "more access".

use std::fmt;
use std::path::Path;

pub const OPEN_FILE: u32 = protocol::OPEN_FILE;
pub const OPEN_KEY: u32 = protocol::OPEN_KEY;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Action {
    Allow,
    Deny,
    Pass,
}

impl Action {
    pub fn wire(self) -> u32 {
        match self {
            Action::Allow => protocol::ACT_ALLOW,
            Action::Deny => protocol::ACT_DENY,
            Action::Pass => protocol::ACT_PASS,
        }
    }
    fn parse(s: &str) -> Option<Action> {
        match s.to_ascii_lowercase().as_str() {
            "allow" => Some(Action::Allow),
            "deny" => Some(Action::Deny),
            "pass" => Some(Action::Pass),
            _ => None,
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Action::Allow => "ALLOW",
            Action::Deny => "DENY",
            Action::Pass => "PASS",
        })
    }
}

pub struct Rule {
    kind: u32,
    pattern: String,
    action: Action,
}

pub struct Rules {
    pub default: Action,
    /// Network default when no `net` rule matches. No token can widen a socket,
    /// so this is fail-closed.
    pub default_net: Action,
    pub max_workers: usize,
    rules: Vec<Rule>,
    pub origin: String,
}

/// Splits a `net` pattern into (host, port). IPv6 is bracketed (`[::1]:443`);
/// a bare literal is accepted too, and a colon that is part of the address is
/// not read as a port delimiter.
fn split_net(pattern: &str) -> (&str, Option<u16>) {
    let p = pattern.trim();
    if let Some(rest) = p.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            return (host, tail.strip_prefix(':').and_then(|v| v.parse().ok()));
        }
    }
    match p.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => match port.parse() {
            Ok(port) => (host, Some(port)),
            Err(_) => (p, None),
        },
        _ => (p, None),
    }
}

/// `*` wildcard match, anchored at both ends. Patterns are stored upper-case
/// already; the caller upper-cases the subject.
fn glob(pattern: &str, subject: &str) -> bool {
    // A subtree rule also covers its own root: `C:\A\*` matches `C:\A`, otherwise
    // a caller could not even open the directory it is allowed to use.
    if let Some(stem) = pattern.strip_suffix(r"\*") {
        if stem == subject {
            return true;
        }
    }
    let p = pattern.as_bytes();
    let s = subject.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = si;
            pi += 1;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

impl Rules {
    /// Ship a usable file when none exists, so the format is documented by the
    /// artifact itself instead of only by this comment.
    pub fn bootstrap(path: &Path) -> Result<(), String> {
        if path.exists() {
            return Ok(());
        }
        let text = "\
# sandbox-broker policy: first match wins, '*' matches any run of characters,
# patterns are matched case-insensitively against the normalized NT path.
#   allow = broker opens with its own token and duplicates the handle in
#   deny  = STATUS_ACCESS_DENIED
#   pass  = real API under the lowbox token (never widens)
max_workers 8
default pass

file  C:\\Windows\\*            allow
file  C:\\Program Files\\*      allow
file  C:\\Program Files (x86)\\* allow
file  \\??\\pipe\\*             pass
reg   \\REGISTRY\\MACHINE\\*      allow
reg   \\REGISTRY\\USER\\*         allow
";
        std::fs::write(path, text).map_err(|e| format!("write {path:?}: {e}"))
    }

    pub fn load(path: &Path) -> Result<Rules, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {path:?}: {e}"))?;
        let mut rules = Rules {
            default: Action::Pass,
            default_net: Action::Deny,
            max_workers: 8,
            rules: Vec::new(),
            origin: path.to_string_lossy().into_owned(),
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut it = line.split_whitespace();
            let head = it.next().unwrap_or("");
            if head.eq_ignore_ascii_case("default") {
                rules.default = Action::parse(it.next().unwrap_or(""))
                    .ok_or_else(|| format!("{path:?}:{}: bad default", n + 1))?;
                continue;
            }
            if head.eq_ignore_ascii_case("net") {
                let what = it.next().unwrap_or("");
                if what.eq_ignore_ascii_case("default") {
                    rules.default_net = Action::parse(it.next().unwrap_or(""))
                        .ok_or_else(|| format!("{path:?}:{}: bad net default", n + 1))?;
                    continue;
                }
                let action = Action::parse(it.next().unwrap_or(""))
                    .ok_or_else(|| format!("{path:?}:{}: bad net action", n + 1))?;
                let (host, _) = split_net(what);
                let kind = if host.parse::<std::net::IpAddr>().is_ok() {
                    protocol::OPEN_NET_ADDR
                } else {
                    protocol::OPEN_NET_NAME
                };
                rules.rules.push(Rule {
                    kind,
                    pattern: what.to_ascii_uppercase(),
                    action,
                });
                continue;
            }
            if head.eq_ignore_ascii_case("max_workers") {
                rules.max_workers = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| format!("{path:?}:{}: bad max_workers", n + 1))?;
                continue;
            }
            let kind = match head.to_ascii_lowercase().as_str() {
                "file" => OPEN_FILE,
                "reg" => OPEN_KEY,
                "dir" => protocol::OPEN_DIR,
                "event" => protocol::OPEN_EVENT,
                "mutant" => protocol::OPEN_MUTANT,
                "sema" => protocol::OPEN_SEMA,
                "section" => protocol::OPEN_SECTION,
                "keyed" => protocol::OPEN_KEYED,
                other => return Err(format!("{path:?}:{}: unknown kind {other:?}", n + 1)),
            };
            // The action is the *last* token, everything between is the pattern:
            // `C:\Program Files\*` contains a space and must stay one pattern.
            let rest = line[head.len()..].trim();
            let (patt, action) = rest
                .rsplit_once(char::is_whitespace)
                .ok_or_else(|| format!("{path:?}:{}: missing action", n + 1))?;
            let pattern = patt.trim();
            if pattern.is_empty() {
                return Err(format!("{path:?}:{}: missing pattern", n + 1));
            }
            let action = Action::parse(action.trim())
                .ok_or_else(|| format!("{path:?}:{}: bad action {action:?}", n + 1))?;
            rules.rules.push(Rule {
                kind,
                pattern: pattern.to_ascii_uppercase(),
                action,
            });
        }
        Ok(rules)
    }

    /// `path` must already be normalized and upper-cased by the caller; the raw
    /// form is used when normalization failed, which only ever hits `pass`
    /// patterns written against the NT prefix.
    pub fn decide(&self, kind: u32, path: &str) -> Action {
        for rule in &self.rules {
            if rule.kind == kind && glob(&rule.pattern, path) {
                return rule.action;
            }
        }
        // Traversal: a rule about `C:\A\B\C` has to let the caller *reach* that
        // path, which means opening `C:\A` and `C:\A\B` first. Without this every
        // deep allow is unreachable, because the lowbox token cannot open the
        // ancestors either.
        if self.reaches_allow(kind, path) {
            return Action::Allow;
        }
        // Directory objects are namespaces, not data, and the named kernel
        // objects (events, mutants, semaphores, sections) are commonly shared:
        // with no rule naming one the open passes. A policy only writes such a
        // line to restrict one.
        if kind == protocol::OPEN_DIR || kind >= protocol::OPEN_EVENT {
            return Action::Pass;
        }
        self.default
    }

    /// Network verdict, first match wins. A rule without a port answers for
    /// every port. The second element is the rule's port (0 = any), returned
    /// so the hook can cache name answers with the port that was validated.
    pub fn decide_net(&self, kind: u32, value: &str, port: u16) -> (Action, u16) {
        let subject = value.trim().to_ascii_uppercase();
        for rule in &self.rules {
            if rule.kind != kind {
                continue;
            }
            let (pattern, rule_port) = split_net(&rule.pattern);
            if rule_port.is_some_and(|p| p != port) {
                continue;
            }
            if glob(pattern, &subject) {
                return (rule.action, rule_port.unwrap_or(0));
            }
        }
        (self.default_net, 0)
    }

    /// Address rules as `(host, port, action)`, for the WFP translation. Only
    /// literal addresses can be enforced in the kernel; name rules stay a hook
    /// concern.
    pub fn net_addr_rules(&self) -> Vec<(String, Option<u16>, Action)> {
        self.rules
            .iter()
            .filter(|rule| rule.kind == protocol::OPEN_NET_ADDR)
            .map(|rule| {
                let (host, port) = split_net(&rule.pattern);
                (host.to_string(), port, rule.action)
            })
            .collect()
    }

    /// True when some `allow` rule for this kind names a descendant of `path`.
    fn reaches_allow(&self, kind: u32, path: &str) -> bool {
        let path = path.trim_end_matches('\\');
        let here = format!("{path}\\");
        self.rules.iter().any(|rule| {
            if rule.kind != kind || !matches!(rule.action, Action::Allow) {
                return false;
            }
            // Only the literal head of the pattern can be compared; anything from
            // the first `*` on is unknown.
            let stem = rule.pattern.split('*').next().unwrap_or("");
            stem.len() > here.len() && stem.starts_with(&here)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(text: &str) -> Rules {
        // One directory per call: the tests run in parallel in one process, so a
        // pid-keyed path has both of them overwriting one file.
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("sbxrules-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("policy.txt");
        std::fs::write(&p, text).unwrap();
        Rules::load(&p).unwrap()
    }

    #[test]
    fn first_match_wins_and_star_is_anchored() {
        let rules = r("file C:\\Windows\\* deny\nfile C:\\Windows\\Temp\\* allow\n");
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\WINDOWS\\TEMP\\A"), Action::Deny));
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\WINDOWS2\\A"), Action::Pass));
    }

    #[test]
    fn default_is_used_when_nothing_matches() {
        let rules = r("default deny\nfile C:\\A allow\n");
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\B"), Action::Deny));
        assert!(matches!(rules.decide(OPEN_KEY, "C:\\A"), Action::Deny));

    /// The named object kinds pass unless a rule names them: a `default deny`
    /// policy must not starve the loader's own events.
    #[test]
    fn object_kinds_pass_by_default_and_their_rules_apply() {
        let rules = r("event *sbx-* deny\n");
        assert!(matches!(
            rules.decide(protocol::OPEN_EVENT, r"\Sessions\1\BaseNamedObjects\sbx-1"),
            Action::Deny
        ));
        assert!(matches!(
            rules.decide(protocol::OPEN_EVENT, r"\Sessions\1\BaseNamedObjects\other"),
            Action::Pass
        ));
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\x"), Action::Pass));

        let rules = r("mutant X deny\nsema Y allow\nsection Z allow\ndefault deny\n");
        assert!(matches!(rules.decide(protocol::OPEN_MUTANT, "X"), Action::Deny));
        assert!(matches!(rules.decide(protocol::OPEN_SEMA, "Y"), Action::Allow));
        assert!(matches!(rules.decide(protocol::OPEN_SECTION, "Z"), Action::Allow));
        assert!(matches!(rules.decide(protocol::OPEN_SECTION, "W"), Action::Pass));
        assert!(matches!(rules.decide(protocol::OPEN_KEYED, "K"), Action::Pass));
    }
    }

    #[test]
    fn kinds_do_not_bleed() {
        let rules = r("file * allow\n");
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\A"), Action::Allow));
        assert!(matches!(rules.decide(OPEN_KEY, "C:\\A"), Action::Pass));
    }

    #[test]
    fn ancestors_of_an_allow_are_allowed() {
        let rules = r(r"default deny
file C:\A\B deny
file C:\A\B\C\* allow
");
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\A\\B\\C"), Action::Allow), "the stem is not a violation");
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\A"), Action::Allow));
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\A\\B"), Action::Deny), "an exact rule still wins");
        assert!(matches!(rules.decide(OPEN_FILE, "C:\\X"), Action::Deny));
    }

    #[test]
    fn glob_edge_cases() {
        assert!(glob("C:\\A\\*", "C:\\A\\B"));
        assert!(glob("C:\\A\\*", "C:\\A"), "a subtree rule covers its root");
        assert!(!glob("C:\\A\\*", "C:\\AB"));
        assert!(glob("*HOSTS", "C:\\X\\HOSTS"));
        assert!(glob("*", ""));
        assert!(!glob("A*B", "AB C"));
    }
}

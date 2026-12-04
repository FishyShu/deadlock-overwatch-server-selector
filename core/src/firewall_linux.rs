//! Linux firewall: one nftables table `ip svtoggle`, rebuilt whole from a root-owned state file.
//! The GUI/CLI never run as root: changes go through `pkexec svtoggle-nft` (its polkit action lets the
//! active desktop user run it without a password). Reads use the world-readable state file, no root.
//! nftables can't match an exe, so a block is system-wide but UDP only: game traffic is UDP, while
//! websites in the same cloud ranges keep working over TCP.
use crate::cidr::Cidr;
use std::collections::BTreeMap;
use std::process::Command;

pub const GROUP: &str = "svtoggle";
pub const HELPER: &str = "/usr/local/bin/svtoggle-nft";
pub const STATE: &str = "/var/lib/svtoggle/rules.json";

pub fn rule_name(game: &str, region: &str) -> String {
    format!("svtoggle {game} {region}")
}

#[derive(Debug)]
pub struct FwError(pub String);

impl std::fmt::Display for FwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

type Result<T> = std::result::Result<T, FwError>;

/// rule name -> (enabled, cidrs)
pub type State = BTreeMap<String, (bool, Vec<String>)>;

/// For the GUI's status reads: anything unreadable shows as "no rules".
pub fn load_state() -> State {
    read_state().unwrap_or_default()
}

/// For the root helper: a missing file is a first run, but a broken one is an error, so `restore`
/// can never turn a corrupt file into "no rules" and wipe the live table.
pub fn read_state() -> std::result::Result<State, String> {
    match std::fs::read_to_string(STATE) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| format!("{STATE} is corrupt ({e}), not touching the firewall")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::new()),
        Err(e) => Err(format!("{STATE}: {e}")),
    }
}

/// Most CIDRs one rule may hold. The biggest real region is a few hundred.
pub const MAX_CIDRS: usize = 4096;
/// Whole-state limits: a few dozen regions exist, so these only stop abuse (a store that grows
/// forever, or many /8s that add up to "block the internet").
pub const MAX_RULES: usize = 128;
pub const MAX_ADDRS: u64 = 1 << 28; // 1/16 of IPv4; every real region together is far below this

/// Limits over all rules at once. `rules` = (name, enabled, cidrs).
pub fn check_state<'a>(rules: impl Iterator<Item = (&'a str, bool, Vec<Cidr>)>) -> std::result::Result<(), String> {
    let (mut n, mut addrs) = (0usize, 0u64);
    for (name, enabled, cidrs) in rules {
        n += 1;
        if enabled {
            check_rule(name, &cidrs)?;
            addrs += cidrs.iter().map(|c| 1u64 << (32 - c.len)).sum::<u64>();
        }
    }
    if n > MAX_RULES {
        return Err(format!("{n} rules stored, max {MAX_RULES}"));
    }
    if addrs > MAX_ADDRS {
        return Err(format!("enabled blocks cover {addrs} addresses, max {MAX_ADDRS}"));
    }
    Ok(())
}

/// What the root helper accepts for one rule. Anyone in the desktop session can call it without a
/// password, so it refuses whatever svtoggle itself would never send: foreign names, huge ranges.
pub fn check_rule(name: &str, cidrs: &[Cidr]) -> std::result::Result<(), String> {
    if !valid_name(name) || !name.starts_with("svtoggle ") {
        return Err(format!("bad rule name {name:?}"));
    }
    if cidrs.is_empty() || cidrs.len() > MAX_CIDRS {
        return Err(format!("{} CIDRs, want 1..={MAX_CIDRS}", cidrs.len()));
    }
    // a /7 or wider is a chunk of the internet, not a game region (also stops 0.0.0.0/0)
    match cidrs.iter().find(|c| c.len < 8) {
        Some(c) => Err(format!("{c} is too broad (shorter than /8)")),
        None => Ok(()),
    }
}

pub struct Fw;

impl Fw {
    pub fn open() -> Result<Fw> {
        Ok(Fw)
    }

    fn helper(args: &[&str]) -> Result<()> {
        let out = Command::new("pkexec").arg(HELPER).args(args).output().map_err(|e| FwError(format!("pkexec: {e}")))?;
        if out.status.success() {
            return Ok(());
        }
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(FwError(match out.status.code() {
            // pkexec's own failures: 126 = auth dismissed, 127 = not authorized / helper missing
            Some(126 | 127) => format!("access denied: is svtoggle installed (scripts/install-linux.sh)? {msg}"),
            _ => msg,
        }))
    }

    /// `_program` is ignored: nftables can't scope to an exe (see module docs).
    pub fn block(&self, name: &str, cidrs: &[Cidr], _program: &str) -> Result<()> {
        let list: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
        let mut args = vec!["block", name];
        args.extend(list.iter().map(String::as_str));
        Self::helper(&args)
    }

    pub fn allow_group(&self) -> Result<()> {
        Self::helper(&["allow-all"])
    }

    /// Disable, never delete. Ok(false) = no such rule (e.g. the Windows-only legacy rule).
    pub fn allow(&self, name: &str) -> Result<bool> {
        match load_state().get(name) {
            None => Ok(false),
            Some((false, _)) => Ok(true), // already off: skip the root round trip
            Some(_) => Self::helper(&["allow", name]).map(|_| true),
        }
    }

    /// (enabled, remote address string)
    pub fn status(&self, name: &str) -> Option<(bool, String)> {
        load_state().get(name).map(|(en, c)| (*en, c.join(",")))
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        Self::helper(&["remove", name])
    }
}

/// Rule names end up in an nft comment: allow only characters that can't break out of the quotes.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || " -_.()".contains(c))
}

/// nft script that replaces the whole svtoggle table with the enabled rules. Touches nothing else
/// (ufw and other tables stay as they are).
pub fn script(st: &State) -> String {
    // create-then-delete so the delete can't fail on a fresh boot when the table doesn't exist yet
    let mut s = String::from("table ip svtoggle {}\ndelete table ip svtoggle\ntable ip svtoggle {\n");
    let on: Vec<_> = st.iter().filter(|(_, (en, c))| *en && !c.is_empty()).collect();
    for (i, (_, (_, c))) in on.iter().enumerate() {
        // auto-merge: Overwatch lists can contain overlapping prefixes, a plain interval set rejects those
        s += &format!("  set r{i} {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {} }} }}\n", c.join(", "));
    }
    s += "  chain out {\n    type filter hook output priority filter; policy accept;\n";
    for (i, (name, _)) in on.iter().enumerate() {
        s += &format!("    meta l4proto udp ip daddr @r{i} counter drop comment \"{name}\"\n");
    }
    s + "  }\n}\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_only_has_enabled_rules() {
        let mut st = State::new();
        st.insert("svtoggle overwatch eu".into(), (true, vec!["1.2.3.0/24".into(), "5.6.7.8/32".into()]));
        st.insert("svtoggle overwatch me".into(), (false, vec!["9.9.9.0/24".into()]));
        let s = script(&st);
        assert!(s.contains("elements = { 1.2.3.0/24, 5.6.7.8/32 }"));
        assert!(s.contains("udp ip daddr @r0 counter drop comment \"svtoggle overwatch eu\""));
        assert!(!s.contains("9.9.9.0") && !s.contains("@r1"));
    }

    #[test]
    fn helper_refuses_what_svtoggle_never_sends() {
        let c = |s: &str| Cidr::parse(s).unwrap();
        assert!(check_rule("svtoggle overwatch eu", &[c("1.2.3.0/24"), c("10.0.0.0/8")]).is_ok());
        assert!(check_rule("svtoggle x", &[c("0.0.0.0/0")]).is_err());
        assert!(check_rule("svtoggle x", &[c("1.2.3.0/24"), c("2.0.0.0/7")]).is_err());
        assert!(check_rule("evil", &[c("1.2.3.0/24")]).is_err()); // not our namespace
        assert!(check_rule("svtoggle x", &[]).is_err());
        assert!(check_rule("svtoggle x", &vec![c("1.2.3.4"); MAX_CIDRS + 1]).is_err());
    }

    #[test]
    fn state_limits_add_up() {
        let c = |s: &str| Cidr::parse(s).unwrap();
        let eight = |i: u8| c(&format!("{i}.0.0.0/8"));
        // 16 /8s = exactly the cap, one more is over: "block the internet" in /8 pieces fails
        let ok: Vec<_> = (1..=16).map(eight).collect();
        assert!(check_state([("svtoggle a", true, ok.clone())].into_iter()).is_ok());
        let over: Vec<_> = (1..=17).map(eight).collect();
        assert!(check_state([("svtoggle a", true, over.clone())].into_iter()).is_err());
        // disabled rules don't count and aren't re-checked, so allow/remove can clean up old junk
        assert!(check_state([("junk", false, vec![c("0.0.0.0/0")])].into_iter()).is_ok());
        let many = (0..=MAX_RULES).map(|_| ("svtoggle x", false, vec![]));
        assert!(check_state(many).is_err());
    }

    #[test]
    fn names_cannot_inject() {
        assert!(valid_name("svtoggle deadlock fra (Frankfurt)"));
        assert!(!valid_name("x\" ; flush ruleset"));
        assert!(!valid_name("a\nb"));
        assert!(!valid_name(""));
    }
}

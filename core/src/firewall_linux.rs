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

pub fn load_state() -> State {
    std::fs::read_to_string(STATE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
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
    fn names_cannot_inject() {
        assert!(valid_name("svtoggle deadlock fra (Frankfurt)"));
        assert!(!valid_name("x\" ; flush ruleset"));
        assert!(!valid_name("a\nb"));
        assert!(!valid_name(""));
    }
}

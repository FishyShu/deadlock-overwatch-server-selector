//! Linux root helper, run through pkexec. A trust boundary: it takes only a checked rule name and
//! CIDRs that parse, never raw nft text, and it alone writes the state file.
//! usage: svtoggle-nft block <name> <cidr>... | allow <name> | allow-all | remove <name> | restore

#[cfg(windows)]
fn main() {
    eprintln!("svtoggle-nft is the Linux firewall helper; Windows uses the firewall API directly");
    std::process::exit(1);
}

#[cfg(not(windows))]
fn main() {
    if let Err(e) = run() {
        eprintln!("svtoggle-nft: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn run() -> Result<(), String> {
    use svtoggle_core::cidr::Cidr;
    use svtoggle_core::firewall::{STATE, load_state, valid_name};

    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let name = |n: &str| if valid_name(n) { Ok(n.to_string()) } else { Err(format!("bad rule name {n:?}")) };
    let mut st = load_state();
    match a.as_slice() {
        ["restore"] => {}
        ["allow-all"] => st.values_mut().for_each(|v| v.0 = false),
        ["allow", n] => {
            if let Some(v) = st.get_mut(&name(n)?) {
                v.0 = false;
            }
        }
        ["remove", n] => {
            st.remove(&name(n)?);
        }
        ["block", n, cidrs @ ..] if !cidrs.is_empty() => {
            let list = cidrs.iter().map(|c| Cidr::parse(c).map(|c| c.to_string())).collect::<Result<Vec<_>, _>>()?;
            st.insert(name(n)?, (true, list));
        }
        _ => return Err("usage: block <name> <cidr>... | allow <name> | allow-all | remove <name> | restore".into()),
    }
    apply(&svtoggle_core::firewall::script(&st))?; // nft first: on failure the state file keeps the old truth
    save(STATE, &serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?)
}

#[cfg(not(windows))]
fn apply(script: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut c = Command::new("/usr/bin/nft").args(["-f", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn()
        .map_err(|e| format!("nft: {e}"))?;
    c.stdin.take().unwrap().write_all(script.as_bytes()).map_err(|e| e.to_string())?;
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(format!("nft: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

#[cfg(not(windows))]
fn save(path: &str, body: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let p = std::path::Path::new(path);
    std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
    // world-readable: the unprivileged GUI reads status from it
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, p).map_err(|e| e.to_string())
}

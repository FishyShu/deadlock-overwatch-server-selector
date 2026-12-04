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
    use svtoggle_core::firewall::{STATE, check_rule, check_state, read_state, script, valid_name};

    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let name = |n: &str| if valid_name(n) { Ok(n.to_string()) } else { Err(format!("bad rule name {n:?}")) };
    let dir = std::path::Path::new(STATE).parent().unwrap();
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // one change at a time: two GUI clicks must not both read the old state and lose an edit
    // 0600: a readable lock file would let any user flock it and stall every call (allow-all too)
    let lock = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600)
            .open(dir.join("lock")).map_err(|e| format!("lock: {e}"))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("lock: {e}"))?;
        f
    };
    lock.lock().map_err(|e| format!("lock: {e}"))?;
    let mut st = read_state()?;
    let old = st.clone();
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
        ["block", n, cidrs @ ..] => {
            let list = cidrs.iter().map(|c| Cidr::parse(c)).collect::<Result<Vec<_>, _>>()?;
            check_rule(n, &list)?;
            st.insert(n.to_string(), (true, list.iter().map(Cidr::to_string).collect()));
        }
        _ => return Err("usage: block <name> <cidr>... | allow <name> | allow-all | remove <name> | restore".into()),
    }
    // the state file is input too (enabled rules go into nft text): re-check the whole result
    let parsed = st.iter().map(|(n, (en, c))| Ok((n.as_str(), *en, c.iter().map(|c| Cidr::parse(c)).collect::<Result<Vec<_>, _>>()?)))
        .collect::<Result<Vec<_>, String>>()?;
    check_state(parsed.into_iter())?;
    apply(&script(&st))?; // nft first: on failure the state file keeps the old truth
    if let Err(e) = save(STATE, &serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?) {
        // disk said no (full?): put the kernel back so it matches the file the GUI and boot read
        let back = apply(&script(&old)).err().map(|b| format!(", rollback failed too: {b}")).unwrap_or_default();
        return Err(format!("saving {STATE}: {e}{back}"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply(script: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    // Arch has /usr/bin/nft, Debian /usr/sbin/nft. Fixed paths, never $PATH: we run as root.
    let nft = ["/usr/sbin/nft", "/usr/bin/nft"].into_iter().find(|p| std::path::Path::new(p).exists()).ok_or("nft not found (install nftables)")?;
    let mut c = Command::new(nft).args(["-f", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn()
        .map_err(|e| format!("nft: {e}"))?;
    c.stdin.take().unwrap().write_all(script.as_bytes()).map_err(|e| e.to_string())?;
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err(format!("nft: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

/// Atomic and durable: write a fresh tmp file, fsync, rename over, fsync the dir. A crash leaves the
/// old file or the new one, never half of one.
#[cfg(not(windows))]
fn save(path: &str, body: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let p = std::path::Path::new(path);
    let tmp = p.with_extension(format!("{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp); // a leftover from a crashed run with a recycled pid
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true)
        .mode(0o644) // world-readable: the unprivileged GUI reads status from it
        .open(&tmp).map_err(|e| e.to_string())?;
    f.write_all(body.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, p).map_err(|e| e.to_string())?;
    std::fs::File::open(p.parent().unwrap()).and_then(|d| d.sync_all()).map_err(|e| e.to_string())
}

use std::net::{TcpStream, ToSocketAddrs};
use std::process::Command;
use std::time::{Duration, Instant};

/// Latency in ms, best of 2. None = unreachable / blocked / timeout.
/// Spec: "icmp:1.2.3.4" for an echo, anything else is "host:port" TCP connect.
pub fn ping(spec: &str) -> Option<u32> {
    match spec.strip_prefix("icmp:") {
        Some(ip) => icmp(ip.parse::<std::net::Ipv4Addr>().ok()?),
        None => tcp(spec),
    }
}

fn tcp(target: &str) -> Option<u32> {
    let addr = target.to_socket_addrs().ok()?.next()?;
    (0..2)
        .filter_map(|_| {
            let t = Instant::now();
            TcpStream::connect_timeout(&addr, Duration::from_millis(1500)).ok()?;
            Some(t.elapsed().as_millis() as u32)
        })
        .min()
}

// the system ping is setuid/cap_net_raw, so no raw socket needed here
fn icmp(ip: std::net::Ipv4Addr) -> Option<u32> {
    let out = Command::new("ping").args(["-n", "-c", "2", "-W", "1.5", &ip.to_string()]).output().ok()?;
    best_time(&String::from_utf8_lossy(&out.stdout))
}

/// Lowest `time=12.3 ms` in ping output, rounded.
fn best_time(out: &str) -> Option<u32> {
    out.split("time=")
        .skip(1)
        .filter_map(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|ms| ms.round() as u32)
        .min()
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_ping_output() {
        let out = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.6 ms\n64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=9.4 ms\n";
        assert_eq!(super::best_time(out), Some(9));
        assert_eq!(super::best_time("100% packet loss"), None);
    }

    #[test]
    fn loopback_answers() {
        assert!(super::ping("icmp:127.0.0.1").is_some());
        assert!(super::ping("icmp:not-an-ip").is_none());
    }
}

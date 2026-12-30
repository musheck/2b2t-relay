//! Small token-bucket rate limiters.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Bucket {
    tokens: f64,
    capacity: f64,
    per_sec: f64,
    last: Instant,
}

impl Bucket {
    pub fn new(capacity: u32, per_sec: f64) -> Self {
        Self {
            tokens: capacity as f64,
            capacity: capacity as f64,
            per_sec,
            last: Instant::now(),
        }
    }

    pub fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.per_sec)
            .min(self.capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn full(&self) -> bool {
        self.tokens + self.last.elapsed().as_secs_f64() * self.per_sec >= self.capacity
    }
}

/// The address used for per-IP limits: IPv6 clients usually control a whole /64, so they are
/// limited per /64 instead of per address.
pub fn limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// The IPv6 /48 an address belongs to, for a second, wider login limit. None for IPv4.
pub fn prefix_key(ip: IpAddr) -> Option<IpAddr> {
    match limit_key(ip) {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Some(IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0)))
        }
    }
}

/// One bucket per key (IP prefix, account, ...).
pub struct PerKey<K> {
    buckets: Mutex<(HashMap<K, Bucket>, Instant)>,
    capacity: u32,
    per_sec: f64,
}

const MAX_KEYS: usize = 100_000;

impl<K: Hash + Eq> PerKey<K> {
    pub fn per_minute(n: u32) -> Self {
        Self {
            buckets: Mutex::new((HashMap::new(), Instant::now())),
            capacity: n.max(1),
            per_sec: n.max(1) as f64 / 60.0,
        }
    }

    pub fn take(&self, key: K) -> bool {
        let mut g = self.buckets.lock().expect("lock");
        let (map, last_cleanup) = &mut *g;
        if map.len() >= MAX_KEYS && !map.contains_key(&key) {
            // Clean up at most once per second; if still full, refuse new keys (fail closed).
            if last_cleanup.elapsed() > Duration::from_secs(1) {
                map.retain(|_, b| !b.full());
                *last_cleanup = Instant::now();
            }
            if map.len() >= MAX_KEYS {
                return false;
            }
        }
        map.entry(key)
            .or_insert_with(|| Bucket::new(self.capacity, self.per_sec))
            .take()
    }

    /// Drops buckets that have refilled completely (they carry no state any more).
    pub fn cleanup(&self) {
        let mut g = self.buckets.lock().expect("lock");
        g.0.retain(|_, b| !b.full());
        g.1 = Instant::now();
    }
}

pub type PerIp = PerKey<IpAddr>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_limits_burst() {
        let mut b = Bucket::new(3, 0.0);
        assert!(b.take() && b.take() && b.take());
        assert!(!b.take());
        let p = PerIp::per_minute(2);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(p.take(ip) && p.take(ip));
        assert!(!p.take(ip));
        assert!(p.take("1.2.3.5".parse().unwrap()));
    }

    #[test]
    fn ipv6_grouped_by_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(limit_key(a), limit_key(b));
        assert_ne!(limit_key(a), limit_key(c));
        let mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        assert_eq!(limit_key(mapped), "1.2.3.4".parse::<IpAddr>().unwrap());
        // The wider login limit groups a whole /48; IPv4 has none.
        assert_eq!(prefix_key(a), prefix_key(c));
        assert_ne!(prefix_key(a), prefix_key("2001:db8:2::1".parse().unwrap()));
        assert_eq!(prefix_key(mapped), None);
    }
}

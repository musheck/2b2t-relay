//! Remembers processed message ids so a relay cannot replay old messages, also across restarts.

use std::collections::HashMap;
use std::path::Path;

use relay_protocol::{b64, MessageId};
use serde::{Deserialize, Serialize};

/// Keep ids a bit longer than the 7-day acceptance window.
const KEEP_MS: i64 = 8 * 86_400_000;
/// Upper bound on remembered ids; beyond it the oldest are dropped and `floor` rises.
const MAX_ENTRIES: usize = 20_000;
/// When the history is lost, messages up to this much older than "now" are still accepted, so a
/// sender whose clock is slightly behind is not refused.
const LOST_HISTORY_SLACK_MS: i64 = 2 * 60_000;

#[derive(Default, Serialize, Deserialize)]
pub struct SeenCache {
    /// b64(message id) → sender timestamp
    ids: HashMap<String, i64>,
    /// Messages with a sender timestamp at or below this are refused: ids that old may have
    /// been forgotten.
    floor: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Insert {
    New,
    Duplicate,
    TooOld,
}

impl SeenCache {
    /// Loads the history. If it is missing or damaged for a device that existed before, old
    /// messages could be replays we no longer recognise: everything sent before now (with a
    /// little room for clock differences) is then refused. Returns a note for the user too.
    pub fn load(path: &Path, new_device: bool, now: i64) -> (Self, Option<String>) {
        let problem = match std::fs::read(path) {
            Ok(b) => match serde_json::from_slice(&b) {
                Ok(c) => return (c, None),
                Err(_) => "is damaged",
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if new_device {
                    return (Self::default(), None);
                }
                "is missing"
            }
            Err(_) => "could not be read",
        };
        let cache = Self {
            ids: HashMap::new(),
            floor: now - LOST_HISTORY_SLACK_MS,
        };
        (
            cache,
            Some(format!(
                "{} {problem}; messages sent before now are refused, because they could be replays",
                path.display()
            )),
        )
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("json")
    }

    pub fn insert(&mut self, id: &MessageId, sent_ms: i64, now: i64) -> Insert {
        if sent_ms <= self.floor {
            return Insert::TooOld;
        }
        let key = b64(id);
        if self.ids.contains_key(&key) {
            return Insert::Duplicate;
        }
        self.ids.insert(key, sent_ms);
        if self.ids.len() > MAX_ENTRIES || self.ids.len() % 512 == 0 {
            self.prune(now);
        }
        Insert::New
    }

    fn prune(&mut self, now: i64) {
        let cutoff = now - KEEP_MS;
        self.ids.retain(|_, t| *t > cutoff);
        self.floor = self.floor.max(cutoff);
        if self.ids.len() > MAX_ENTRIES {
            let mut times: Vec<i64> = self.ids.values().copied().collect();
            times.sort_unstable();
            let drop_through = times[self.ids.len() - MAX_ENTRIES * 3 / 4];
            self.ids.retain(|_, t| *t > drop_through);
            self.floor = self.floor.max(drop_through);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicates_and_floor() {
        let mut c = SeenCache::default();
        assert_eq!(c.insert(&[1; 16], 100, 1000), Insert::New);
        assert_eq!(c.insert(&[1; 16], 100, 1000), Insert::Duplicate);
        // Survives a save/load round trip.
        let mut c: SeenCache = serde_json::from_slice(&c.to_json()).unwrap();
        assert_eq!(c.insert(&[1; 16], 100, 1000), Insert::Duplicate);
        // Overflow raises the floor so forgotten ids cannot be replayed.
        for i in 0..(MAX_ENTRIES as i64 + 10) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&i.to_be_bytes());
            id[8] = 9;
            c.insert(&id, 1_000 + i, 2_000);
        }
        assert!(c.ids.len() <= MAX_ENTRIES);
        assert!(c.floor >= 1_000);
        assert_eq!(c.insert(&[2; 16], 500, 2_000), Insert::TooOld);
    }

    #[test]
    fn lost_history_refuses_old_messages() {
        let dir = std::env::temp_dir().join(format!("relay-seen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seen.json");
        let now = 10_000_000;
        // A brand-new device has nothing to replay.
        let (mut c, note) = SeenCache::load(&path, true, now);
        assert!(note.is_none());
        assert_eq!(c.insert(&[1; 16], 5, now), Insert::New);
        // An existing device without history, or with a damaged one, fails closed.
        for damaged in [false, true] {
            if damaged {
                std::fs::write(&path, b"{ not json").unwrap();
            }
            let (mut c, note) = SeenCache::load(&path, false, now);
            assert!(note.is_some());
            assert_eq!(c.insert(&[1; 16], now - 3_600_000, now), Insert::TooOld);
            assert_eq!(c.insert(&[2; 16], now + 1, now), Insert::New);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

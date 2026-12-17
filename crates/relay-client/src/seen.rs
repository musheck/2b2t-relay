//! Remembers processed message ids so a relay cannot replay old messages, also across restarts.

use std::collections::HashMap;
use std::path::Path;

use relay_protocol::{b64, MessageId};
use serde::{Deserialize, Serialize};

/// Keep ids a bit longer than the 7-day acceptance window.
const KEEP_MS: i64 = 8 * 86_400_000;
/// Upper bound on remembered ids; beyond it the oldest are dropped and `floor` rises.
const MAX_ENTRIES: usize = 20_000;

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
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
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
}

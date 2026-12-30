//! In-memory registry of live connections: who is online, which device is where, who watches whom.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use relay_protocol::messages::ServerMsg;
use relay_protocol::{format_uuid, DeviceId, Uuid};

use crate::store::{devkey, DevKey};
use tokio::sync::{mpsc, Notify};

pub type ConnId = u64;

pub struct SessionHandle {
    pub tx: mpsc::Sender<ServerMsg>,
    /// Notified when the server wants this connection closed (revoked device, slow consumer).
    pub kill: Arc<Notify>,
}

struct Session {
    uuid: Uuid,
    device: DeviceId,
    handle: SessionHandle,
}

/// A connection's watch list plus how to reach it.
type Watcher = (mpsc::Sender<ServerMsg>, Arc<Notify>, HashSet<Uuid>);

#[derive(Default)]
struct Inner {
    sessions: HashMap<ConnId, Session>,
    by_uuid: HashMap<Uuid, HashSet<ConnId>>,
    by_device: HashMap<DevKey, HashSet<ConnId>>,
    watchers: HashMap<Uuid, HashSet<ConnId>>,
    watching: HashMap<ConnId, Watcher>,
    ip_conns: HashMap<IpAddr, u32>,
    total_conns: u32,
}

#[derive(Default)]
pub struct Hub {
    inner: Mutex<Inner>,
    next_id: std::sync::atomic::AtomicU64,
}

/// One counted connection. Dropping it frees the slot.
pub struct IpSlot {
    hub: Arc<Hub>,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        self.hub.ip_release(self.ip);
    }
}

fn push(tx: &mpsc::Sender<ServerMsg>, kill: &Notify, msg: ServerMsg) {
    if tx.try_send(msg).is_err() {
        // The client is not reading fast enough (or already gone): drop the connection rather
        // than buffer without limit. It gets queued messages again on reconnect.
        kill.notify_one();
    }
}

impl Hub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn next_conn_id(&self) -> ConnId {
        self.next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }

    /// Counts a new connection from `ip`. Returns None if the per-IP or the total limit is
    /// reached. The slot is given back when the returned guard is dropped, on every path:
    /// normal close, a connection reset during the handshake, or a panic.
    pub fn ip_acquire(self: &Arc<Self>, ip: IpAddr, max: u32, max_total: u32) -> Option<IpSlot> {
        let mut g = self.inner.lock().expect("lock");
        if g.total_conns >= max_total {
            return None;
        }
        let n = g.ip_conns.entry(ip).or_insert(0);
        if *n >= max {
            if *n == 0 {
                g.ip_conns.remove(&ip);
            }
            return None;
        }
        *n += 1;
        g.total_conns += 1;
        Some(IpSlot {
            hub: self.clone(),
            ip,
        })
    }

    fn ip_release(&self, ip: IpAddr) {
        // Runs from a destructor, possibly while unwinding: never panic here.
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.total_conns = g.total_conns.saturating_sub(1);
        if let Some(n) = g.ip_conns.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.ip_conns.remove(&ip);
            }
        }
    }

    /// Connections counted for `ip` right now.
    pub fn ip_connections(&self, ip: IpAddr) -> u32 {
        let g = self.inner.lock().expect("lock");
        g.ip_conns.get(&ip).copied().unwrap_or(0)
    }

    /// Every device with a live connection.
    pub fn online_devices(&self) -> Vec<DevKey> {
        let g = self.inner.lock().expect("lock");
        g.by_device.keys().copied().collect()
    }

    /// Registers an authenticated session. Returns false if the account has too many connections.
    pub fn register(
        &self,
        id: ConnId,
        uuid: Uuid,
        device: DeviceId,
        handle: SessionHandle,
        max_per_account: u32,
    ) -> bool {
        let mut g = self.inner.lock().expect("lock");
        let count = g.by_uuid.get(&uuid).map_or(0, HashSet::len);
        if count as u32 >= max_per_account {
            return false;
        }
        g.by_uuid.entry(uuid).or_default().insert(id);
        g.by_device
            .entry(devkey(&uuid, &device))
            .or_default()
            .insert(id);
        g.sessions.insert(
            id,
            Session {
                uuid,
                device,
                handle,
            },
        );
        if count == 0 {
            notify_presence(&g, &uuid, true);
        }
        true
    }

    pub fn unregister(&self, id: ConnId) {
        let mut g = self.inner.lock().expect("lock");
        if let Some((_, _, watched)) = g.watching.remove(&id) {
            for u in watched {
                if let Some(set) = g.watchers.get_mut(&u) {
                    set.remove(&id);
                    if set.is_empty() {
                        g.watchers.remove(&u);
                    }
                }
            }
        }
        let Some(s) = g.sessions.remove(&id) else {
            return;
        };
        let dk = devkey(&s.uuid, &s.device);
        if let Some(set) = g.by_device.get_mut(&dk) {
            set.remove(&id);
            if set.is_empty() {
                g.by_device.remove(&dk);
            }
        }
        let now_offline = match g.by_uuid.get_mut(&s.uuid) {
            Some(set) => {
                set.remove(&id);
                set.is_empty()
            }
            None => false,
        };
        if now_offline {
            g.by_uuid.remove(&s.uuid);
            notify_presence(&g, &s.uuid, false);
        }
    }

    /// Pushes a message to every live connection of a device. Returns how many got it.
    pub fn deliver(&self, device: &DevKey, msg: &ServerMsg) -> usize {
        let g = self.inner.lock().expect("lock");
        let Some(ids) = g.by_device.get(device) else {
            return 0;
        };
        for id in ids {
            if let Some(s) = g.sessions.get(id) {
                push(&s.handle.tx, &s.handle.kill, msg.clone());
            }
        }
        ids.len()
    }

    pub fn device_online(&self, device: &DevKey) -> bool {
        self.inner
            .lock()
            .expect("lock")
            .by_device
            .contains_key(device)
    }

    pub fn is_online(&self, uuid: &Uuid) -> bool {
        self.inner.lock().expect("lock").by_uuid.contains_key(uuid)
    }

    /// Closes every connection of a device (after revocation or expiry).
    pub fn kick_device(&self, device: &DevKey) {
        let g = self.inner.lock().expect("lock");
        if let Some(ids) = g.by_device.get(device) {
            for id in ids {
                if let Some(s) = g.sessions.get(id) {
                    s.handle.kill.notify_one();
                }
            }
        }
    }

    /// Replaces a connection's watch list and returns the current presence of each entry.
    pub fn watch(
        &self,
        id: ConnId,
        tx: mpsc::Sender<ServerMsg>,
        kill: Arc<Notify>,
        users: HashSet<Uuid>,
    ) -> Vec<(Uuid, bool)> {
        let mut g = self.inner.lock().expect("lock");
        if let Some((_, _, old)) = g.watching.remove(&id) {
            for u in old {
                if let Some(set) = g.watchers.get_mut(&u) {
                    set.remove(&id);
                    if set.is_empty() {
                        g.watchers.remove(&u);
                    }
                }
            }
        }
        let states = users
            .iter()
            .map(|u| (*u, g.by_uuid.contains_key(u)))
            .collect();
        for u in &users {
            g.watchers.entry(*u).or_default().insert(id);
        }
        g.watching.insert(id, (tx, kill, users));
        states
    }

    pub fn counts(&self) -> (usize, usize) {
        let g = self.inner.lock().expect("lock");
        (g.sessions.len(), g.by_uuid.len())
    }
}

fn notify_presence(g: &Inner, uuid: &Uuid, online: bool) {
    let Some(ids) = g.watchers.get(uuid) else {
        return;
    };
    let msg = ServerMsg::Presence {
        uuid: format_uuid(uuid),
        online,
    };
    for id in ids {
        if let Some((tx, kill, _)) = g.watching.get(id) {
            push(tx, kill, msg.clone());
        }
    }
}

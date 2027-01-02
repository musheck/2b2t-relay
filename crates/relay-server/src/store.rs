//! Persistent state in a single redb file: accounts with their device bundles, a name index,
//! and one message queue per (account, device). Message contents are ciphertext the server
//! cannot read.

use std::collections::BTreeMap;
use std::path::Path;

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use relay_protocol::bundle::Bundle;
use relay_protocol::{b64, parse_uuid, DeviceId, MessageId, Uuid};
use serde::{Deserialize, Serialize};

/// uuid → JSON `Account`
const ACCOUNTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
/// lower-case username → uuid
const NAMES: TableDefinition<&str, &[u8]> = TableDefinition::new("names");
/// device id → owning uuid. A device id can only ever belong to one account.
const DEVICE_OWNERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("device_owners");
/// uuid(16) || device(16) || seq(8) → JSON `QueuedMsg`
const QUEUE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("queue");
/// uuid(16) || device(16) || message id(16) → seq
const QUEUE_IDS: TableDefinition<&[u8], u64> = TableDefinition::new("queue_ids");
/// uuid(16) || device(16) || sender uuid(16) → number of queued messages from that sender
const SENDER_COUNTS: TableDefinition<&[u8], u64> = TableDefinition::new("sender_counts");
/// sender uuid(16) → bytes that sender has queued across all devices
const SENDER_BYTES: TableDefinition<&[u8], u64> = TableDefinition::new("sender_bytes");
/// `seq`: last queue sequence number. `queue_bytes`: bytes queued in total.
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

/// A device is always addressed together with the account that owns it.
pub type DevKey = [u8; 32];

pub fn devkey(uuid: &Uuid, device: &DeviceId) -> DevKey {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(uuid);
    k[16..].copy_from_slice(device);
    k
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Account {
    pub username: String,
    /// b64(device id) → record
    pub devices: BTreeMap<String, DeviceRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub bundle: Bundle,
    pub verified: bool,
    pub last_seen: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct QueuedMsg {
    pub id: String,
    pub from: String,
    pub from_name: String,
    pub from_device: String,
    pub to: String,
    pub ts: i64,
    pub env: String,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Db(String),
    #[error("too many devices")]
    TooManyDevices,
    #[error("device id belongs to another account")]
    DeviceTaken,
    /// The sender already has too much waiting on this relay.
    #[error("sender quota reached")]
    SenderFull,
    /// The relay's total storage for queued messages is used up.
    #[error("relay storage full")]
    StorageFull,
}

/// Queue limits for one `enqueue`.
#[derive(Clone, Copy, Debug)]
pub struct QueueLimits {
    /// Messages waiting for one device.
    pub per_device: u64,
    /// Messages from one sender waiting for one device.
    pub per_sender: u64,
    /// Bytes one sender may have waiting across all devices.
    pub sender_bytes: u64,
    /// Bytes waiting on the whole relay.
    pub total_bytes: u64,
}

impl QueueLimits {
    #[cfg(test)]
    fn counts(per_device: u64, per_sender: u64) -> Self {
        Self {
            per_device,
            per_sender,
            sender_bytes: u64::MAX,
            total_bytes: u64::MAX,
        }
    }
}

macro_rules! db_err {
    ($($t:ty),*) => { $(impl From<$t> for StoreError { fn from(e: $t) -> Self { StoreError::Db(e.to_string()) } })* };
}
db_err!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    serde_json::Error
);

pub type Result<T> = std::result::Result<T, StoreError>;

pub struct Store {
    db: Database,
}

fn qkey(dk: &DevKey, seq: u64) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[..32].copy_from_slice(dk);
    k[32..].copy_from_slice(&seq.to_be_bytes());
    k
}

fn idkey(dk: &DevKey, id: &MessageId) -> [u8; 48] {
    let mut k = [0u8; 48];
    k[..32].copy_from_slice(dk);
    k[32..].copy_from_slice(id);
    k
}

fn senderkey(dk: &DevKey, sender: &Uuid) -> [u8; 48] {
    let mut k = [0u8; 48];
    k[..32].copy_from_slice(dk);
    k[32..].copy_from_slice(sender);
    k
}

impl Account {
    /// Devices seen within `ttl_ms`.
    pub fn active_devices(
        &self,
        now: i64,
        ttl_ms: i64,
    ) -> impl Iterator<Item = (&String, &DeviceRecord)> {
        self.devices
            .iter()
            .filter(move |(_, d)| now - d.last_seen <= ttl_ms)
    }
}

pub struct LoginOutcome {
    /// Devices removed by this login (revoked or expired); their sessions must be closed.
    pub removed: Vec<DeviceId>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Database::create(path)?;
        let tx = db.begin_write()?;
        tx.open_table(ACCOUNTS)?;
        tx.open_table(NAMES)?;
        tx.open_table(DEVICE_OWNERS)?;
        tx.open_table(QUEUE)?;
        tx.open_table(QUEUE_IDS)?;
        tx.open_table(SENDER_COUNTS)?;
        tx.open_table(SENDER_BYTES)?;
        tx.open_table(META)?;
        // The counters are derived from the queue. Rebuilding them at start keeps them exact
        // after an upgrade or an unclean stop, and costs one pass over the queue.
        Queues::open(&tx)?.recount()?;
        tx.commit()?;
        Ok(Self { db })
    }

    /// Whether this device is still registered (not revoked or expired).
    pub fn device_exists(&self, uuid: &Uuid, device: &DeviceId) -> Result<bool> {
        Ok(self
            .account(uuid)?
            .is_some_and(|a| a.devices.contains_key(&b64(device))))
    }

    /// Marks devices as seen now. Called for connected devices, so one that stays online for
    /// weeks does not expire while in use.
    pub fn touch(&self, devices: &[DevKey], now: i64) -> Result<()> {
        if devices.is_empty() {
            return Ok(());
        }
        let tx = self.db.begin_write()?;
        {
            let mut accounts = tx.open_table(ACCOUNTS)?;
            let mut by_uuid: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
            for dk in devices {
                let uuid: Uuid = dk[..16].try_into().expect("16 bytes");
                by_uuid.entry(uuid).or_default().push(b64(&dk[16..]));
            }
            for (uuid, ids) in by_uuid {
                let Some(mut a) = accounts
                    .get(uuid.as_slice())?
                    .map(|v| serde_json::from_slice::<Account>(v.value()))
                    .transpose()?
                else {
                    continue;
                };
                let mut changed = false;
                for id in ids {
                    if let Some(d) = a.devices.get_mut(&id) {
                        d.last_seen = now;
                        changed = true;
                    }
                }
                if changed {
                    accounts.insert(uuid.as_slice(), serde_json::to_vec(&a)?.as_slice())?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn account(&self, uuid: &Uuid) -> Result<Option<Account>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(ACCOUNTS)?;
        Ok(match t.get(uuid.as_slice())? {
            Some(v) => Some(serde_json::from_slice(v.value())?),
            None => None,
        })
    }

    pub fn uuid_for_name(&self, name: &str) -> Result<Option<Uuid>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(NAMES)?;
        Ok(t.get(name.to_ascii_lowercase().as_str())?
            .and_then(|v| v.value().try_into().ok()))
    }

    /// Records a successful login: prunes expired devices, applies revocations, stores the
    /// bundle, and updates the name index.
    #[allow(clippy::too_many_arguments)]
    pub fn login(
        &self,
        uuid: &Uuid,
        username: &str,
        bundle: &Bundle,
        device: &DeviceId,
        verified: bool,
        revoke: &[DeviceId],
        now: i64,
        device_ttl_ms: i64,
        max_devices: usize,
    ) -> Result<LoginOutcome> {
        let tx = self.db.begin_write()?;
        let mut removed = Vec::new();
        {
            let mut owners = tx.open_table(DEVICE_OWNERS)?;
            let owner = owners.get(device.as_slice())?.map(|v| v.value().to_vec());
            match owner {
                Some(owner) if owner.as_slice() != uuid.as_slice() => {
                    return Err(StoreError::DeviceTaken)
                }
                Some(_) => {}
                None => {
                    owners.insert(device.as_slice(), uuid.as_slice())?;
                }
            }

            let mut accounts = tx.open_table(ACCOUNTS)?;
            let mut names = tx.open_table(NAMES)?;
            let mut account: Account = match accounts.get(uuid.as_slice())? {
                Some(v) => serde_json::from_slice(v.value())?,
                None => Account::default(),
            };
            let me = b64(device);
            let gone: Vec<String> = account
                .devices
                .iter()
                .filter(|(id, d)| {
                    **id != me
                        && (now - d.last_seen > device_ttl_ms
                            || revoke.iter().any(|r| b64(r) == **id))
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in gone {
                account.devices.remove(&id);
                if let Ok(d) = relay_protocol::unb64_fixed::<16>(&id, "device") {
                    removed.push(d);
                }
            }
            if !account.devices.contains_key(&me) && account.devices.len() >= max_devices {
                return Err(StoreError::TooManyDevices);
            }
            account.devices.insert(
                me,
                DeviceRecord {
                    bundle: bundle.clone(),
                    verified,
                    last_seen: now,
                },
            );

            if !account.username.is_empty() && !account.username.eq_ignore_ascii_case(username) {
                let old = account.username.to_ascii_lowercase();
                let points_to_me = names
                    .get(old.as_str())?
                    .map(|v| v.value() == uuid.as_slice())
                    .unwrap_or(false);
                if points_to_me {
                    names.remove(old.as_str())?;
                }
            }
            account.username = username.to_string();
            names.insert(username.to_ascii_lowercase().as_str(), uuid.as_slice())?;
            accounts.insert(uuid.as_slice(), serde_json::to_vec(&account)?.as_slice())?;
        }
        for d in &removed {
            forget_device(&tx, uuid, d)?;
        }
        tx.commit()?;
        Ok(LoginOutcome { removed })
    }

    /// Queues one message for each target device and returns the devices that now hold it.
    ///
    /// - A target that is no longer registered (revoked while this was on its way) is skipped.
    /// - A sender who already has `per_sender` messages waiting for a device loses their own
    ///   oldest one there, so a device that never comes back cannot block that sender.
    /// - A device with `per_device` messages loses the oldest message of whoever has the most
    ///   waiting there, so a few accounts cannot keep everyone else out.
    /// - Re-sending the same message id to a device is a no-op that still counts as held.
    ///
    /// Fails without storing anything if the sender or the relay is over its byte limit.
    pub fn enqueue(
        &self,
        targets: &[DevKey],
        msg: &QueuedMsg,
        message_id: &MessageId,
        sender: &Uuid,
        limits: QueueLimits,
    ) -> Result<Vec<DevKey>> {
        let tx = self.db.begin_write()?;
        let mut held = Vec::with_capacity(targets.len());
        {
            let accounts = tx.open_table(ACCOUNTS)?;
            let mut registered: BTreeMap<Uuid, Option<Account>> = BTreeMap::new();
            let mut q = Queues::open(&tx)?;
            let mut seq = q.meta.get("seq")?.map(|v| v.value()).unwrap_or(0);
            let body = serde_json::to_vec(msg)?;
            for dk in targets {
                let uuid: Uuid = dk[..16].try_into().expect("16 bytes");
                if let std::collections::btree_map::Entry::Vacant(e) = registered.entry(uuid) {
                    e.insert(
                        accounts
                            .get(uuid.as_slice())?
                            .map(|v| serde_json::from_slice::<Account>(v.value()))
                            .transpose()?,
                    );
                }
                let exists = registered[&uuid]
                    .as_ref()
                    .is_some_and(|a| a.devices.contains_key(&b64(&dk[16..])));
                if !exists {
                    continue;
                }
                if q.ids.get(idkey(dk, message_id).as_slice())?.is_some() {
                    held.push(*dk);
                    continue;
                }
                if limits.per_sender == 0 || limits.per_device == 0 {
                    continue;
                }
                while q.sender_count(dk, sender)? >= limits.per_sender {
                    if !q.remove_oldest_from(dk, sender)? {
                        break;
                    }
                }
                while q.device_len(dk)? >= limits.per_device {
                    let Some(heaviest) = q.heaviest_sender(dk)? else {
                        break;
                    };
                    if !q.remove_oldest_from(dk, &heaviest)? {
                        break;
                    }
                }
                seq += 1;
                q.insert(dk, seq, message_id, sender, &body)?;
                held.push(*dk);
            }
            q.meta.insert("seq", seq)?;
            // Checked after the evictions above made room; leaving here discards everything.
            if q.sender_bytes(sender)? > limits.sender_bytes {
                return Err(StoreError::SenderFull);
            }
            if q.total_bytes()? > limits.total_bytes {
                return Err(StoreError::StorageFull);
            }
        }
        tx.commit()?;
        Ok(held)
    }

    /// Queued messages for a device with a sequence number above `after`, oldest first.
    /// Messages queued before `not_before` have expired and are left out; the sweep deletes
    /// them.
    pub fn pending(
        &self,
        dk: &DevKey,
        after: u64,
        limit: usize,
        not_before: i64,
    ) -> Result<Vec<(u64, QueuedMsg)>> {
        let tx = self.db.begin_read()?;
        let queue = tx.open_table(QUEUE)?;
        let mut out = Vec::new();
        let Some(from) = after.checked_add(1) else {
            return Ok(out);
        };
        for item in queue.range(qkey(dk, from).as_slice()..=qkey(dk, u64::MAX).as_slice())? {
            let (k, v) = item?;
            let m: QueuedMsg = serde_json::from_slice(v.value())?;
            if m.ts < not_before {
                continue;
            }
            let seq = u64::from_be_bytes(k.value()[32..40].try_into().expect("8 bytes"));
            out.push((seq, m));
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }

    pub fn ack(&self, dk: &DevKey, message_ids: &[MessageId]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut q = Queues::open(&tx)?;
            for id in message_ids {
                let seq = q.ids.get(idkey(dk, id).as_slice())?.map(|v| v.value());
                if let Some(seq) = seq {
                    q.remove(&qkey(dk, seq))?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes expired messages and devices. Returns how many messages went, and the devices
    /// that were removed (their connections must be closed).
    pub fn sweep(
        &self,
        now: i64,
        message_ttl_ms: i64,
        device_ttl_ms: i64,
    ) -> Result<(usize, Vec<(Uuid, DeviceId)>)> {
        let tx = self.db.begin_write()?;
        let mut msgs = 0;
        {
            let mut q = Queues::open(&tx)?;
            let mut expired: Vec<Vec<u8>> = Vec::new();
            for item in q.queue.iter()? {
                let (k, v) = item?;
                let m: QueuedMsg = serde_json::from_slice(v.value())?;
                if now - m.ts > message_ttl_ms {
                    expired.push(k.value().to_vec());
                }
            }
            for k in expired {
                q.remove(&k)?;
                msgs += 1;
            }
        }
        let mut dead: Vec<(Uuid, DeviceId)> = Vec::new();
        {
            let mut accounts = tx.open_table(ACCOUNTS)?;
            let mut changed: Vec<(Vec<u8>, Account)> = Vec::new();
            for item in accounts.iter()? {
                let (k, v) = item?;
                let uuid: Uuid = k.value().try_into().expect("16 bytes");
                let mut a: Account = serde_json::from_slice(v.value())?;
                let before = a.devices.len();
                a.devices.retain(|id, d| {
                    let keep = now - d.last_seen <= device_ttl_ms;
                    if !keep {
                        if let Ok(dev) = relay_protocol::unb64_fixed::<16>(id, "device") {
                            dead.push((uuid, dev));
                        }
                    }
                    keep
                });
                if a.devices.len() != before {
                    changed.push((k.value().to_vec(), a));
                }
            }
            for (k, a) in changed {
                accounts.insert(k.as_slice(), serde_json::to_vec(&a)?.as_slice())?;
            }
        }
        for (uuid, d) in &dead {
            forget_device(&tx, uuid, d)?;
        }
        tx.commit()?;
        Ok((msgs, dead))
    }

    /// (accounts, queued messages, queued bytes)
    pub fn stats(&self) -> Result<(u64, u64, u64)> {
        let tx = self.db.begin_read()?;
        Ok((
            tx.open_table(ACCOUNTS)?.len()?,
            tx.open_table(QUEUE)?.len()?,
            tx.open_table(META)?
                .get("queue_bytes")?
                .map(|v| v.value())
                .unwrap_or(0),
        ))
    }
}

/// The queue and its counters inside one write transaction. Every insert and removal goes
/// through here, so the counters always match the queue.
struct Queues<'t> {
    queue: redb::Table<'t, &'static [u8], &'static [u8]>,
    ids: redb::Table<'t, &'static [u8], u64>,
    counts: redb::Table<'t, &'static [u8], u64>,
    bytes: redb::Table<'t, &'static [u8], u64>,
    meta: redb::Table<'t, &'static str, u64>,
}

fn add(t: &mut redb::Table<&'static [u8], u64>, key: &[u8], delta: i64) -> Result<()> {
    let n = t.get(key)?.map(|v| v.value()).unwrap_or(0);
    let n = if delta >= 0 {
        n.saturating_add(delta as u64)
    } else {
        n.saturating_sub(delta.unsigned_abs())
    };
    if n == 0 {
        t.remove(key)?;
    } else {
        t.insert(key, n)?;
    }
    Ok(())
}

fn device_range(dk: &DevKey) -> ([u8; 48], [u8; 48]) {
    let mut lo = [0u8; 48];
    lo[..32].copy_from_slice(dk);
    let mut hi = [0xffu8; 48];
    hi[..32].copy_from_slice(dk);
    (lo, hi)
}

impl<'t> Queues<'t> {
    fn open(tx: &'t redb::WriteTransaction) -> Result<Self> {
        Ok(Self {
            queue: tx.open_table(QUEUE)?,
            ids: tx.open_table(QUEUE_IDS)?,
            counts: tx.open_table(SENDER_COUNTS)?,
            bytes: tx.open_table(SENDER_BYTES)?,
            meta: tx.open_table(META)?,
        })
    }

    fn total_bytes(&self) -> Result<u64> {
        Ok(self
            .meta
            .get("queue_bytes")?
            .map(|v| v.value())
            .unwrap_or(0))
    }

    fn add_total(&mut self, delta: i64) -> Result<()> {
        let n = self.total_bytes()?;
        let n = if delta >= 0 {
            n.saturating_add(delta as u64)
        } else {
            n.saturating_sub(delta.unsigned_abs())
        };
        self.meta.insert("queue_bytes", n)?;
        Ok(())
    }

    fn sender_bytes(&self, sender: &Uuid) -> Result<u64> {
        Ok(self
            .bytes
            .get(sender.as_slice())?
            .map(|v| v.value())
            .unwrap_or(0))
    }

    fn sender_count(&self, dk: &DevKey, sender: &Uuid) -> Result<u64> {
        Ok(self
            .counts
            .get(senderkey(dk, sender).as_slice())?
            .map(|v| v.value())
            .unwrap_or(0))
    }

    /// Messages waiting for a device (the sum of its per-sender counts).
    fn device_len(&self, dk: &DevKey) -> Result<u64> {
        let (lo, hi) = device_range(dk);
        let mut n = 0;
        for item in self.counts.range(lo.as_slice()..=hi.as_slice())? {
            n += item?.1.value();
        }
        Ok(n)
    }

    /// The sender with the most messages waiting for a device.
    fn heaviest_sender(&self, dk: &DevKey) -> Result<Option<Uuid>> {
        let (lo, hi) = device_range(dk);
        let mut best: Option<(u64, Uuid)> = None;
        for item in self.counts.range(lo.as_slice()..=hi.as_slice())? {
            let (k, v) = item?;
            let sender: Uuid = k.value()[32..48].try_into().expect("16 bytes");
            if best.is_none_or(|(n, _)| v.value() > n) {
                best = Some((v.value(), sender));
            }
        }
        Ok(best.map(|(_, s)| s))
    }

    fn insert(
        &mut self,
        dk: &DevKey,
        seq: u64,
        id: &MessageId,
        sender: &Uuid,
        body: &[u8],
    ) -> Result<()> {
        self.queue.insert(qkey(dk, seq).as_slice(), body)?;
        self.ids.insert(idkey(dk, id).as_slice(), seq)?;
        add(&mut self.counts, &senderkey(dk, sender), 1)?;
        add(&mut self.bytes, sender, body.len() as i64)?;
        self.add_total(body.len() as i64)
    }

    /// Removes one queue entry by its key, with its id and counters. False if it was not there.
    fn remove(&mut self, key: &[u8]) -> Result<bool> {
        let Some(body) = self.queue.remove(key)?.map(|v| v.value().to_vec()) else {
            return Ok(false);
        };
        let dk: DevKey = key[..32].try_into().expect("32 bytes");
        self.add_total(-(body.len() as i64))?;
        let Ok(m) = serde_json::from_slice::<QueuedMsg>(&body) else {
            return Ok(true);
        };
        if let Ok(id) = relay_protocol::unb64_fixed::<16>(&m.id, "id") {
            self.ids.remove(idkey(&dk, &id).as_slice())?;
        }
        if let Ok(sender) = parse_uuid(&m.from) {
            add(&mut self.counts, &senderkey(&dk, &sender), -1)?;
            add(&mut self.bytes, &sender, -(body.len() as i64))?;
        }
        Ok(true)
    }

    /// Removes the oldest message a sender has waiting for a device. False if there is none.
    fn remove_oldest_from(&mut self, dk: &DevKey, sender: &Uuid) -> Result<bool> {
        let from = relay_protocol::format_uuid(sender);
        let mut found = None;
        for item in self
            .queue
            .range(qkey(dk, 0).as_slice()..=qkey(dk, u64::MAX).as_slice())?
        {
            let (k, v) = item?;
            if serde_json::from_slice::<QueuedMsg>(v.value()).is_ok_and(|m| m.from == from) {
                found = Some(k.value().to_vec());
                break;
            }
        }
        match found {
            Some(k) => self.remove(&k),
            None => {
                // The counter said there was one: repair it so callers cannot loop.
                self.counts.remove(senderkey(dk, sender).as_slice())?;
                Ok(false)
            }
        }
    }

    /// Removes everything queued for a device.
    fn clear_device(&mut self, dk: &DevKey) -> Result<()> {
        let keys: Vec<Vec<u8>> = self
            .queue
            .range(qkey(dk, 0).as_slice()..=qkey(dk, u64::MAX).as_slice())?
            .map(|item| item.map(|(k, _)| k.value().to_vec()))
            .collect::<std::result::Result<_, _>>()?;
        for k in keys {
            self.remove(&k)?;
        }
        let (lo, hi) = device_range(dk);
        self.ids
            .retain_in(lo.as_slice()..=hi.as_slice(), |_, _| false)?;
        self.counts
            .retain_in(lo.as_slice()..=hi.as_slice(), |_, _| false)?;
        Ok(())
    }

    /// Rebuilds every counter from the queue itself.
    fn recount(&mut self) -> Result<()> {
        let mut counts: BTreeMap<[u8; 48], u64> = BTreeMap::new();
        let mut bytes: BTreeMap<Uuid, u64> = BTreeMap::new();
        let mut total = 0u64;
        for item in self.queue.iter()? {
            let (k, v) = item?;
            let len = v.value().len() as u64;
            total += len;
            let dk: DevKey = k.value()[..32].try_into().expect("32 bytes");
            if let Some(sender) = serde_json::from_slice::<QueuedMsg>(v.value())
                .ok()
                .and_then(|m| parse_uuid(&m.from).ok())
            {
                *counts.entry(senderkey(&dk, &sender)).or_default() += 1;
                *bytes.entry(sender).or_default() += len;
            }
        }
        self.counts.retain(|_, _| false)?;
        self.bytes.retain(|_, _| false)?;
        for (k, n) in counts {
            self.counts.insert(k.as_slice(), n)?;
        }
        for (k, n) in bytes {
            self.bytes.insert(k.as_slice(), n)?;
        }
        self.meta.insert("queue_bytes", total)?;
        Ok(())
    }
}

/// Removes a device's queue. Only ever called for the owning account.
///
/// The record of who owns the device id is kept on purpose: if it were freed, another account
/// could register the id of a revoked or expired device and lock the original install out.
fn forget_device(tx: &redb::WriteTransaction, uuid: &Uuid, device: &DeviceId) -> Result<()> {
    Queues::open(tx)?.clear_device(&devkey(uuid, device))
}

#[cfg(test)]
mod tests {
    use super::*;
    use relay_protocol::device::DeviceKeys;

    struct Dir(std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp() -> (Dir, Store) {
        let path = std::env::temp_dir().join(format!(
            "relay-store-{}",
            b64(&relay_protocol::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&path).unwrap();
        let s = Store::open(&path.join("t.redb")).unwrap();
        (Dir(path), s)
    }

    fn msg(id: &MessageId, from: &Uuid, ts: i64) -> QueuedMsg {
        QueuedMsg {
            id: b64(id),
            from: relay_protocol::format_uuid(from),
            from_name: "A".into(),
            from_device: "d".into(),
            to: "b".into(),
            ts,
            env: "e".into(),
        }
    }

    #[test]
    fn login_names_and_device_limit() {
        let (_d, s) = tmp();
        let u1 = [1u8; 16];
        let k = DeviceKeys::generate();
        let b = Bundle::create(&k, &u1, 0, None).unwrap();
        s.login(&u1, "Alice", &b, &k.device, false, &[], 0, 1000, 2)
            .unwrap();
        assert_eq!(s.uuid_for_name("alice").unwrap(), Some(u1));

        // Name change frees the old name.
        s.login(&u1, "Alice2", &b, &k.device, false, &[], 1, 1000, 2)
            .unwrap();
        assert_eq!(s.uuid_for_name("Alice").unwrap(), None);
        assert_eq!(s.uuid_for_name("ALICE2").unwrap(), Some(u1));

        // Name re-used by another account now resolves to the new owner.
        let u2 = [2u8; 16];
        s.login(&u2, "Alice2", &b, &[9; 16], false, &[], 2, 1000, 2)
            .unwrap();
        assert_eq!(s.uuid_for_name("alice2").unwrap(), Some(u2));

        // Device limit, then revocation frees a slot.
        s.login(&u1, "Alice2", &b, &[5; 16], false, &[], 3, 1000, 2)
            .unwrap();
        assert!(matches!(
            s.login(&u1, "Alice2", &b, &[6; 16], false, &[], 4, 1000, 2),
            Err(StoreError::TooManyDevices)
        ));
        let out = s
            .login(&u1, "Alice2", &b, &[6; 16], false, &[[5; 16]], 5, 1000, 2)
            .unwrap();
        assert_eq!(out.removed, vec![[5; 16]]);
        // A revoked device id is free again for its owner, never for someone else.
        assert!(matches!(
            s.login(&u2, "Alice2", &b, &[6; 16], false, &[], 6, 1000, 2),
            Err(StoreError::DeviceTaken)
        ));
        // Expired devices are pruned at login.
        let out = s
            .login(&u1, "Alice2", &b, &[7; 16], false, &[], 5000, 1000, 2)
            .unwrap();
        assert_eq!(out.removed.len(), 2);
    }

    #[test]
    fn device_ids_cannot_be_squatted() {
        let (_d, s) = tmp();
        let (alice, mallory) = ([1u8; 16], [2u8; 16]);
        let k = DeviceKeys::generate();
        let b = Bundle::create(&k, &alice, 0, None).unwrap();
        s.login(&alice, "Alice", &b, &k.device, false, &[], 0, 1000, 8)
            .unwrap();
        assert!(matches!(
            s.login(&mallory, "Mallory", &b, &k.device, false, &[], 0, 1000, 8),
            Err(StoreError::DeviceTaken)
        ));
        // Revoking someone else's device id from your own account does nothing to theirs.
        let id = [7u8; 16];
        s.enqueue(
            &[devkey(&alice, &k.device)],
            &msg(&id, &mallory, 0),
            &id,
            &mallory,
            QueueLimits::counts(10, 10),
        )
        .unwrap();
        s.login(
            &mallory,
            "Mallory",
            &b,
            &[3; 16],
            false,
            &[k.device],
            0,
            1000,
            8,
        )
        .unwrap();
        assert_eq!(
            s.pending(&devkey(&alice, &k.device), 0, 10, 0)
                .unwrap()
                .len(),
            1
        );
        // After Alice's device is revoked or expires, its id still cannot be taken by another
        // account (that would lock Alice's install out), and Alice can bring it back.
        let (_, dead) = s.sweep(1_000_000, 1000, 1000).unwrap();
        assert!(dead.contains(&(alice, k.device)));
        assert!(matches!(
            s.login(&mallory, "Mallory", &b, &k.device, false, &[], 0, 1000, 8),
            Err(StoreError::DeviceTaken)
        ));
        s.login(&alice, "Alice", &b, &k.device, false, &[], 0, 1000, 8)
            .unwrap();
    }

    /// Registers a device so messages can be queued for it.
    fn dev(s: &Store, uuid: &Uuid, n: u8) -> DevKey {
        let b = Bundle::create(&DeviceKeys::generate(), uuid, 0, None).unwrap();
        s.login(uuid, "Owner", &b, &[n; 16], false, &[], 0, i64::MAX, 8)
            .unwrap();
        devkey(uuid, &[n; 16])
    }

    fn held_ids(s: &Store, d: &DevKey) -> Vec<String> {
        s.pending(d, 0, 10_000, 0)
            .unwrap()
            .into_iter()
            .map(|(_, m)| m.id)
            .collect()
    }

    /// The counters must always equal what a recount of the queue gives.
    fn assert_counters_exact(s: &Store) {
        let read = |s: &Store| {
            let tx = s.db.begin_read().unwrap();
            let dump = |t: TableDefinition<&[u8], u64>| -> Vec<(Vec<u8>, u64)> {
                tx.open_table(t)
                    .unwrap()
                    .iter()
                    .unwrap()
                    .map(|i| {
                        let (k, v) = i.unwrap();
                        (k.value().to_vec(), v.value())
                    })
                    .collect()
            };
            let total = tx
                .open_table(META)
                .unwrap()
                .get("queue_bytes")
                .unwrap()
                .map(|v| v.value())
                .unwrap_or(0);
            (dump(SENDER_COUNTS), dump(SENDER_BYTES), total)
        };
        let before = read(s);
        let tx = s.db.begin_write().unwrap();
        Queues::open(&tx).unwrap().recount().unwrap();
        tx.commit().unwrap();
        assert_eq!(before, read(s));
    }

    #[test]
    fn queue_enqueue_ack_dedupe_and_limits() {
        let (_d, s) = tmp();
        let (u, a, b, c) = ([9u8; 16], [1u8; 16], [2u8; 16], [3u8; 16]);
        let (d1, d2) = (dev(&s, &u, 1), dev(&s, &u, 2));
        let ids: Vec<MessageId> = (1..=9u8).map(|i| [i; 16]).collect();
        let l = QueueLimits::counts(3, 2);
        assert_eq!(
            s.enqueue(&[d1, d2], &msg(&ids[0], &a, 0), &ids[0], &a, l)
                .unwrap(),
            vec![d1, d2]
        );
        // Duplicate: nothing new is queued, but the device still holds it.
        assert_eq!(
            s.enqueue(&[d1], &msg(&ids[0], &a, 0), &ids[0], &a, l)
                .unwrap(),
            vec![d1]
        );
        assert_eq!(held_ids(&s, &d1).len(), 1);
        s.enqueue(&[d1], &msg(&ids[1], &a, 1), &ids[1], &a, l)
            .unwrap();
        // Sender `a` is at its quota for d1: its own oldest message makes room.
        s.enqueue(&[d1], &msg(&ids[2], &a, 2), &ids[2], &a, l)
            .unwrap();
        assert_eq!(held_ids(&s, &d1), vec![b64(&ids[1]), b64(&ids[2])]);
        // `b` fills the device. `c` still gets in: the heaviest sender (`a`) loses its oldest.
        s.enqueue(&[d1], &msg(&ids[3], &b, 2), &ids[3], &b, l)
            .unwrap();
        assert_eq!(
            s.enqueue(&[d1, d2], &msg(&ids[4], &c, 2), &ids[4], &c, l)
                .unwrap(),
            vec![d1, d2]
        );
        assert_eq!(
            held_ids(&s, &d1),
            vec![b64(&ids[2]), b64(&ids[3]), b64(&ids[4])]
        );
        assert_counters_exact(&s);
        // Acking frees room.
        s.ack(&d1, &[ids[2], ids[4]]).unwrap();
        assert_eq!(held_ids(&s, &d1), vec![b64(&ids[3])]);
        // Paging: entries after a queue position.
        s.enqueue(&[d1], &msg(&ids[6], &a, 4), &ids[6], &a, l)
            .unwrap();
        let first = s.pending(&d1, 0, 1, 0).unwrap();
        assert_eq!(first.len(), 1);
        let rest = s.pending(&d1, first[0].0, 10, 0).unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].1.id, b64(&ids[6]));
        assert!(s.pending(&d1, rest[0].0, 10, 0).unwrap().is_empty());
        assert!(s.pending(&d1, u64::MAX, 10, 0).unwrap().is_empty());
        // Expired messages are not handed out, even before the sweep has removed them.
        assert_eq!(s.pending(&d1, 0, 10, 3).unwrap().len(), 1);
        assert_eq!(s.pending(&d1, 0, 10, 4).unwrap()[0].1.id, b64(&ids[6]));
        assert!(s.pending(&d1, 0, 10, 5).unwrap().is_empty());
        assert_counters_exact(&s);
        // Expiry empties everything, counters included.
        let (msgs, _) = s.sweep(10_000, 5_000, i64::MAX).unwrap();
        assert_eq!(msgs, 4);
        assert!(held_ids(&s, &d1).is_empty() && held_ids(&s, &d2).is_empty());
        let tx = s.db.begin_read().unwrap();
        assert_eq!(tx.open_table(SENDER_COUNTS).unwrap().len().unwrap(), 0);
        assert_eq!(tx.open_table(SENDER_BYTES).unwrap().len().unwrap(), 0);
        assert_eq!(tx.open_table(QUEUE_IDS).unwrap().len().unwrap(), 0);
        assert_eq!(s.stats().unwrap().2, 0);
    }

    /// A stale second device (old install) used to fill up and then fail every send to that
    /// account, and every send from it (the copy to its own old device).
    #[test]
    fn stale_device_never_blocks_sends() {
        let (_d, s) = tmp();
        let (u, a) = ([9u8; 16], [1u8; 16]);
        let (live, dead) = (dev(&s, &u, 1), dev(&s, &u, 2));
        for i in 0..250u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let held = s
                .enqueue(
                    &[live, dead],
                    &msg(&id, &a, i as i64),
                    &id,
                    &a,
                    QueueLimits::counts(1000, 100),
                )
                .unwrap();
            assert_eq!(held, vec![live, dead]);
            s.ack(&live, &[id]).unwrap();
        }
        assert!(held_ids(&s, &live).is_empty());
        let dead_q = s.pending(&dead, 0, 1000, 0).unwrap();
        assert_eq!(dead_q.len(), 100);
        assert_eq!(dead_q[0].1.ts, 150, "keeps the newest 100");
        assert_counters_exact(&s);
    }

    /// Audit finding 9: ten accounts sending 100 messages each used to fill a device's queue
    /// and keep everyone else out for a week.
    #[test]
    fn a_few_accounts_cannot_block_a_queue() {
        let (_d, s) = tmp();
        let u = [9u8; 16];
        let d = dev(&s, &u, 1);
        let l = QueueLimits::counts(50, 10);
        let mut n = 0u32;
        let mut send = |from: u8| {
            n += 1;
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            let sender = [from; 16];
            s.enqueue(&[d], &msg(&id, &sender, n as i64), &id, &sender, l)
                .unwrap()
        };
        for attacker in 1..=5u8 {
            for _ in 0..10 {
                assert_eq!(send(attacker).len(), 1);
            }
        }
        // The queue is full of the attackers' messages. A friend still gets through, twice.
        assert_eq!(send(100).len(), 1);
        assert_eq!(send(100).len(), 1);
        let q = s.pending(&d, 0, 1000, 0).unwrap();
        assert_eq!(q.len(), 50);
        let friend = relay_protocol::format_uuid(&[100u8; 16]);
        assert_eq!(q.iter().filter(|(_, m)| m.from == friend).count(), 2);
        assert_counters_exact(&s);
    }

    #[test]
    fn byte_limits_per_sender_and_in_total() {
        let (_d, s) = tmp();
        let (u, a, b) = ([9u8; 16], [1u8; 16], [2u8; 16]);
        let d = dev(&s, &u, 1);
        let one = serde_json::to_vec(&msg(&[0; 16], &a, 0)).unwrap().len() as u64;
        let l = QueueLimits {
            per_device: 1000,
            per_sender: 1000,
            sender_bytes: one * 2,
            total_bytes: one * 3,
        };
        let id = |n: u8| [n; 16];
        s.enqueue(&[d], &msg(&id(1), &a, 0), &id(1), &a, l).unwrap();
        s.enqueue(&[d], &msg(&id(2), &a, 0), &id(2), &a, l).unwrap();
        // The sender is at its own limit; nothing of the refused message is kept.
        assert!(matches!(
            s.enqueue(&[d], &msg(&id(3), &a, 0), &id(3), &a, l),
            Err(StoreError::SenderFull)
        ));
        s.enqueue(&[d], &msg(&id(4), &b, 0), &id(4), &b, l).unwrap();
        assert!(matches!(
            s.enqueue(&[d], &msg(&id(5), &b, 0), &id(5), &b, l),
            Err(StoreError::StorageFull)
        ));
        assert_eq!(held_ids(&s, &d).len(), 3);
        assert_eq!(s.stats().unwrap().2, one * 3);
        assert_counters_exact(&s);
        // Delivery frees the room again.
        s.ack(&d, &[id(1)]).unwrap();
        s.enqueue(&[d], &msg(&id(5), &b, 0), &id(5), &b, l).unwrap();
    }

    /// A message that arrives while its target device is being revoked must not bring that
    /// device's queue back.
    #[test]
    fn nothing_is_queued_for_a_removed_device() {
        let (_d, s) = tmp();
        let (u, a) = ([9u8; 16], [1u8; 16]);
        let (keep, gone) = (dev(&s, &u, 1), dev(&s, &u, 2));
        let l = QueueLimits::counts(10, 10);
        s.enqueue(&[keep, gone], &msg(&[1; 16], &a, 0), &[1; 16], &a, l)
            .unwrap();
        // Logging in on device 1 revokes device 2.
        let b = Bundle::create(&DeviceKeys::generate(), &u, 0, None).unwrap();
        s.login(&u, "Owner", &b, &[1; 16], false, &[[2; 16]], 0, i64::MAX, 8)
            .unwrap();
        assert!(!s.device_exists(&u, &[2; 16]).unwrap());
        assert!(held_ids(&s, &gone).is_empty());
        assert_eq!(
            s.enqueue(&[keep, gone], &msg(&[2; 16], &a, 0), &[2; 16], &a, l)
                .unwrap(),
            vec![keep]
        );
        assert!(held_ids(&s, &gone).is_empty());
        // A device that never existed gets nothing either.
        assert!(s
            .enqueue(
                &[devkey(&[7; 16], &[7; 16])],
                &msg(&[3; 16], &a, 0),
                &[3; 16],
                &a,
                l
            )
            .unwrap()
            .is_empty());
        assert_counters_exact(&s);
    }

    /// Audit finding 10: a bot that stays connected for more than 30 days was deleted while
    /// still online, because "last seen" only changed at login.
    #[test]
    fn connected_devices_do_not_expire() {
        let (_d, s) = tmp();
        let u = [9u8; 16];
        let (online, offline) = (dev(&s, &u, 1), dev(&s, &u, 2));
        let day = 86_400_000i64;
        // 40 days later, with the usual keep-alive for the connected device.
        s.touch(&[online], 40 * day).unwrap();
        let (_, dead) = s.sweep(40 * day, 7 * day, 30 * day).unwrap();
        assert_eq!(dead, vec![(u, [2u8; 16])]);
        assert!(s.device_exists(&u, &[1; 16]).unwrap());
        assert!(!s.device_exists(&u, &[2; 16]).unwrap());
        let _ = offline;
    }

    #[test]
    fn counters_are_rebuilt_when_the_database_opens() {
        let path = std::env::temp_dir().join(format!(
            "relay-store-{}",
            b64(&relay_protocol::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&path).unwrap();
        let _d = Dir(path.clone());
        let (u, a) = ([9u8; 16], [1u8; 16]);
        let body_len;
        {
            let s = Store::open(&path.join("t.redb")).unwrap();
            let d = dev(&s, &u, 1);
            s.enqueue(
                &[d],
                &msg(&[1; 16], &a, 0),
                &[1; 16],
                &a,
                QueueLimits::counts(10, 10),
            )
            .unwrap();
            body_len = s.stats().unwrap().2;
            // An older version kept no byte counters: simulate that.
            let tx = s.db.begin_write().unwrap();
            tx.open_table(SENDER_BYTES)
                .unwrap()
                .retain(|_, _| false)
                .unwrap();
            tx.open_table(META).unwrap().remove("queue_bytes").unwrap();
            tx.commit().unwrap();
            assert_eq!(s.stats().unwrap().2, 0);
        }
        let s = Store::open(&path.join("t.redb")).unwrap();
        assert!(body_len > 0);
        assert_eq!(s.stats().unwrap(), (1, 1, body_len));
    }
}

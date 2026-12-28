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
    #[error("queue full")]
    QueueFull,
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
        tx.open_table(META)?;
        tx.commit()?;
        Ok(Self { db })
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
    /// A sender who already has `max_per_sender` messages waiting for a device loses their own
    /// oldest one there, so a device that never comes back (an old install) cannot block that
    /// sender. A device with `max_per_device` messages from others is skipped. Re-sending the
    /// same message id to a device is a no-op that still counts as held.
    pub fn enqueue(
        &self,
        targets: &[DevKey],
        msg: &QueuedMsg,
        message_id: &MessageId,
        sender: &Uuid,
        max_per_device: u64,
        max_per_sender: u64,
    ) -> Result<Vec<DevKey>> {
        let tx = self.db.begin_write()?;
        let mut held = Vec::with_capacity(targets.len());
        {
            let mut queue = tx.open_table(QUEUE)?;
            let mut ids = tx.open_table(QUEUE_IDS)?;
            let mut counts = tx.open_table(SENDER_COUNTS)?;
            let mut meta = tx.open_table(META)?;
            let mut seq = meta.get("seq")?.map(|v| v.value()).unwrap_or(0);
            let body = serde_json::to_vec(msg)?;
            let sender_str = msg.from.as_str();
            for dk in targets {
                if ids.get(idkey(dk, message_id).as_slice())?.is_some() {
                    held.push(*dk);
                    continue;
                }
                let sk = senderkey(dk, sender);
                let mut from_sender = counts.get(sk.as_slice())?.map(|v| v.value()).unwrap_or(0);
                if from_sender >= max_per_sender {
                    // Drop this sender's oldest messages for the device until one slot is free.
                    let mut drop: Vec<(Vec<u8>, String)> = Vec::new();
                    for item in
                        queue.range(qkey(dk, 0).as_slice()..=qkey(dk, u64::MAX).as_slice())?
                    {
                        if from_sender - (drop.len() as u64) < max_per_sender {
                            break;
                        }
                        let (k, v) = item?;
                        if let Ok(m) = serde_json::from_slice::<QueuedMsg>(v.value()) {
                            if m.from == sender_str {
                                drop.push((k.value().to_vec(), m.id));
                            }
                        }
                    }
                    for (k, id) in &drop {
                        queue.remove(k.as_slice())?;
                        if let Ok(id) = relay_protocol::unb64_fixed::<16>(id, "id") {
                            ids.remove(idkey(dk, &id).as_slice())?;
                        }
                    }
                    from_sender = from_sender.saturating_sub(drop.len() as u64);
                    if from_sender >= max_per_sender {
                        continue;
                    }
                }
                let total = queue
                    .range(qkey(dk, 0).as_slice()..=qkey(dk, u64::MAX).as_slice())?
                    .count() as u64;
                if total >= max_per_device {
                    if from_sender == 0 {
                        counts.remove(sk.as_slice())?;
                    } else {
                        counts.insert(sk.as_slice(), from_sender)?;
                    }
                    continue;
                }
                seq += 1;
                queue.insert(qkey(dk, seq).as_slice(), body.as_slice())?;
                ids.insert(idkey(dk, message_id).as_slice(), seq)?;
                counts.insert(sk.as_slice(), from_sender + 1)?;
                held.push(*dk);
            }
            meta.insert("seq", seq)?;
        }
        tx.commit()?;
        Ok(held)
    }

    /// Everything queued for a device, oldest first.
    pub fn pending(&self, dk: &DevKey, limit: usize) -> Result<Vec<QueuedMsg>> {
        let tx = self.db.begin_read()?;
        let queue = tx.open_table(QUEUE)?;
        let mut out = Vec::new();
        for item in queue
            .range(qkey(dk, 0).as_slice()..=qkey(dk, u64::MAX).as_slice())?
            .take(limit)
        {
            let (_, v) = item?;
            out.push(serde_json::from_slice(v.value())?);
        }
        Ok(out)
    }

    pub fn ack(&self, dk: &DevKey, message_ids: &[MessageId]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut queue = tx.open_table(QUEUE)?;
            let mut ids = tx.open_table(QUEUE_IDS)?;
            let mut counts = tx.open_table(SENDER_COUNTS)?;
            for id in message_ids {
                let Some(seq) = ids.remove(idkey(dk, id).as_slice())?.map(|v| v.value()) else {
                    continue;
                };
                let removed = queue
                    .remove(qkey(dk, seq).as_slice())?
                    .map(|v| v.value().to_vec());
                if let Some(body) = removed {
                    decrement_sender(&mut counts, dk, &body)?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes expired messages and devices. Returns (messages, devices) removed.
    pub fn sweep(
        &self,
        now: i64,
        message_ttl_ms: i64,
        device_ttl_ms: i64,
    ) -> Result<(usize, usize)> {
        let tx = self.db.begin_write()?;
        let mut msgs = 0;
        {
            let mut queue = tx.open_table(QUEUE)?;
            let mut ids = tx.open_table(QUEUE_IDS)?;
            let mut counts = tx.open_table(SENDER_COUNTS)?;
            let mut expired: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for item in queue.iter()? {
                let (k, v) = item?;
                let m: QueuedMsg = serde_json::from_slice(v.value())?;
                if now - m.ts > message_ttl_ms {
                    expired.push((k.value().to_vec(), v.value().to_vec()));
                }
            }
            for (k, body) in expired {
                let dk: DevKey = k[..32].try_into().expect("32 bytes");
                queue.remove(k.as_slice())?;
                if let Ok(m) = serde_json::from_slice::<QueuedMsg>(&body) {
                    if let Ok(id) = relay_protocol::unb64_fixed::<16>(&m.id, "id") {
                        ids.remove(idkey(&dk, &id).as_slice())?;
                    }
                }
                decrement_sender(&mut counts, &dk, &body)?;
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
        Ok((msgs, dead.len()))
    }

    pub fn stats(&self) -> Result<(u64, u64)> {
        let tx = self.db.begin_read()?;
        Ok((
            tx.open_table(ACCOUNTS)?.len()?,
            tx.open_table(QUEUE)?.len()?,
        ))
    }
}

fn decrement_sender(counts: &mut redb::Table<&[u8], u64>, dk: &DevKey, body: &[u8]) -> Result<()> {
    let Ok(m) = serde_json::from_slice::<QueuedMsg>(body) else {
        return Ok(());
    };
    let Ok(sender) = parse_uuid(&m.from) else {
        return Ok(());
    };
    let sk = senderkey(dk, &sender);
    let n = counts.get(sk.as_slice())?.map(|v| v.value()).unwrap_or(0);
    if n <= 1 {
        counts.remove(sk.as_slice())?;
    } else {
        counts.insert(sk.as_slice(), n - 1)?;
    }
    Ok(())
}

/// Removes a device's queue and its ownership record. Only ever called for the owning account.
fn forget_device(tx: &redb::WriteTransaction, uuid: &Uuid, device: &DeviceId) -> Result<()> {
    let dk = devkey(uuid, device);
    let mut queue = tx.open_table(QUEUE)?;
    let mut ids = tx.open_table(QUEUE_IDS)?;
    let mut counts = tx.open_table(SENDER_COUNTS)?;
    let mut owners = tx.open_table(DEVICE_OWNERS)?;
    queue.retain_in(
        qkey(&dk, 0).as_slice()..=qkey(&dk, u64::MAX).as_slice(),
        |_, _| false,
    )?;
    let mut lo = [0u8; 48];
    lo[..32].copy_from_slice(&dk);
    let mut hi = [0xffu8; 48];
    hi[..32].copy_from_slice(&dk);
    ids.retain_in(lo.as_slice()..=hi.as_slice(), |_, _| false)?;
    counts.retain_in(lo.as_slice()..=hi.as_slice(), |_, _| false)?;
    let owned_by_me = owners
        .get(device.as_slice())?
        .map(|v| v.value() == uuid.as_slice())
        .unwrap_or(false);
    if owned_by_me {
        owners.remove(device.as_slice())?;
    }
    Ok(())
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
            10,
            10,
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
        assert_eq!(s.pending(&devkey(&alice, &k.device), 10).unwrap().len(), 1);
    }

    #[test]
    fn queue_enqueue_ack_dedupe_and_limits() {
        let (_d, s) = tmp();
        let (u, a, b, c) = ([9u8; 16], [1u8; 16], [2u8; 16], [3u8; 16]);
        let (d1, d2) = (devkey(&u, &[1u8; 16]), devkey(&u, &[2u8; 16]));
        let ids: Vec<MessageId> = (1..=9u8).map(|i| [i; 16]).collect();
        let held_ids = |d: &DevKey| -> Vec<String> {
            s.pending(d, 100)
                .unwrap()
                .into_iter()
                .map(|m| m.id)
                .collect()
        };
        assert_eq!(
            s.enqueue(&[d1, d2], &msg(&ids[0], &a, 0), &ids[0], &a, 3, 2)
                .unwrap(),
            vec![d1, d2]
        );
        // Duplicate: nothing new is queued, but the device still holds it.
        assert_eq!(
            s.enqueue(&[d1], &msg(&ids[0], &a, 0), &ids[0], &a, 3, 2)
                .unwrap(),
            vec![d1]
        );
        assert_eq!(s.pending(&d1, 100).unwrap().len(), 1);
        s.enqueue(&[d1], &msg(&ids[1], &a, 1), &ids[1], &a, 3, 2)
            .unwrap();
        // Sender `a` is at its quota for d1: its own oldest message makes room.
        assert_eq!(
            s.enqueue(&[d1], &msg(&ids[2], &a, 2), &ids[2], &a, 3, 2)
                .unwrap(),
            vec![d1]
        );
        assert_eq!(held_ids(&d1), vec![b64(&ids[1]), b64(&ids[2])]);
        // Another sender fills the device total; a third sender is then skipped for d1 only.
        s.enqueue(&[d1], &msg(&ids[3], &b, 2), &ids[3], &b, 3, 2)
            .unwrap();
        assert_eq!(
            s.enqueue(&[d1, d2], &msg(&ids[4], &c, 2), &ids[4], &c, 3, 2)
                .unwrap(),
            vec![d2]
        );
        assert_eq!(s.pending(&d1, 100).unwrap().len(), 3);
        // `a` evicting its own oldest still works on a full device; nobody else's message goes.
        s.enqueue(&[d1], &msg(&ids[5], &a, 3), &ids[5], &a, 3, 2)
            .unwrap();
        assert_eq!(
            held_ids(&d1),
            vec![b64(&ids[2]), b64(&ids[3]), b64(&ids[5])]
        );
        // Acking frees quota and keeps the per-sender counts in step.
        s.ack(&d1, &[ids[2], ids[5]]).unwrap();
        assert_eq!(held_ids(&d1), vec![b64(&ids[3])]);
        s.enqueue(&[d1], &msg(&ids[6], &a, 4), &ids[6], &a, 3, 2)
            .unwrap();
        s.enqueue(&[d1], &msg(&ids[7], &a, 5), &ids[7], &a, 3, 2)
            .unwrap();
        assert_eq!(s.pending(&d1, 100).unwrap().len(), 3);
        // Expiry.
        let (msgs, _) = s.sweep(10_000, 5_000, i64::MAX).unwrap();
        assert_eq!(msgs, 5);
        assert!(s.pending(&d1, 100).unwrap().is_empty());
        assert!(s.pending(&d2, 100).unwrap().is_empty());
        let tx = s.db.begin_read().unwrap();
        assert_eq!(tx.open_table(SENDER_COUNTS).unwrap().len().unwrap(), 0);
        assert_eq!(tx.open_table(QUEUE_IDS).unwrap().len().unwrap(), 0);
    }

    /// A stale second device (old install) used to fill up and then fail every send to that
    /// account, and every send from it (the copy to its own old device).
    #[test]
    fn stale_device_never_blocks_sends() {
        let (_d, s) = tmp();
        let (u, a) = ([9u8; 16], [1u8; 16]);
        let (live, dead) = (devkey(&u, &[1u8; 16]), devkey(&u, &[2u8; 16]));
        for i in 0..250u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let held = s
                .enqueue(&[live, dead], &msg(&id, &a, i as i64), &id, &a, 1000, 100)
                .unwrap();
            assert_eq!(held, vec![live, dead]);
            s.ack(&live, &[id]).unwrap();
        }
        assert_eq!(s.pending(&live, 1000).unwrap().len(), 0);
        let dead_q = s.pending(&dead, 1000).unwrap();
        assert_eq!(dead_q.len(), 100);
        assert_eq!(dead_q[0].ts, 150, "keeps the newest 100");
    }
}

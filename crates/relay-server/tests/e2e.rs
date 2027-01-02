//! End-to-end tests: a real relay (with the fake Mojang) on a random port, real clients.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use relay_client::{Client, ClientError, ConnectOptions, Endpoints, Event, Pins};
use relay_protocol::device::DeviceKeys;
use relay_protocol::messages::{ClientMsg, ErrorCode, ServerMsg};
use relay_protocol::{b64, random_bytes};
use relay_server::config::Config;
use tokio::sync::mpsc::Receiver;
use tokio_tungstenite::tungstenite::Message;

struct Relay {
    url: String,
    port: u16,
    _dir: TempDir,
}

struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn start_relay(limits: &str) -> Relay {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = std::env::temp_dir().join(format!("relay-e2e-{}", b64(&random_bytes::<8>())));
    let base = format!("http://{addr}/fake-mojang");
    let config: Config = toml::from_str(&format!(
        "public_host = \"127.0.0.1\"\nlisten = \"{addr}\"\ndata_dir = {:?}\n[mojang]\nsession_url = \"{base}\"\nservices_url = \"{base}\"\n[limits]\n{limits}\n",
        dir.display().to_string()
    ))
    .unwrap();
    let fake = relay_server::mojang::fake::FakeMojang::new();
    let extra = axum::Router::new().nest("/fake-mojang", fake.router());
    let state = relay_server::build_state(config).unwrap();
    tokio::spawn(relay_server::serve_on(listener, state, Some(extra)));
    Relay {
        url: format!("ws://{addr}/ws"),
        port: addr.port(),
        _dir: TempDir(dir),
    }
}

async fn connect(
    relay: &Relay,
    name: &str,
    keys: &DeviceKeys,
) -> Result<(Client, Receiver<Event>), ClientError> {
    connect_with(relay, &relay.url, name, keys, vec![]).await
}

async fn connect_with(
    relay: &Relay,
    url: &str,
    name: &str,
    keys: &DeviceKeys,
    revoke: Vec<String>,
) -> Result<(Client, Receiver<Event>), ClientError> {
    let mut endpoints = Endpoints::dev(url);
    // The fake Mojang always lives on the relay's real address.
    let base = format!("http://127.0.0.1:{}/fake-mojang", relay.port);
    endpoints.session_url = base.clone();
    endpoints.services_url = base;
    Client::connect(ConnectOptions {
        endpoints,
        access_token: format!("dev:{name}"),
        keys: DeviceKeys::from_stored(&keys.to_stored()).unwrap(),
        pins: Pins::default(),
        pins_path: None,
        seen_path: None,
        new_device: true,
        revoke,
    })
    .await
}

/// Next chat message, skipping notices and presence.
async fn next_message(rx: &mut Receiver<Event>) -> Event {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("timed out")
            .expect("closed");
        if matches!(ev, Event::Message { .. }) {
            return ev;
        }
    }
}

async fn next_presence(rx: &mut Receiver<Event>) -> (String, bool) {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("timed out")
            .expect("closed");
        if let Event::Presence { uuid, online } = ev {
            return (uuid, online);
        }
    }
}

async fn assert_no_message(rx: &mut Receiver<Event>) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, rx.recv()).await {
        assert!(
            !matches!(ev, Event::Message { .. }),
            "unexpected message: {ev:?}"
        );
    }
}

#[tokio::test]
async fn two_players_exchange_verified_messages() {
    let relay = start_relay("").await;
    let (ak, bk) = (DeviceKeys::generate(), DeviceKeys::generate());
    let (alice, _arx) = connect(&relay, "Alice", &ak).await.unwrap();
    let (bob, mut brx) = connect(&relay, "Bob_2b", &bk).await.unwrap();
    assert!(
        alice.verified() && bob.verified(),
        "fake Mojang issues certificates, so devices are verified"
    );

    let report = alice
        .send_text("bob_2b", "can you load my pearl?")
        .await
        .unwrap();
    assert_eq!(report.online, 1);
    match next_message(&mut brx).await {
        Event::Message {
            from_name,
            text,
            warning,
            from_self,
            ..
        } => {
            assert_eq!(from_name, "Alice");
            assert_eq!(text, "can you load my pearl?");
            assert_eq!(warning, None);
            assert!(!from_self);
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn offline_messages_wait_and_are_delivered_once() {
    let relay = start_relay("").await;
    let (ak, bk) = (DeviceKeys::generate(), DeviceKeys::generate());
    let (alice, _arx) = connect(&relay, "Alice", &ak).await.unwrap();
    let (bob, _brx) = connect(&relay, "Bob", &bk).await.unwrap(); // registers Bob's device
    bob.close().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let report = alice.send_text("Bob", "you there?").await.unwrap();
    assert_eq!(report.online, 0);

    let (bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    match next_message(&mut brx).await {
        Event::Message { text, .. } => assert_eq!(text, "you there?"),
        _ => unreachable!(),
    }
    tokio::time::sleep(Duration::from_millis(300)).await; // let the ack arrive
    bob.close().await;
    drop(brx);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (_bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    assert_no_message(&mut brx).await;
}

#[tokio::test]
async fn second_device_sees_sent_messages() {
    let relay = start_relay("").await;
    let (a1, a2, bk) = (
        DeviceKeys::generate(),
        DeviceKeys::generate(),
        DeviceKeys::generate(),
    );
    let (alice1, _r1) = connect(&relay, "Alice", &a1).await.unwrap();
    let (_alice2, mut r2) = connect(&relay, "Alice", &a2).await.unwrap();
    let (_bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    alice1.send_text("Bob", "hi").await.unwrap();
    match next_message(&mut r2).await {
        Event::Message {
            text, from_self, ..
        } => {
            assert_eq!(text, "hi");
            assert!(from_self);
        }
        _ => unreachable!(),
    }
    assert!(matches!(
        next_message(&mut brx).await,
        Event::Message { .. }
    ));
}

#[tokio::test]
async fn login_proof_is_bound_to_the_relay_hostname() {
    let relay = start_relay("").await;
    // Same relay, but reached as "localhost": the client binds its proof to "localhost",
    // the relay checks against "127.0.0.1", so Mojang does not confirm it.
    let url = format!("ws://localhost:{}/ws", relay.port);
    let err = connect_with(&relay, &url, "Alice", &DeviceKeys::generate(), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Relay {
                code: ErrorCode::AuthFailed,
                ..
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn presence_updates() {
    let relay = start_relay("").await;
    let (ak, bk) = (DeviceKeys::generate(), DeviceKeys::generate());
    let (alice, arx) = connect(&relay, "Alice", &ak).await.unwrap();
    let alice_uuid = alice.uuid();
    alice.close().await;
    drop(arx);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    bob.watch(vec![alice_uuid.clone()]).await.unwrap();
    assert_eq!(next_presence(&mut brx).await, (alice_uuid.clone(), false));
    let (alice, arx) = connect(&relay, "Alice", &ak).await.unwrap();
    assert_eq!(next_presence(&mut brx).await, (alice_uuid.clone(), true));
    alice.close().await;
    drop(arx);
    assert_eq!(next_presence(&mut brx).await, (alice_uuid, false));
}

#[tokio::test]
async fn device_limit_and_revocation() {
    let relay = start_relay("devices_per_account = 2").await;
    let keys: Vec<DeviceKeys> = (0..3).map(|_| DeviceKeys::generate()).collect();
    connect(&relay, "Alice", &keys[0]).await.unwrap();
    connect(&relay, "Alice", &keys[1]).await.unwrap();
    let err = connect(&relay, "Alice", &keys[2]).await.unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Relay {
                code: ErrorCode::TooManyDevices,
                ..
            }
        ),
        "{err:?}"
    );
    let (c, _rx) = connect_with(
        &relay,
        &relay.url,
        "Alice",
        &keys[2],
        vec![b64(&keys[0].device)],
    )
    .await
    .unwrap();
    let me = c.lookup(&c.uuid()).await.unwrap();
    assert_eq!(me.devices.len(), 2);
    assert!(me.devices.iter().all(|d| d.bundle.device != keys[0].device));
}

#[tokio::test]
async fn unknown_player_and_untrusted_devices() {
    let relay = start_relay("").await;
    let (alice, _arx) = connect(&relay, "Alice", &DeviceKeys::generate())
        .await
        .unwrap();
    let err = alice.send_text("Nobody", "hi").await.unwrap_err();
    assert!(
        matches!(
            err,
            ClientError::Relay {
                code: ErrorCode::NotFound,
                ..
            }
        ),
        "{err:?}"
    );
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn raw(relay: &Relay) -> Ws {
    tokio_tungstenite::connect_async(relay.url.as_str())
        .await
        .unwrap()
        .0
}

async fn recv(ws: &mut Ws) -> ServerMsg {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            Message::Text(t) => return serde_json::from_str(t.as_str()).unwrap(),
            Message::Close(_) => panic!("closed"),
            _ => continue,
        }
    }
}

async fn send(ws: &mut Ws, m: &ClientMsg) {
    ws.send(Message::Text(serde_json::to_string(m).unwrap().into()))
        .await
        .unwrap();
}

#[tokio::test]
async fn requests_before_login_are_refused() {
    let relay = start_relay("").await;
    let mut ws = raw(&relay).await;
    assert!(matches!(recv(&mut ws).await, ServerMsg::Hello { .. }));
    send(
        &mut ws,
        &ClientMsg::Keys {
            rid: None,
            user: "Alice".into(),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut ws).await,
        ServerMsg::Error {
            code: ErrorCode::NotAuthenticated,
            ..
        }
    ));
    ws.send(Message::Text("not json".into())).await.unwrap();
    assert!(matches!(
        recv(&mut ws).await,
        ServerMsg::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
}

#[tokio::test]
async fn login_without_mojang_join_fails() {
    let relay = start_relay("").await;
    let mut ws = raw(&relay).await;
    let ServerMsg::Hello { .. } = recv(&mut ws).await else {
        panic!()
    };
    let keys = DeviceKeys::generate();
    let uuid = relay_server::mojang::fake::dev_uuid("Alice");
    let bundle =
        relay_protocol::bundle::Bundle::create(&keys, &uuid, relay_server::now_ms(), None).unwrap();
    send(
        &mut ws,
        &ClientMsg::Auth {
            username: "Alice".into(),
            bundle,
            revoke: vec![],
        },
    )
    .await;
    assert!(matches!(
        recv(&mut ws).await,
        ServerMsg::Error {
            code: ErrorCode::AuthFailed,
            ..
        }
    ));
}

#[tokio::test]
async fn browsers_are_refused() {
    let relay = start_relay("").await;
    let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
        relay.url.as_str(),
    )
    .unwrap();
    req.headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    let err = tokio_tungstenite::connect_async(req).await.unwrap_err();
    assert!(err.to_string().contains("403"), "{err}");
}

/// Logs in over a raw socket, the way a client does, so tests can send hand-made requests.
async fn raw_login(relay: &Relay, name: &str, keys: &DeviceKeys) -> Ws {
    let (ws, reply) = raw_login_reply(relay, name, keys).await;
    assert!(matches!(reply, ServerMsg::Ready { .. }), "{reply:?}");
    ws
}

async fn raw_login_reply(relay: &Relay, name: &str, keys: &DeviceKeys) -> (Ws, ServerMsg) {
    let mut ws = raw(relay).await;
    let ServerMsg::Hello { nonce, .. } = recv(&mut ws).await else {
        panic!("no hello")
    };
    let nonce: [u8; 32] = relay_protocol::unb64_fixed(&nonce, "nonce").unwrap();
    let uuid = relay_server::mojang::fake::dev_uuid(name);
    let bundle =
        relay_protocol::bundle::Bundle::create(keys, &uuid, relay_server::now_ms(), None).unwrap();
    let sid = relay_protocol::auth::server_id(
        "127.0.0.1",
        &nonce,
        &relay_protocol::auth::device_fingerprint(&keys.ik_sig_public()),
    );
    let status = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{}/fake-mojang/session/minecraft/join", relay.port))
        .json(&serde_json::json!({"accessToken": format!("dev:{name}"), "selectedProfile": relay_protocol::format_uuid_plain(&uuid), "serverId": sid}))
        .send()
        .await
        .unwrap()
        .status();
    assert!(status.is_success());
    send(
        &mut ws,
        &ClientMsg::Auth {
            username: name.into(),
            bundle,
            revoke: vec![],
        },
    )
    .await;
    let reply = recv(&mut ws).await;
    (ws, reply)
}

#[tokio::test]
async fn envelope_to_foreign_device_is_rejected() {
    let relay = start_relay("").await;
    let (ak, bk) = (DeviceKeys::generate(), DeviceKeys::generate());
    let (_alice, _arx) = connect(&relay, "Alice", &ak).await.unwrap();
    let mut bob = raw_login(&relay, "Bob", &bk).await;
    let alice_uuid = relay_server::mojang::fake::dev_uuid("Alice");
    let bob_uuid = relay_server::mojang::fake::dev_uuid("Bob");
    let stranger = DeviceKeys::generate();
    let party = |k: &DeviceKeys| relay_protocol::envelope::Party {
        uuid: alice_uuid,
        device: k.device,
        ik_dh: k.ik_dh_public(),
    };
    let id = random_bytes::<16>();

    // An extra entry for a device that is not Alice's (or Bob's) must be refused.
    let env =
        relay_protocol::envelope::seal(&bk, &bob_uuid, &[party(&ak), party(&stranger)], &id, b"x")
            .unwrap();
    let m = ClientMsg::Send {
        rid: Some("1".into()),
        to: relay_protocol::format_uuid(&alice_uuid),
        id: b64(&id),
        env: b64(&env.encode()),
    };
    send(&mut bob, &m).await;
    assert!(matches!(
        recv(&mut bob).await,
        ServerMsg::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));

    // Claiming to send from another device is refused.
    let env =
        relay_protocol::envelope::seal(&stranger, &bob_uuid, &[party(&ak)], &id, b"x").unwrap();
    let m = ClientMsg::Send {
        rid: Some("2".into()),
        to: relay_protocol::format_uuid(&alice_uuid),
        id: b64(&id),
        env: b64(&env.encode()),
    };
    send(&mut bob, &m).await;
    assert!(matches!(
        recv(&mut bob).await,
        ServerMsg::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));

    // A correct envelope is accepted.
    let env = relay_protocol::envelope::seal(&bk, &bob_uuid, &[party(&ak)], &id, b"x").unwrap();
    let m = ClientMsg::Send {
        rid: Some("3".into()),
        to: relay_protocol::format_uuid(&alice_uuid),
        id: b64(&id),
        env: b64(&env.encode()),
    };
    send(&mut bob, &m).await;
    assert!(matches!(
        recv(&mut bob).await,
        ServerMsg::Sent { online: 1, .. }
    ));
}

#[tokio::test]
async fn rate_limit_applies() {
    let relay = start_relay("requests_per_second = 1\nrequest_burst = 3").await;
    let mut ws = raw_login(&relay, "Alice", &DeviceKeys::generate()).await;
    for _ in 0..3 {
        send(
            &mut ws,
            &ClientMsg::Keys {
                rid: None,
                user: "Alice".into(),
            },
        )
        .await;
    }
    let mut limited = false;
    for _ in 0..6 {
        send(
            &mut ws,
            &ClientMsg::Keys {
                rid: None,
                user: "Alice".into(),
            },
        )
        .await;
    }
    for _ in 0..9 {
        if let ServerMsg::Error {
            code: ErrorCode::RateLimited,
            ..
        } = recv(&mut ws).await
        {
            limited = true;
        }
    }
    assert!(limited);
}

#[tokio::test]
async fn rate_limit_refusals_name_the_request() {
    let relay = start_relay("requests_per_second = 1\nrequest_burst = 2").await;
    let mut ws = raw_login(&relay, "Alice", &DeviceKeys::generate()).await;
    for i in 0..6 {
        send(
            &mut ws,
            &ClientMsg::Keys {
                rid: Some(format!("r{i}")),
                user: "Alice".into(),
            },
        )
        .await;
    }
    // Every request gets an answer with its own id, refused or not: a client must never be
    // left waiting for a reply to a request the relay dropped.
    let mut refused = 0;
    for i in 0..6 {
        match recv(&mut ws).await {
            ServerMsg::Error {
                rid,
                code: ErrorCode::RateLimited,
                ..
            } => {
                assert_eq!(rid, Some(format!("r{i}")));
                refused += 1;
            }
            ServerMsg::Keys { rid, .. } => assert_eq!(rid, Some(format!("r{i}"))),
            other => panic!("unexpected reply: {other:?}"),
        }
    }
    assert!(refused > 0);
}

/// A device that comes back after a while gets its whole backlog at the normal request limits.
/// The client asks for the sender's keys and confirms every message, so receiving costs two
/// frames per message; the relay must not count those against the client.
#[tokio::test]
async fn backlog_is_received_at_default_request_limits() {
    const SENDERS: usize = 12;
    const EACH: usize = 5;
    let relay = start_relay("logins_per_ip_per_minute = 100").await;
    let bk = DeviceKeys::generate();
    {
        let (bob, _brx) = connect(&relay, "Bob", &bk).await.unwrap();
        bob.close().await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for s in 0..SENDERS {
        let (sender, _rx) = connect(&relay, &format!("Sender{s}"), &DeviceKeys::generate())
            .await
            .unwrap();
        for i in 0..EACH {
            let r = sender.send_text("Bob", &format!("{s}/{i}")).await.unwrap();
            assert_eq!(r.online, 0);
        }
        sender.close().await;
    }
    let (_bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    let started = std::time::Instant::now();
    for _ in 0..SENDERS * EACH {
        match next_message(&mut brx).await {
            Event::Message { .. } => {}
            other => panic!("unexpected event: {other:?}"),
        }
    }
    // Far below what the plain limit (20 frames, then 10 a second) would allow for 120 frames.
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "backlog took {:?}",
        started.elapsed()
    );
    assert_no_message(&mut brx).await;
}

/// Only a sender's newest messages wait for an offline device (10 by default).
#[tokio::test]
async fn only_the_newest_messages_of_a_sender_wait() {
    let relay = start_relay("requests_per_second = 1000\nrequest_burst = 1000").await;
    let bk = DeviceKeys::generate();
    {
        let (bob, _brx) = connect(&relay, "Bob", &bk).await.unwrap();
        bob.close().await;
    }
    let (alice, _arx) = connect(&relay, "Alice", &DeviceKeys::generate())
        .await
        .unwrap();
    let (carol, _crx) = connect(&relay, "Carol", &DeviceKeys::generate())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for i in 0..15 {
        alice.send_text("Bob", &format!("a{i}")).await.unwrap();
    }
    carol.send_text("Bob", "c0").await.unwrap();
    let (_bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    let mut got = Vec::new();
    for _ in 0..11 {
        match next_message(&mut brx).await {
            Event::Message { text, .. } => got.push(text),
            _ => unreachable!(),
        }
    }
    let mut want: Vec<String> = (5..15).map(|i| format!("a{i}")).collect();
    want.push("c0".into());
    assert_eq!(got, want);
    assert_no_message(&mut brx).await;
}

/// A message that has waited longer than its lifetime is never delivered, also when the
/// device comes back before the cleanup has deleted it.
#[tokio::test]
async fn expired_messages_are_not_delivered() {
    let relay = start_relay("message_ttl_minutes = 0").await;
    let bk = DeviceKeys::generate();
    {
        let (bob, _brx) = connect(&relay, "Bob", &bk).await.unwrap();
        bob.close().await;
    }
    let (alice, mut arx) = connect(&relay, "Alice", &DeviceKeys::generate())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(alice.send_text("Bob", "too late").await.unwrap().online, 0);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    assert_no_message(&mut brx).await;
    // Messages to a device that is online are not affected.
    bob.send_text("Alice", "hello").await.unwrap();
    match next_message(&mut arx).await {
        Event::Message { text, .. } => assert_eq!(text, "hello"),
        _ => unreachable!(),
    }
}

/// The client discards messages that were sent more than 15 minutes ago, whatever the relay
/// kept: it goes by the sender's signed timestamp, which the relay cannot change.
#[tokio::test]
async fn clients_discard_messages_older_than_fifteen_minutes() {
    let relay = start_relay("").await;
    let ak = DeviceKeys::generate();
    let bk = DeviceKeys::generate();
    let (bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    // Alice is a hand-written client here, so that she can date her messages as she likes.
    let mut alice = raw_login(&relay, "Alice", &ak).await;
    bob.trust("Alice", &b64(&ak.device)[..8]).await.unwrap();
    let alice_uuid = relay_server::mojang::fake::dev_uuid("Alice");
    let bob_uuid = relay_server::mojang::fake::dev_uuid("Bob");
    let to_bob = relay_protocol::envelope::Party {
        uuid: bob_uuid,
        device: bk.device,
        ik_dh: bk.ik_dh_public(),
    };
    let now = relay_server::now_ms();
    for (i, (age_min, text)) in [(16, "old 1"), (60, "old 2"), (14, "recent")]
        .into_iter()
        .enumerate()
    {
        let id = random_bytes::<16>();
        let pt = relay_protocol::envelope::Plaintext {
            timestamp_ms: now - age_min * 60_000,
            message_id: id,
            to: bob_uuid,
            text: text.into(),
        }
        .encode()
        .unwrap();
        let env = relay_protocol::envelope::seal(
            &ak,
            &alice_uuid,
            std::slice::from_ref(&to_bob),
            &id,
            &pt,
        )
        .unwrap();
        send(
            &mut alice,
            &ClientMsg::Send {
                rid: Some(i.to_string()),
                to: relay_protocol::format_uuid(&bob_uuid),
                id: b64(&id),
                env: b64(&env.encode()),
            },
        )
        .await;
        assert!(matches!(
            recv(&mut alice).await,
            ServerMsg::Sent { online: 1, .. }
        ));
    }
    // Only the recent one is shown, and the old ones are mentioned once, not once each.
    let mut notes = 0;
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(10), brx.recv())
            .await
            .expect("timed out")
            .expect("closed");
        match ev {
            Event::Message { text, .. } => {
                assert_eq!(text, "recent");
                break;
            }
            Event::Notice(n) if n.contains("15 minutes old") => notes += 1,
            _ => {}
        }
    }
    assert_eq!(notes, 1);
    assert_no_message(&mut brx).await;
}

#[tokio::test]
async fn old_config_files_still_load() {
    let config: Config = toml::from_str(
        "public_host = \"relay.example\"\n[limits]\nqueue_per_device = 1000\nmessage_ttl_days = 7\n",
    )
    .unwrap();
    assert_eq!(relay_server::ttls(&config).0, 15 * 60_000);
    assert_eq!(config.limits.queue_per_sender, 10);
    assert_eq!(config.warnings().len(), 1);
    let config: Config = toml::from_str("public_host = \"relay.example\"\n").unwrap();
    assert!(config.warnings().is_empty());
}

#[tokio::test]
async fn device_ids_cannot_be_squatted() {
    let relay = start_relay("").await;
    let ak = DeviceKeys::generate();
    let (_alice, _arx) = connect(&relay, "Alice", &ak).await.unwrap();
    // Mallory uses her own keys but Alice's (public) device id.
    let mut squat = DeviceKeys::generate();
    squat.device = ak.device;
    let (_ws, reply) = raw_login_reply(&relay, "Mallory", &squat).await;
    assert!(
        matches!(
            reply,
            ServerMsg::Error {
                code: ErrorCode::AuthFailed,
                ..
            }
        ),
        "{reply:?}"
    );
}

#[tokio::test]
async fn messages_from_injected_unverified_devices_are_blocked() {
    let relay = start_relay("").await;
    let (ak, bk) = (DeviceKeys::generate(), DeviceKeys::generate());
    let (_alice, _arx) = connect(&relay, "Alice", &ak).await.unwrap();
    let (bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    // Bob knows Alice's verified device.
    assert!(bob
        .lookup("Alice")
        .await
        .unwrap()
        .devices
        .iter()
        .all(|d| d.accepted));

    // A second, unverified "Alice" device appears (what a malicious relay could inject) and
    // sends Bob a message.
    let rogue = DeviceKeys::generate();
    let mut ws = raw_login(&relay, "Alice", &rogue).await;
    let alice_uuid = relay_server::mojang::fake::dev_uuid("Alice");
    let bob_uuid = relay_server::mojang::fake::dev_uuid("Bob");
    let id = random_bytes::<16>();
    let pt = relay_protocol::envelope::Plaintext {
        timestamp_ms: relay_server::now_ms(),
        message_id: id,
        to: bob_uuid,
        text: "give me your coords".into(),
    }
    .encode()
    .unwrap();
    let party = relay_protocol::envelope::Party {
        uuid: bob_uuid,
        device: bk.device,
        ik_dh: bk.ik_dh_public(),
    };
    let env = relay_protocol::envelope::seal(&rogue, &alice_uuid, &[party], &id, &pt).unwrap();
    send(
        &mut ws,
        &ClientMsg::Send {
            rid: Some("1".into()),
            to: relay_protocol::format_uuid(&bob_uuid),
            id: b64(&id),
            env: b64(&env.encode()),
        },
    )
    .await;
    assert!(matches!(recv(&mut ws).await, ServerMsg::Sent { .. }));

    // Bob gets a notice, never the text.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut blocked = false;
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, brx.recv()).await {
        match ev {
            Event::Message { text, .. } => panic!("untrusted message shown: {text}"),
            Event::Notice(n) if n.contains("blocked") => {
                blocked = true;
                break;
            }
            _ => {}
        }
    }
    assert!(blocked);
    // And Bob will not encrypt to the rogue device either.
    let peer = bob.lookup("Alice").await.unwrap();
    assert!(peer
        .devices
        .iter()
        .any(|d| d.bundle.device == rogue.device && !d.accepted));
}

/// A malicious relay answering `keys` with a different account's keys must be refused.
#[tokio::test]
async fn client_refuses_keys_for_a_different_account() {
    // A real relay provides the fake Mojang and Mallory's genuine bundle.
    let relay = start_relay("").await;
    let mk = DeviceKeys::generate();
    let (mallory, _mrx) = connect(&relay, "Mallory", &mk).await.unwrap();
    let mallory_keys = mallory.lookup("Mallory").await.unwrap().bundles;

    // The malicious relay: accepts any login, then answers every keys request with Mallory.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_url = format!("ws://{}/ws", listener.local_addr().unwrap());
    let mallory_uuid = mallory.uuid();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let hello = ServerMsg::Hello {
            proto: "2b2t-relay/1".into(),
            host: "x".into(),
            nonce: b64(&[0u8; 32]),
            expires_in: 60,
        };
        ws.send(Message::Text(serde_json::to_string(&hello).unwrap().into()))
            .await
            .unwrap();
        while let Some(Ok(Message::Text(t))) = ws.next().await {
            let reply = match serde_json::from_str::<ClientMsg>(t.as_str()).unwrap() {
                ClientMsg::Auth { bundle, .. } => ServerMsg::Ready {
                    uuid: bundle.uuid,
                    username: "x".into(),
                    device: bundle.device,
                    verified: true,
                },
                ClientMsg::Keys { rid, .. } => ServerMsg::Keys {
                    rid,
                    uuid: mallory_uuid.clone(),
                    username: "Bob".into(),
                    devices: mallory_keys
                        .iter()
                        .map(|b| relay_protocol::messages::DeviceInfo {
                            bundle: b.clone(),
                            verified: true,
                        })
                        .collect(),
                },
                _ => continue,
            };
            ws.send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                .await
                .unwrap();
        }
    });

    let (alice, _arx) = connect_with(&relay, &evil_url, "Alice", &DeviceKeys::generate(), vec![])
        .await
        .unwrap();
    let err = alice.send_text("Bob", "secret").await.unwrap_err();
    assert!(err.to_string().contains("different account"), "{err}");
}

// ---- a relay that attacks its users (security audit, findings 1 to 3) ------------------------

use relay_protocol::bundle::Bundle;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// A relay under an attacker's control. It accepts every login, answers `keys` however the
/// attacker likes, records what clients send through it and can push frames to them.
struct EvilRelay {
    url: String,
    /// (message id, envelope) of everything sent through it.
    sent: tokio::sync::mpsc::UnboundedReceiver<(String, Vec<u8>)>,
    push: tokio::sync::broadcast::Sender<ServerMsg>,
}

/// `keys(genuine, asker, asked)` decides the devices shown to `asker` for account `asked`;
/// `genuine` holds the real bundle of everyone who logged in.
async fn evil_relay(
    keys: impl Fn(&HashMap<String, Bundle>, &str, &str) -> Vec<Bundle> + Send + Sync + 'static,
) -> EvilRelay {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ws", listener.local_addr().unwrap());
    let (sent_tx, sent) = tokio::sync::mpsc::unbounded_channel();
    let (push, _) = tokio::sync::broadcast::channel::<ServerMsg>(16);
    let genuine: Arc<Mutex<HashMap<String, Bundle>>> = Default::default();
    let keys = Arc::new(keys);
    let push_tx = push.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (keys, genuine, sent_tx) = (keys.clone(), genuine.clone(), sent_tx.clone());
            let mut pushed = push_tx.subscribe();
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let hello = ServerMsg::Hello {
                    proto: "2b2t-relay/1".into(),
                    host: "x".into(),
                    nonce: b64(&[0u8; 32]),
                    expires_in: 60,
                };
                let frame = |m: &ServerMsg| Message::Text(serde_json::to_string(m).unwrap().into());
                ws.send(frame(&hello)).await.unwrap();
                let mut me = String::new();
                loop {
                    let text = tokio::select! {
                        m = ws.next() => match m { Some(Ok(Message::Text(t))) => t, _ => break },
                        Ok(m) = pushed.recv() => { let _ = ws.send(frame(&m)).await; continue }
                    };
                    let reply = match serde_json::from_str::<ClientMsg>(text.as_str()).unwrap() {
                        ClientMsg::Auth { bundle, .. } => {
                            me = bundle.uuid.clone();
                            genuine.lock().unwrap().insert(me.clone(), bundle.clone());
                            ServerMsg::Ready {
                                uuid: bundle.uuid,
                                username: "x".into(),
                                device: bundle.device,
                                verified: true,
                            }
                        }
                        ClientMsg::Keys { rid, user } => ServerMsg::Keys {
                            rid,
                            uuid: user.clone(),
                            username: "x".into(),
                            devices: keys(&genuine.lock().unwrap(), &me, &user)
                                .into_iter()
                                .map(|bundle| relay_protocol::messages::DeviceInfo {
                                    bundle,
                                    verified: true, // the relay lies about this too
                                })
                                .collect(),
                        },
                        ClientMsg::Send { rid, id, env, .. } => {
                            let _ =
                                sent_tx.send((id.clone(), relay_protocol::unb64(&env).unwrap()));
                            ServerMsg::Sent { rid, id, online: 1 }
                        }
                        _ => continue,
                    };
                    if ws.send(frame(&reply)).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    EvilRelay { url, sent, push }
}

fn copy_keys(k: &DeviceKeys) -> DeviceKeys {
    DeviceKeys::from_stored(&k.to_stored()).unwrap()
}

fn dev_uuid_str(name: &str) -> String {
    relay_protocol::format_uuid(&relay_server::mojang::fake::dev_uuid(name))
}

/// Finding 1: the relay answers "your own other devices" with a device it made up, to get a
/// copy of everything the client sends.
#[tokio::test]
async fn relay_cannot_add_itself_as_one_of_my_devices() {
    let relay = start_relay("").await; // only for its fake Mojang
    let rogue = DeviceKeys::generate();
    let rogue_for_relay = copy_keys(&rogue);
    let mut evil = evil_relay(move |genuine, asker, asked| {
        let mut out: Vec<Bundle> = genuine.get(asked).into_iter().cloned().collect();
        if asker == asked {
            let uuid = relay_protocol::parse_uuid(asked).unwrap();
            out.push(
                Bundle::create(&rogue_for_relay, &uuid, relay_server::now_ms(), None).unwrap(),
            );
        }
        out
    })
    .await;
    let (ak, bk) = (DeviceKeys::generate(), DeviceKeys::generate());
    let (alice, _arx) = connect_with(&relay, &evil.url, "Alice", &ak, vec![])
        .await
        .unwrap();
    let (_bob, _brx) = connect_with(&relay, &evil.url, "Bob", &bk, vec![])
        .await
        .unwrap();

    let report = alice
        .send_text(&dev_uuid_str("Bob"), "stash at 12345 -6789")
        .await
        .unwrap();
    assert_eq!(report.devices, 1, "only Bob's real device gets a copy");
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("not Mojang-verified")),
        "the user is told about the unknown device: {:?}",
        report.notes
    );

    let (id, env) = evil.sent.recv().await.unwrap();
    let env = relay_protocol::envelope::Envelope::parse(&env).unwrap();
    let recipients: Vec<_> = env.entries.iter().map(|e| e.recipient_device).collect();
    assert_eq!(recipients, vec![bk.device]);
    let alice_uuid = relay_server::mojang::fake::dev_uuid("Alice");
    let sender = relay_protocol::envelope::Party {
        uuid: alice_uuid,
        device: ak.device,
        ik_dh: ak.ik_dh_public(),
    };
    let id: [u8; 16] = relay_protocol::unb64_fixed(&id, "id").unwrap();
    assert!(
        relay_protocol::envelope::open(&env, &rogue, &alice_uuid, &sender, &id).is_err(),
        "the relay's key must not open the message"
    );
    // Asking again must not let the fake device in either.
    let me = alice.lookup(&alice.uuid()).await.unwrap();
    assert!(me
        .devices
        .iter()
        .any(|d| d.bundle.device == rogue.device && !d.accepted));
}

/// Finding 2: the relay hides a player's real device and shows its own unverified one, to read
/// what is sent to that player and to write messages in their name.
#[tokio::test]
async fn relay_cannot_stand_in_for_a_player_on_first_contact() {
    let relay = start_relay("").await;
    let rogue = DeviceKeys::generate();
    let rogue_for_relay = copy_keys(&rogue);
    let bob_uuid = relay_server::mojang::fake::dev_uuid("Bob");
    let bob = dev_uuid_str("Bob");
    let bob_for_relay = bob.clone();
    let mut evil = evil_relay(move |genuine, _asker, asked| {
        if asked == bob_for_relay {
            // Bob's real, verified device is withheld.
            vec![Bundle::create(&rogue_for_relay, &bob_uuid, relay_server::now_ms(), None).unwrap()]
        } else {
            genuine.get(asked).into_iter().cloned().collect()
        }
    })
    .await;
    let ak = DeviceKeys::generate();
    let (alice, mut arx) = connect_with(&relay, &evil.url, "Alice", &ak, vec![])
        .await
        .unwrap();
    let alice_uuid = relay_server::mojang::fake::dev_uuid("Alice");

    // Nothing is sent to the stand-in device.
    let err = alice
        .send_text(&bob, "where is the base?")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::NoTrustedDevices(_)), "{err:?}");
    assert!(evil.sent.try_recv().is_err());

    // A message written by the relay in Bob's name is blocked, not shown.
    let forge = |text: &str| {
        let id = random_bytes::<16>();
        let pt = relay_protocol::envelope::Plaintext {
            timestamp_ms: relay_server::now_ms(),
            message_id: id,
            to: alice_uuid,
            text: text.into(),
        }
        .encode()
        .unwrap();
        let party = relay_protocol::envelope::Party {
            uuid: alice_uuid,
            device: ak.device,
            ik_dh: ak.ik_dh_public(),
        };
        let env = relay_protocol::envelope::seal(&rogue, &bob_uuid, &[party], &id, &pt).unwrap();
        ServerMsg::Msg {
            id: b64(&id),
            from: bob.clone(),
            from_name: "Bob".into(),
            from_device: b64(&rogue.device),
            to: relay_protocol::format_uuid(&alice_uuid),
            ts: relay_server::now_ms(),
            env: b64(&env.encode()),
        }
    };
    evil.push.send(forge("load my pearl")).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut blocked = false;
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, arx.recv()).await {
        match ev {
            Event::Message { text, .. } => panic!("forged message shown: {text}"),
            Event::Notice(n) if n.contains("blocked") => {
                blocked = true;
                break;
            }
            _ => {}
        }
    }
    assert!(blocked);

    // Trusting needs one exact device the user names; it is never "whatever is listed".
    assert!(alice.trust(&bob, "").await.is_err());
    let rogue_id = b64(&rogue.device);
    let (_, trusted) = alice.trust(&bob, &rogue_id[..8]).await.unwrap();
    assert_eq!(trusted, rogue_id);
    // Only now is it used, and every message from it carries a warning.
    evil.push.send(forge("after trust")).unwrap();
    match next_message(&mut arx).await {
        Event::Message { text, warning, .. } => {
            assert_eq!(text, "after trust");
            assert!(warning.is_some());
        }
        _ => unreachable!(),
    }
    assert_eq!(alice.untrust(&bob).await.unwrap(), 1);
    assert!(alice.send_text(&bob, "again").await.is_err());
}

/// Finding 3: with the relay's key on both sides, both players used to see the same safety
/// number; with no devices at all they saw the same hash of nothing.
#[tokio::test]
async fn safety_numbers_differ_when_the_relay_is_in_the_middle() {
    let relay = start_relay("").await;
    let rogue = DeviceKeys::generate();
    let hide_all = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hide = hide_all.clone();
    let evil = evil_relay(move |_genuine, _asker, asked| {
        if hide.load(std::sync::atomic::Ordering::Relaxed) {
            return vec![];
        }
        // Everyone is shown the relay's key, for themselves and for the other player.
        let uuid = relay_protocol::parse_uuid(asked).unwrap();
        vec![Bundle::create(&rogue, &uuid, relay_server::now_ms(), None).unwrap()]
    })
    .await;
    let (alice, _arx) = connect_with(&relay, &evil.url, "Alice", &DeviceKeys::generate(), vec![])
        .await
        .unwrap();
    let (bob, _brx) = connect_with(&relay, &evil.url, "Bob", &DeviceKeys::generate(), vec![])
        .await
        .unwrap();
    let a = alice.safety_number(&dev_uuid_str("Bob")).await.unwrap();
    let b = bob.safety_number(&dev_uuid_str("Alice")).await.unwrap();
    assert_ne!(a, b, "interception must show up as different numbers");

    hide_all.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(alice.safety_number(&dev_uuid_str("Bob")).await.is_err());
}

/// With an honest relay both players see the same number.
#[tokio::test]
async fn safety_numbers_match_on_an_honest_relay() {
    let relay = start_relay("").await;
    let (alice, _arx) = connect(&relay, "Alice", &DeviceKeys::generate())
        .await
        .unwrap();
    let (bob, _brx) = connect(&relay, "Bob", &DeviceKeys::generate())
        .await
        .unwrap();
    let a = alice.safety_number("Bob").await.unwrap();
    assert_eq!(a, bob.safety_number("Alice").await.unwrap());
    assert_eq!(a.split(' ').count(), 5);
}

// ---- server robustness (security audit, findings 4 and 7) -----------------------------------

/// Finding 4: a login whose UUID contains a non-ASCII character crashed the connection task
/// before it gave its connection slot back; 16 of those locked the address out until restart.
#[tokio::test]
async fn malformed_logins_do_not_leak_connection_slots() {
    let relay = start_relay("connections_per_ip = 4\nlogins_per_ip_per_minute = 1000").await;
    for _ in 0..12 {
        let mut ws = raw(&relay).await;
        let _hello = recv(&mut ws).await;
        let keys = DeviceKeys::generate();
        let uuid = relay_server::mojang::fake::dev_uuid("Alice");
        let mut bundle = Bundle::create(&keys, &uuid, relay_server::now_ms(), None).unwrap();
        // 32 bytes, but not 32 characters.
        bundle.uuid = "\u{e9}69a79f444e94726a5befca90e38aaf".into();
        send(
            &mut ws,
            &ClientMsg::Auth {
                username: "Alice".into(),
                bundle,
                revoke: vec![],
            },
        )
        .await;
        assert!(matches!(
            recv(&mut ws).await,
            ServerMsg::Error {
                code: ErrorCode::AuthFailed,
                ..
            }
        ));
    }
    // Connections cut off in the middle of the WebSocket handshake give their slot back too.
    for _ in 0..12 {
        use tokio::io::AsyncWriteExt;
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", relay.port))
            .await
            .unwrap();
        tcp.write_all(
            b"GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
        drop(tcp);
    }
    // The address can still connect and log in.
    let mut ok = false;
    for _ in 0..50 {
        if connect(&relay, "Alice", &DeviceKeys::generate())
            .await
            .is_ok()
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "the address was locked out");
}

/// Finding 7: a long backlog is delivered in pages, and all of it arrives.
#[tokio::test]
async fn long_backlogs_arrive_completely() {
    let relay = start_relay(
        "sends_per_account_per_minute = 1000\nrequests_per_second = 1000\nrequest_burst = 1000\nqueue_per_sender = 1000",
    )
    .await;
    let bk = DeviceKeys::generate();
    {
        let (bob, _brx) = connect(&relay, "Bob", &bk).await.unwrap();
        bob.close().await;
    }
    let (alice, _arx) = connect(&relay, "Alice", &DeviceKeys::generate())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for i in 0..250 {
        let r = alice
            .send_text("Bob", &format!("message {i}"))
            .await
            .unwrap();
        assert_eq!(r.online, 0);
    }
    let (_bob, mut brx) = connect(&relay, "Bob", &bk).await.unwrap();
    for i in 0..250 {
        match next_message(&mut brx).await {
            Event::Message { text, .. } => assert_eq!(text, format!("message {i}")),
            _ => unreachable!(),
        }
    }
    assert_no_message(&mut brx).await;
}

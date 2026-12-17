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

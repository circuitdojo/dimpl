//! DTLS 1.2 abbreviated handshake (session resumption, RFC 5246 §7.3) tests.

use std::collections::HashMap;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dimpl::crypto::Dtls12CipherSuite;
use dimpl::{Config, Dtls, PskResolver, SessionStore, StoredSession};

use crate::common::{drain_outputs, psk_provider};

// ── Shared test infrastructure ────────────────────────────────────────────────

struct FixedPsk {
    identity: Vec<u8>,
    key: Vec<u8>,
}

impl PskResolver for FixedPsk {
    fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
        if identity == self.identity {
            Some(self.key.clone())
        } else {
            None
        }
    }
}

/// Simple in-memory session store backed by a Mutex<HashMap>.
struct MemoryStore {
    inner: Mutex<HashMap<Vec<u8>, Arc<StoredSession>>>,
}

impl MemoryStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(HashMap::new()),
        })
    }

    fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

// `Mutex<HashMap<...>>` is UnwindSafe + RefUnwindSafe because Mutex poisons
// on panic, so the state is always consistent for callers that check the
// poison flag (which dimpl tests don't need to).
impl UnwindSafe for MemoryStore {}
impl RefUnwindSafe for MemoryStore {}

impl SessionStore for MemoryStore {
    fn store(&self, id: &[u8], session: Arc<StoredSession>) {
        self.inner.lock().unwrap().insert(id.to_vec(), session);
    }

    fn lookup(&self, id: &[u8]) -> Option<Arc<StoredSession>> {
        self.inner.lock().unwrap().get(id).cloned()
    }
}

/// Build client and server PSK configs with a shared session store.
fn psk_configs_with_store(store: Arc<MemoryStore>) -> (Arc<Config>, Arc<Config>) {
    let identity = b"sensor-42".to_vec();
    let key = b"super-secret-psk-key-16b".to_vec();

    let resolver: Arc<dyn PskResolver> = Arc::new(FixedPsk {
        identity: identity.clone(),
        key,
    });

    // Restrict to PSK-only suite for cleaner test
    let provider = psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8);

    let client = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_client(identity, resolver.clone())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .expect("build client config"),
    );

    let server = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .with_psk_server(None, resolver)
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .expect("build server config"),
    );

    (client, server)
}

/// Run a full handshake to `Connected` on both sides.
///
/// Returns `now` after the handshake completes.
fn run_full_handshake(client: &mut Dtls, server: &mut Dtls, mut now: Instant) -> Instant {
    let mut client_connected = false;
    let mut server_connected = false;

    for _ in 0..40 {
        client.handle_timeout(now).unwrap();
        server.handle_timeout(now).unwrap();

        let c_out = drain_outputs(client);
        let s_out = drain_outputs(server);

        client_connected |= c_out.connected;
        server_connected |= s_out.connected;

        for p in &c_out.packets {
            let _ = server.handle_packet(p);
        }
        for p in &s_out.packets {
            let _ = client.handle_packet(p);
        }

        if client_connected && server_connected {
            return now;
        }

        now += Duration::from_millis(50);
    }

    panic!("full handshake did not complete");
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Happy path: after a full PSK handshake the session store is populated, and
/// a second connection using `with_offered_session_id` takes the abbreviated
/// path and completes successfully.
#[test]
fn dtls12_psk_abbreviated_handshake_after_full() {
    let _ = env_logger::try_init();

    let store = MemoryStore::new();
    let now = Instant::now();

    // ── First connection: full handshake ────────────────────────────────────
    let (client_cfg1, server_cfg1) = psk_configs_with_store(Arc::clone(&store));

    let mut client1 = Dtls::new_12_psk(Arc::clone(&client_cfg1), now);
    client1.set_active(true);
    let mut server1 = Dtls::new_12_psk(Arc::clone(&server_cfg1), now);

    let _now = run_full_handshake(&mut client1, &mut server1, now);

    // Both sides should have stored a session.
    assert_eq!(
        store.len(),
        1,
        "session must be stored after full handshake"
    );

    // Both sides should expose the same session_id.
    let client_sid = client1.session_id().expect("client session_id must be set");
    let server_sid = server1.session_id().expect("server session_id must be set");
    assert_eq!(
        client_sid, server_sid,
        "client and server session_ids must match"
    );

    let saved_id = client_sid.to_vec();

    // ── Second connection: abbreviated handshake ───────────────────────────
    // Build a new client config that offers the saved session_id.
    let provider2 = psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8);

    let identity = b"sensor-42".to_vec();
    let key = b"super-secret-psk-key-16b".to_vec();
    let resolver2: Arc<dyn PskResolver> = Arc::new(FixedPsk { identity, key });

    let client_cfg2 = Arc::new(
        Config::builder()
            .with_crypto_provider(provider2.clone())
            .with_psk_client(b"sensor-42".to_vec(), resolver2)
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(saved_id)
            .use_server_cookie(false)
            .build()
            .expect("build abbreviated client config"),
    );

    // Server reuses the same config (same session store).
    let now2 = Instant::now() + Duration::from_secs(1);
    let mut client2 = Dtls::new_12_psk(Arc::clone(&client_cfg2), now2);
    client2.set_active(true);
    let mut server2 = Dtls::new_12_psk(Arc::clone(&server_cfg1), now2);

    // Track whether the abbreviated handshake involved ServerKeyExchange.
    // In the abbreviated path, no ServerKeyExchange is sent.
    let mut client_connected = false;
    let mut server_connected = false;
    let mut now3 = now2;

    for _ in 0..20 {
        client2.handle_timeout(now3).unwrap();
        server2.handle_timeout(now3).unwrap();

        let c_out = drain_outputs(&mut client2);
        let s_out = drain_outputs(&mut server2);

        client_connected |= c_out.connected;
        server_connected |= s_out.connected;

        for p in &c_out.packets {
            let _ = server2.handle_packet(p);
        }
        for p in &s_out.packets {
            let _ = client2.handle_packet(p);
        }

        if client_connected && server_connected {
            break;
        }

        now3 += Duration::from_millis(50);
    }

    assert!(
        client_connected,
        "client must connect via abbreviated handshake"
    );
    assert!(
        server_connected,
        "server must connect via abbreviated handshake"
    );

    // session_id must still be set after abbreviated handshake.
    assert!(
        client2.session_id().is_some(),
        "client session_id after abbreviated"
    );
    assert!(
        server2.session_id().is_some(),
        "server session_id after abbreviated"
    );
    assert_eq!(
        client2.session_id().unwrap(),
        client1.session_id().unwrap(),
        "session_id must be preserved across abbreviated handshake"
    );

    // Application data must flow in both directions.
    let msg = b"hello over abbreviated session";
    client2.send_application_data(msg).unwrap();
    let c_out3 = drain_outputs(&mut client2);
    for p in &c_out3.packets {
        let _ = server2.handle_packet(p);
    }
    let s_out3 = drain_outputs(&mut server2);
    let received: Vec<u8> = s_out3.app_data.into_iter().flatten().collect();
    assert_eq!(
        received, msg,
        "application data must survive abbreviated session"
    );
}

/// A client with a stale / unknown session_id should fall back to a full
/// handshake transparently. The server simply ignores the unknown session_id
/// and starts a fresh handshake — no error.
#[test]
fn dtls12_psk_unknown_session_id_falls_back_to_full() {
    let _ = env_logger::try_init();

    let store = MemoryStore::new();
    let now = Instant::now();
    let (_client_cfg_base, server_cfg) = psk_configs_with_store(Arc::clone(&store));

    // Build a client that offers a session_id the server has never seen.
    let unknown_id = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];

    let identity = b"sensor-42".to_vec();
    let key = b"super-secret-psk-key-16b".to_vec();
    let resolver: Arc<dyn PskResolver> = Arc::new(FixedPsk {
        identity: identity.clone(),
        key,
    });

    let provider = psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8);

    let client_cfg = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .with_psk_client(identity, resolver)
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(unknown_id)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );

    let mut client = Dtls::new_12_psk(client_cfg, now);
    client.set_active(true);
    let mut server = Dtls::new_12_psk(server_cfg, now);

    let mut client_connected = false;
    let mut server_connected = false;
    let mut t = now;

    for _ in 0..40 {
        client.handle_timeout(t).unwrap();
        server.handle_timeout(t).unwrap();

        let c_out = drain_outputs(&mut client);
        let s_out = drain_outputs(&mut server);

        client_connected |= c_out.connected;
        server_connected |= s_out.connected;

        for p in &c_out.packets {
            let _ = server.handle_packet(p);
        }
        for p in &s_out.packets {
            let _ = client.handle_packet(p);
        }

        if client_connected && server_connected {
            break;
        }

        t += Duration::from_millis(50);
    }

    // The full handshake must complete even though the session_id was unknown.
    assert!(
        client_connected,
        "client must complete full fallback handshake"
    );
    assert!(
        server_connected,
        "server must complete full fallback handshake"
    );

    // After a successful full handshake, the store should now have one entry.
    assert_eq!(
        store.len(),
        1,
        "session must be stored after successful full fallback handshake"
    );
}

/// If the client's final flight (`ChangeCipherSpec` + `Finished`) in an
/// abbreviated handshake is lost in transit, the server's flight timer
/// retransmits `ServerHello` + `ChangeCipherSpec` + `Finished` and the client
/// resends only its final `ChangeCipherSpec` + `Finished` flight so both sides
/// complete the abbreviated handshake.
#[test]
fn dtls12_psk_abbreviated_recovers_from_lost_client_final_flight() {
    let _ = env_logger::try_init();

    let store = MemoryStore::new();
    let now = Instant::now();
    let (client_cfg1, server_cfg1) = psk_configs_with_store(Arc::clone(&store));

    let mut client1 = Dtls::new_12_psk(Arc::clone(&client_cfg1), now);
    client1.set_active(true);
    let mut server1 = Dtls::new_12_psk(Arc::clone(&server_cfg1), now);
    let now = run_full_handshake(&mut client1, &mut server1, now);
    let saved_id = client1.session_id().expect("saved session id").to_vec();

    let provider2 = psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8);
    let resolver2: Arc<dyn PskResolver> = Arc::new(FixedPsk {
        identity: b"sensor-42".to_vec(),
        key: b"super-secret-psk-key-16b".to_vec(),
    });
    let client_cfg2 = Arc::new(
        Config::builder()
            .with_crypto_provider(provider2)
            .with_psk_client(b"sensor-42".to_vec(), resolver2)
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(saved_id)
            .use_server_cookie(false)
            .build()
            .expect("build abbreviated client config"),
    );

    let mut t = now + Duration::from_secs(1);
    let mut client2 = Dtls::new_12_psk(client_cfg2, t);
    client2.set_active(true);
    let mut server2 = Dtls::new_12_psk(server_cfg1, t);

    // Client sends ClientHello with offered session_id.
    client2.handle_timeout(t).unwrap();
    server2.handle_timeout(t).unwrap();
    let c_ch = drain_outputs(&mut client2);
    for p in &c_ch.packets {
        server2.handle_packet(p).unwrap();
    }

    // Server sends ServerHello + CCS + Finished.
    let s_flight = drain_outputs(&mut server2);
    assert!(!s_flight.connected, "server awaits client final flight");
    for p in &s_flight.packets {
        client2.handle_packet(p).unwrap();
    }

    // Client emits its final flight (CCS + Finished) and reports Connected,
    // but we DROP those packets to simulate UDP loss!
    let c_final_dropped = drain_outputs(&mut client2);
    assert!(
        c_final_dropped.connected,
        "client finished abbreviated handshake"
    );
    assert!(
        !c_final_dropped.packets.is_empty(),
        "client emitted CCS + Finished"
    );

    // Advance clock across RTO so server retransmits its abbreviated flight and
    // client responds by resending its final flight (without prepending ClientHello).
    let mut server_connected = false;
    for _ in 0..10 {
        t += Duration::from_secs(1);
        client2.handle_timeout(t).unwrap();
        server2.handle_timeout(t).unwrap();

        let s_retry = drain_outputs(&mut server2);
        for p in &s_retry.packets {
            client2.handle_packet(p).unwrap();
        }
        let c_resend = drain_outputs(&mut client2);
        for p in &c_resend.packets {
            assert_eq!(
                p[0], 20,
                "client final-flight resend must start with ChangeCipherSpec, not ClientHello"
            );
            server2.handle_packet(p).unwrap();
        }
        let s_after = drain_outputs(&mut server2);
        if s_retry.connected || s_after.connected {
            server_connected = true;
            break;
        }
    }
    assert!(
        server_connected,
        "server must complete abbreviated handshake after client resends lost final flight"
    );
}

/// Abbreviated handshake + Connection ID (RFC 9146) must complete in a single
/// round-trip with zero timeouts/retransmits, even though Flight 4 coalesces
/// `[ServerHello, ChangeCipherSpec, Tls12Cid Finished]` into one datagram.
#[test]
fn dtls12_psk_abbreviated_with_cid_completes_in_one_rtt() {
    let _ = env_logger::try_init();

    let store = MemoryStore::new();
    let now = Instant::now();
    let identity = b"sensor-cid".to_vec();
    let key = b"super-secret-psk-key-16b".to_vec();
    let resolver: Arc<dyn PskResolver> = Arc::new(FixedPsk {
        identity: identity.clone(),
        key: key.clone(),
    });
    let provider = psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8);

    let client_cfg1 = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_client(identity.clone(), resolver.clone())
            .with_connection_id(b"c-cid-1".to_vec())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .expect("build client1 config"),
    );
    let server_cfg = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_server(None, resolver.clone())
            .with_connection_id(b"s-cid-1".to_vec())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .expect("build server config"),
    );

    let mut client1 = Dtls::new_12_psk(client_cfg1, now);
    client1.set_active(true);
    let mut server1 = Dtls::new_12_psk(Arc::clone(&server_cfg), now);
    let now = run_full_handshake(&mut client1, &mut server1, now);
    let saved_id = client1.session_id().expect("saved session id").to_vec();

    // Reconnect with both offered_session_id AND CID configured.
    let client_cfg2 = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .with_psk_client(identity, resolver)
            .with_connection_id(b"c-cid-2".to_vec())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(saved_id)
            .use_server_cookie(false)
            .build()
            .expect("build client2 config"),
    );

    let t = now + Duration::from_secs(1);
    let mut client2 = Dtls::new_12_psk(client_cfg2, t);
    client2.set_active(true);
    let mut server2 = Dtls::new_12_psk(server_cfg, t);

    // 1-RTT exchange with NO timer advances or retransmissions:
    // Flight 1: Client -> ClientHello
    client2.handle_timeout(t).unwrap();
    server2.handle_timeout(t).unwrap();
    let c1 = drain_outputs(&mut client2);
    assert_eq!(c1.packets.len(), 1, "ClientHello fits in one datagram");
    server2.handle_packet(&c1.packets[0]).unwrap();

    // Flight 2: Server -> coalesced [ServerHello, CCS, Tls12Cid Finished]
    let s1 = drain_outputs(&mut server2);
    assert_eq!(
        s1.packets.len(),
        1,
        "abbreviated server flight coalesces into one datagram"
    );
    client2.handle_packet(&s1.packets[0]).unwrap();

    // Flight 3: Client immediately finishes and emits [CCS, Tls12Cid Finished]
    let c2 = drain_outputs(&mut client2);
    assert!(
        c2.connected,
        "client must connect in 1 RTT without dropping coalesced Tls12Cid Finished"
    );
    assert_eq!(c2.connection_id.as_deref(), Some(b"c-cid-2".as_slice()));
    for p in &c2.packets {
        server2.handle_packet(p).unwrap();
    }
    let s2 = drain_outputs(&mut server2);
    assert!(s2.connected, "server must connect on client's final flight");
    assert_eq!(s2.connection_id.as_deref(), Some(b"s-cid-1".as_slice()));

    // Application data flows with ContentType::Tls12Cid (25) in both directions.
    client2.send_application_data(b"cid-resumed-c2s").unwrap();
    let c_app = drain_outputs(&mut client2);
    assert_eq!(c_app.packets[0][0], 25, "client app data uses Tls12Cid");
    server2.handle_packet(&c_app.packets[0]).unwrap();
    let s_app = drain_outputs(&mut server2);
    assert_eq!(s_app.app_data, vec![b"cid-resumed-c2s".to_vec()]);

    server2.send_application_data(b"cid-resumed-s2c").unwrap();
    let s_reply = drain_outputs(&mut server2);
    assert_eq!(s_reply.packets[0][0], 25, "server app data uses Tls12Cid");
    client2.handle_packet(&s_reply.packets[0]).unwrap();
    let c_reply = drain_outputs(&mut client2);
    assert_eq!(c_reply.app_data, vec![b"cid-resumed-s2c".to_vec()]);
}

/// Server-side PSK resumption must re-invoke `PskResolver` (so multi-client
/// servers learn which device resumed) and decline resumption whenever the
/// PSK has been rotated or revoked.
#[test]
fn dtls12_psk_abbreviated_revalidates_psk_and_reports_identity() {
    let _ = env_logger::try_init();

    struct MutablePskResolver {
        key: Mutex<Option<Vec<u8>>>,
        resolved_identities: Mutex<Vec<Vec<u8>>>,
    }
    impl UnwindSafe for MutablePskResolver {}
    impl RefUnwindSafe for MutablePskResolver {}
    impl PskResolver for MutablePskResolver {
        fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
            self.resolved_identities
                .lock()
                .unwrap()
                .push(identity.to_vec());
            self.key.lock().unwrap().clone()
        }
    }

    let store = MemoryStore::new();
    let now = Instant::now();
    let identity = b"sensor-rot".to_vec();
    let old_key = b"old-psk-key-16bytes".to_vec();
    let new_key = b"new-psk-key-16bytes".to_vec();

    let server_resolver = Arc::new(MutablePskResolver {
        key: Mutex::new(Some(old_key.clone())),
        resolved_identities: Mutex::new(Vec::new()),
    });
    let client_resolver_old: Arc<dyn PskResolver> = Arc::new(FixedPsk {
        identity: identity.clone(),
        key: old_key.clone(),
    });
    let provider = psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8);

    let client_cfg1 = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_client(identity.clone(), client_resolver_old.clone())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let server_cfg = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_server(None, server_resolver.clone() as Arc<dyn PskResolver>)
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );

    let mut client1 = Dtls::new_12_psk(client_cfg1, now);
    client1.set_active(true);
    let mut server1 = Dtls::new_12_psk(Arc::clone(&server_cfg), now);
    let now = run_full_handshake(&mut client1, &mut server1, now);
    let saved_id = client1.session_id().expect("saved session id").to_vec();

    // 1. Valid PSK: abbreviated resumption succeeds AND invokes server_resolver with `identity`.
    server_resolver.resolved_identities.lock().unwrap().clear();
    let client_cfg_resume = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_client(identity.clone(), client_resolver_old.clone())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(saved_id.clone())
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let t1 = now + Duration::from_secs(1);
    let mut c_ok = Dtls::new_12_psk(Arc::clone(&client_cfg_resume), t1);
    c_ok.set_active(true);
    let mut s_ok = Dtls::new_12_psk(Arc::clone(&server_cfg), t1);
    let _ = run_full_handshake(&mut c_ok, &mut s_ok, t1);
    assert_eq!(c_ok.session_id().unwrap(), saved_id.as_slice());
    assert_eq!(
        *server_resolver.resolved_identities.lock().unwrap(),
        vec![identity.clone()],
        "abbreviated PSK resumption must resolve the cached identity on the server"
    );

    // 2. Rotated PSK on server: old client offering `saved_id` must NOT resume
    //    (server declines resumption -> full handshake -> fails on mismatched PSK).
    *server_resolver.key.lock().unwrap() = Some(new_key);
    let t2 = t1 + Duration::from_secs(1);
    let mut c_stale = Dtls::new_12_psk(Arc::clone(&client_cfg_resume), t2);
    c_stale.set_active(true);
    let mut s_rot = Dtls::new_12_psk(Arc::clone(&server_cfg), t2);
    let mut rejected = false;
    for step in 0..20 {
        let cur = t2 + Duration::from_millis(step * 50);
        let _ = c_stale.handle_timeout(cur);
        let _ = s_rot.handle_timeout(cur);
        let co = drain_outputs(&mut c_stale);
        let so = drain_outputs(&mut s_rot);
        assert!(!co.connected && !so.connected, "stale PSK must not resume");
        for p in &co.packets {
            if s_rot.handle_packet(p).is_err() {
                rejected = true;
            }
        }
        for p in &so.packets {
            if c_stale.handle_packet(p).is_err() {
                rejected = true;
            }
        }
        if rejected {
            break;
        }
    }
    assert!(
        rejected,
        "rotated PSK must reject old-key resumption attempt"
    );

    // 3. Revoked PSK on server: old client offering `saved_id` must fail to connect.
    *server_resolver.key.lock().unwrap() = None;
    let t3 = t2 + Duration::from_secs(1);
    let mut c_rev = Dtls::new_12_psk(client_cfg_resume, t3);
    c_rev.set_active(true);
    let mut s_rev = Dtls::new_12_psk(server_cfg, t3);
    let mut revoked_err = false;
    for step in 0..20 {
        let cur = t3 + Duration::from_millis(step * 50);
        let _ = c_rev.handle_timeout(cur);
        let _ = s_rev.handle_timeout(cur);
        let co = drain_outputs(&mut c_rev);
        let so = drain_outputs(&mut s_rev);
        assert!(
            !co.connected && !so.connected,
            "revoked PSK must not resume"
        );
        for p in &co.packets {
            if s_rev.handle_packet(p).is_err() {
                revoked_err = true;
            }
        }
        for p in &so.packets {
            if c_rev.handle_packet(p).is_err() {
                revoked_err = true;
            }
        }
        if revoked_err {
            break;
        }
    }
    assert!(revoked_err, "revoked PSK must reject resumption attempt");

    // 4. Client-side PSK rotation while server still accepts the old key:
    //    client must suppress offering `saved_id` (falling back to a full
    //    handshake that fails against the old server key rather than resuming
    //    with a stale master secret).
    *server_resolver.key.lock().unwrap() = Some(old_key);
    let client_resolver_new: Arc<dyn PskResolver> = Arc::new(FixedPsk {
        identity: identity.clone(),
        key: b"client-rotated-key-16b".to_vec(),
    });
    let client_cfg_rotated = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .with_psk_client(identity, client_resolver_new)
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(saved_id)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let t4 = t3 + Duration::from_secs(1);
    let mut c_rot = Dtls::new_12_psk(client_cfg_rotated, t4);
    c_rot.set_active(true);
    let mut s_old = Dtls::new_12_psk(
        Arc::new(
            Config::builder()
                .with_crypto_provider(psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8))
                .with_psk_server(None, server_resolver as Arc<dyn PskResolver>)
                .with_session_store(store as Arc<dyn SessionStore>)
                .use_server_cookie(false)
                .build()
                .unwrap(),
        ),
        t4,
    );
    let mut client_rot_rejected = false;
    for step in 0..20 {
        let cur = t4 + Duration::from_millis(step * 50);
        let _ = c_rot.handle_timeout(cur);
        let _ = s_old.handle_timeout(cur);
        let co = drain_outputs(&mut c_rot);
        let so = drain_outputs(&mut s_old);
        assert!(
            !co.connected && !so.connected,
            "client with rotated PSK must not resume old session against old-key server"
        );
        for p in &co.packets {
            if s_old.handle_packet(p).is_err() {
                client_rot_rejected = true;
            }
        }
        for p in &so.packets {
            if c_rot.handle_packet(p).is_err() {
                client_rot_rejected = true;
            }
        }
        if client_rot_rejected {
            break;
        }
    }
    assert!(
        client_rot_rejected,
        "client with rotated PSK must fall back to full handshake and fail against old-key server"
    );
}

/// Client offers CID + session_id while server declines CID: abbreviated
/// Flight 4 (`[ServerHello (no CID), CCS, legacy Finished]`) must complete in
/// 1 RTT without dropping the legacy-framed `Finished` record.
#[test]
fn dtls12_psk_abbreviated_client_cid_server_no_cid_completes_in_one_rtt() {
    let _ = env_logger::try_init();

    let store = MemoryStore::new();
    let now = Instant::now();
    let identity = b"sensor-nocid".to_vec();
    let key = b"super-secret-psk-key-16b".to_vec();
    let resolver: Arc<dyn PskResolver> = Arc::new(FixedPsk {
        identity: identity.clone(),
        key,
    });
    let provider = psk_provider(Dtls12CipherSuite::PSK_AES128_CCM_8);

    let client_cfg1 = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_client(identity.clone(), resolver.clone())
            .with_connection_id(b"c-cid-only".to_vec())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    // Server has NO CID configured.
    let server_cfg = Arc::new(
        Config::builder()
            .with_crypto_provider(provider.clone())
            .with_psk_server(None, resolver.clone())
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );

    let mut client1 = Dtls::new_12_psk(client_cfg1, now);
    client1.set_active(true);
    let mut server1 = Dtls::new_12_psk(Arc::clone(&server_cfg), now);
    let now = run_full_handshake(&mut client1, &mut server1, now);
    let saved_id = client1.session_id().expect("saved session id").to_vec();

    let client_cfg2 = Arc::new(
        Config::builder()
            .with_crypto_provider(provider)
            .with_psk_client(identity, resolver)
            .with_connection_id(b"c-cid-only".to_vec())
            .with_session_store(store as Arc<dyn SessionStore>)
            .with_offered_session_id(saved_id)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let t = now + Duration::from_secs(1);
    let mut client2 = Dtls::new_12_psk(client_cfg2, t);
    client2.set_active(true);
    let mut server2 = Dtls::new_12_psk(server_cfg, t);

    client2.handle_timeout(t).unwrap();
    server2.handle_timeout(t).unwrap();
    let c1 = drain_outputs(&mut client2);
    server2.handle_packet(&c1.packets[0]).unwrap();

    let s1 = drain_outputs(&mut server2);
    assert_eq!(s1.packets.len(), 1, "abbreviated flight coalesced");
    client2.handle_packet(&s1.packets[0]).unwrap();

    let c2 = drain_outputs(&mut client2);
    assert!(
        c2.connected,
        "client offering CID must complete 1-RTT resumption when server declines CID"
    );
    assert!(
        c2.connection_id.is_none(),
        "no CID negotiated when server omits connection_id"
    );
    for p in &c2.packets {
        server2.handle_packet(p).unwrap();
    }
    let s2 = drain_outputs(&mut server2);
    assert!(s2.connected, "server completes 1-RTT resumption");
}

/// Certificate-mode abbreviated handshakes must still surface `Output::PeerCert`
/// on resumption, must enforce `require_client_certificate(true)`, and must
/// decline resumption when the client omits the cached cipher suite.
#[test]
#[cfg(feature = "rcgen")]
fn dtls12_cert_abbreviated_emits_peer_cert_enforces_mtls_and_suite_offer() {
    use dimpl::certificate::generate_self_signed_certificate;

    let _ = env_logger::try_init();

    let client_cert = generate_self_signed_certificate().expect("client cert");
    let server_cert = generate_self_signed_certificate().expect("server cert");
    let store = MemoryStore::new();
    let now = Instant::now();

    let server_cfg_no_mtls = Arc::new(
        Config::builder()
            .require_client_certificate(false)
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256])
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let client_cfg_full = Arc::new(
        Config::builder()
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256])
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );

    let mut c1 = Dtls::new_12(client_cfg_full, client_cert.clone(), now);
    c1.set_active(true);
    let mut s1 = Dtls::new_12(Arc::clone(&server_cfg_no_mtls), server_cert.clone(), now);
    let now = run_full_handshake(&mut c1, &mut s1, now);
    let saved_id = c1.session_id().expect("saved session id").to_vec();

    // 1. Abbreviated resumption emits Output::PeerCert (server's cert) to client.
    let client_cfg_resume = Arc::new(
        Config::builder()
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256])
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(saved_id.clone())
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let t1 = now + Duration::from_secs(1);
    let mut c2 = Dtls::new_12(Arc::clone(&client_cfg_resume), client_cert.clone(), t1);
    c2.set_active(true);
    let mut s2 = Dtls::new_12(server_cfg_no_mtls, server_cert.clone(), t1);
    let mut saw_server_cert = false;
    let mut c2_conn = false;
    let mut s2_conn = false;
    for step in 0..20 {
        let cur = t1 + Duration::from_millis(step * 50);
        c2.handle_timeout(cur).unwrap();
        s2.handle_timeout(cur).unwrap();
        let co = drain_outputs(&mut c2);
        let so = drain_outputs(&mut s2);
        if let Some(cert) = co.peer_cert {
            assert_eq!(cert, server_cert.certificate);
            saw_server_cert = true;
        }
        c2_conn |= co.connected;
        s2_conn |= so.connected;
        for p in &co.packets {
            s2.handle_packet(p).unwrap();
        }
        for p in &so.packets {
            c2.handle_packet(p).unwrap();
        }
        if c2_conn && s2_conn {
            break;
        }
    }
    assert!(c2_conn && s2_conn);
    assert_eq!(c2.session_id().unwrap(), saved_id.as_slice());
    assert!(
        saw_server_cert,
        "client must still receive Output::PeerCert during abbreviated cert resumption"
    );

    // 2. Server requiring client certificates must NOT resume a cached session
    //    that had no client certificate; instead it falls back to a full mTLS
    //    handshake and emits the client certificate.
    let server_cfg_mtls = Arc::new(
        Config::builder()
            .require_client_certificate(true)
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256])
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let t2 = t1 + Duration::from_secs(1);
    let mut c3 = Dtls::new_12(client_cfg_resume, client_cert.clone(), t2);
    c3.set_active(true);
    let mut s3 = Dtls::new_12(Arc::clone(&server_cfg_mtls), server_cert.clone(), t2);
    let mut saw_client_cert = false;
    let mut c3_conn = false;
    let mut s3_conn = false;
    for step in 0..30 {
        let cur = t2 + Duration::from_millis(step * 50);
        c3.handle_timeout(cur).unwrap();
        s3.handle_timeout(cur).unwrap();
        let co = drain_outputs(&mut c3);
        let so = drain_outputs(&mut s3);
        if let Some(cert) = so.peer_cert {
            assert_eq!(cert, client_cert.certificate);
            saw_client_cert = true;
        }
        c3_conn |= co.connected;
        s3_conn |= so.connected;
        for p in &co.packets {
            s3.handle_packet(p).unwrap();
        }
        for p in &so.packets {
            c3.handle_packet(p).unwrap();
        }
        if c3_conn && s3_conn {
            break;
        }
    }
    assert!(c3_conn && s3_conn);
    assert!(
        saw_client_cert,
        "mTLS server must fall back to full handshake and authenticate client cert"
    );
    let mtls_id = c3.session_id().expect("new mTLS session id").to_vec();
    assert_ne!(
        mtls_id, saved_id,
        "unauthenticated cached session must not be resumed under require_client_certificate(true)"
    );

    // 3. RFC 5246 §7.4.1.3: client offers `mtls_id` (cached with AES128_GCM)
    //    but only offers AES256_GCM in ClientHello; server allows both suites
    //    and must decline resumption and complete a full handshake with AES256_GCM.
    let server_cfg_both = Arc::new(
        Config::builder()
            .require_client_certificate(true)
            .dtls12_cipher_suites(&[
                Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
                Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384,
            ])
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let client_cfg_other_suite = Arc::new(
        Config::builder()
            .dtls12_cipher_suites(&[Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384])
            .with_session_store(Arc::clone(&store) as Arc<dyn SessionStore>)
            .with_offered_session_id(mtls_id.clone())
            .use_server_cookie(false)
            .build()
            .unwrap(),
    );
    let t3 = t2 + Duration::from_secs(1);
    let mut c4 = Dtls::new_12(client_cfg_other_suite, client_cert, t3);
    c4.set_active(true);
    let mut s4 = Dtls::new_12(server_cfg_both, server_cert, t3);
    let _ = run_full_handshake(&mut c4, &mut s4, t3);
    assert_ne!(
        c4.session_id().unwrap(),
        mtls_id.as_slice(),
        "server must decline resumption when ClientHello omits the cached cipher suite"
    );
}

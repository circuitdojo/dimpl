//! Stateless DTLS 1.2 listener cookie verification (`RFC 6347 §4.2.1`, `RFC 9146 §3`).
//!
//! Used by UDP servers to reject spoofed `ClientHello` floods before allocating
//! per-peer [`Dtls`](crate::Dtls) state, channels, tasks, or Connection IDs.

use arrayvec::ArrayVec;
use subtle::{Choice, ConstantTimeEq};

use super::message::{
    ClientHello, CompressionMethod, ConnectionIdExtension, ContentType, DTLSRecord, ExtensionType,
    MessageType, ProtocolVersion,
};
use crate::Config;

/// Wire length in bytes of a stateless DTLS 1.2 `HelloVerifyRequest` datagram
/// carrying a 32-byte HMAC-SHA256 cookie (13-byte record header + 12-byte
/// handshake header + 2-byte server version + 1-byte cookie length + 32-byte
/// cookie).
pub const DTLS12_HELLO_VERIFY_REQUEST_LEN: usize = 60;

/// Domain-separation tag for stateless listener cookies.
const COOKIE_DOMAIN_TAG: &[u8] = b"dimpl-dtls12-cookie-v1";

/// Maximum epoch-0 record sequence number accepted on an initial `ClientHello`.
///
/// Bounding this well below `DTLS12_MAX_SEQUENCE_NUMBER` (`2^48 - 1`) ensures
/// seeding the server's epoch-0 sequence counter from `record_seq` leaves
/// trillions of sequence numbers for the handshake flights.
const MAX_INITIAL_RECORD_SEQ: u64 = u32::MAX as u64;

/// Maximum handshake `message_seq` accepted on an initial `ClientHello`.
///
/// Allows multiple `HelloVerifyRequest` round-trips (`RFC 6347 §4.2.1–4.2.2`)
/// when a client's cookie becomes stale across a server restart, secret
/// rotation, or carrier NAT rebind (`CH1(seq=0) -> HVR1 -> CH2(seq=1) -> HVR2 -> CH3(seq=2)`),
/// while rejecting arbitrary mid-session handshake sequence numbers.
const MAX_INITIAL_MESSAGE_SEQ: u16 = 16;

/// Proof token returned by [`verify_dtls12_cookie`] when an incoming datagram
/// carries a valid DTLS 1.2 `ClientHello` cookie.
///
/// Pass this token to [`Dtls::new_12_psk_cookie_verified`](crate::Dtls::new_12_psk_cookie_verified)
/// or [`Dtls::new_12_cookie_verified`](crate::Dtls::new_12_cookie_verified) so the
/// newly allocated server adopts the post-`HelloVerifyRequest` sequence state
/// (`RFC 6347 §4.2.2`) without repeating cookie verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedClientHello {
    message_seq: u16,
    record_seq: u64,
}

impl VerifiedClientHello {
    /// Handshake `message_seq` carried by the verified `ClientHello` (`0..=16`).
    pub const fn message_seq(&self) -> u16 {
        self.message_seq
    }

    /// Epoch-0 DTLS record `sequence_number` carried by the verified `ClientHello`.
    pub const fn record_seq(&self) -> u64 {
        self.record_seq
    }
}

/// Outcome of stateless DTLS 1.2 cookie verification on a raw UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieStatus {
    /// The datagram is a structurally valid, unfragmented DTLS 1.2 `ClientHello`
    /// carrying an authentic cookie bound to `peer_context`, `ClientHello.random`,
    /// and any offered `connection_id` extension.
    Verified(VerifiedClientHello),
    /// The datagram is a structurally valid DTLS 1.2 `ClientHello` without a
    /// valid cookie; `len` bytes of a `HelloVerifyRequest` datagram have been
    /// written into `out_buf[..len]` and should be sent directly to the peer
    /// without allocating session state.
    SendHelloVerifyRequest(usize),
    /// The datagram is not an acceptable initial DTLS 1.2 `ClientHello` and
    /// must be silently dropped.
    Discard,
}

/// Verify or issue a stateless DTLS 1.2 cookie (`RFC 6347 §4.2.1`, `RFC 9146 §3`)
/// on an incoming UDP datagram before allocating a [`Dtls`](crate::Dtls) server.
///
/// The cookie is a 32-byte HMAC-SHA256 tag computed via `config`'s
/// [`HmacProvider`](crate::crypto::HmacProvider) over:
/// - `peer_context` (length-prefixed, max 255 bytes — typically the serialized
///   peer `SocketAddr` IP + port so a cookie fetched from one address cannot be
///   replayed from a spoofed address),
/// - `ClientHello.random`, and
/// - the `ClientHello`'s `connection_id` extension (`RFC 9146 §3`), enforcing
///   CID equality across the `HelloVerifyRequest` exchange without server state.
///
/// `secrets[0]` signs newly issued `HelloVerifyRequest` cookies, while every
/// entry in `secrets` is checked in constant time during verification so callers
/// can rotate secrets (e.g. `[current, previous]`) seamlessly.
///
/// `out_buf` must be at least [`DTLS12_HELLO_VERIFY_REQUEST_LEN`] (60) bytes.
/// Because every valid DTLS 1.2 `ClientHello` with `extended_master_secret` is
/// larger than 60 bytes, `SendHelloVerifyRequest` never amplifies traffic.
pub fn verify_dtls12_cookie(
    packet: &[u8],
    peer_context: &[u8],
    secrets: &[[u8; 32]],
    config: &Config,
    out_buf: &mut [u8],
) -> CookieStatus {
    if secrets.is_empty()
        || peer_context.len() > u8::MAX as usize
        || out_buf.len() < DTLS12_HELLO_VERIFY_REQUEST_LEN
        || packet.len() < DTLS12_HELLO_VERIFY_REQUEST_LEN
    {
        return CookieStatus::Discard;
    }

    // Must be a single epoch-0 plaintext Handshake record with no trailing records.
    let Ok((rest, record)) = DTLSRecord::parse(packet, 0, 0) else {
        return CookieStatus::Discard;
    };
    if !rest.is_empty()
        || record.content_type != ContentType::Handshake
        || record.sequence.epoch != 0
        || record.sequence.sequence_number > MAX_INITIAL_RECORD_SEQ
    {
        return CookieStatus::Discard;
    }

    let fragment = &packet[record.fragment_range];
    if fragment.len() < 12 || fragment[0] != MessageType::ClientHello.as_u8() {
        return CookieStatus::Discard;
    }

    let length = ((fragment[1] as u32) << 16) | ((fragment[2] as u32) << 8) | fragment[3] as u32;
    let message_seq = u16::from_be_bytes([fragment[4], fragment[5]]);
    let frag_off = ((fragment[6] as u32) << 16) | ((fragment[7] as u32) << 8) | fragment[8] as u32;
    let frag_len =
        ((fragment[9] as u32) << 16) | ((fragment[10] as u32) << 8) | fragment[11] as u32;

    // Require an unfragmented initial ClientHello within the bounded HVR retry window.
    if frag_off != 0
        || frag_len != length
        || 12usize.saturating_add(length as usize) != fragment.len()
        || message_seq > MAX_INITIAL_MESSAGE_SEQ
    {
        return CookieStatus::Discard;
    }

    let body = &fragment[12..];
    let Ok((ch_rest, ch)) = ClientHello::parse(body, 0) else {
        return CookieStatus::Discard;
    };
    if !ch_rest.is_empty()
        || ch.client_version != ProtocolVersion::DTLS1_2
        || !ch.compression_methods.contains(&CompressionMethod::Null)
    {
        return CookieStatus::Discard;
    }

    // Require at least one cipher suite permitted by `config` so incompatible
    // peers are dropped before sending an HVR or allocating state.
    let suite_allowed = ch.cipher_suites.iter().any(|offered| {
        config
            .dtls12_cipher_suites()
            .any(|cs| cs.suite() == *offered)
    });
    if !suite_allowed {
        return CookieStatus::Discard;
    }

    // Require ExtendedMasterSecret (mandatory for all DTLS 1.2 sessions in dimpl)
    // and validate any offered ConnectionId extension up front.
    let mut has_ems = false;
    let mut offered_cid: Option<&[u8]> = None;
    for ext in &ch.extensions {
        match ext.extension_type {
            ExtensionType::ExtendedMasterSecret => {
                has_ems = true;
            }
            ExtensionType::ConnectionId => {
                let ext_data = ext.extension_data(body);
                if ConnectionIdExtension::parse(ext_data).is_err() {
                    return CookieStatus::Discard;
                }
                offered_cid = Some(ext_data);
            }
            _ => {}
        }
    }
    if !has_ems {
        return CookieStatus::Discard;
    }

    // Max size: 22 (tag) + 1 + 255 (peer_context) + 32 (random) + 1 + 2 + 256 (cid_ext) = 569.
    let mut hmac_input = ArrayVec::<u8, 600>::new();
    let _ = hmac_input.try_extend_from_slice(COOKIE_DOMAIN_TAG);
    hmac_input.push(peer_context.len() as u8);
    let _ = hmac_input.try_extend_from_slice(peer_context);
    let _ = hmac_input.try_extend_from_slice(&ch.random.bytes);
    match offered_cid {
        None => hmac_input.push(0x00),
        Some(cid_ext_bytes) => {
            hmac_input.push(0x01);
            let _ = hmac_input.try_extend_from_slice(&(cid_ext_bytes.len() as u16).to_be_bytes());
            let _ = hmac_input.try_extend_from_slice(cid_ext_bytes);
        }
    }

    let hmac_provider = config.crypto_provider().hmac_provider;
    if ch.cookie.len() == 32 {
        let mut matched = Choice::from(0u8);
        for secret in secrets {
            if let Ok(expected) = hmac_provider.hmac_sha256(secret, &hmac_input) {
                matched |= expected.ct_eq(ch.cookie.as_ref());
            }
        }
        if bool::from(matched) {
            return CookieStatus::Verified(VerifiedClientHello {
                message_seq,
                record_seq: record.sequence.sequence_number,
            });
        }
    }

    let Ok(cookie_tag) = hmac_provider.hmac_sha256(&secrets[0], &hmac_input) else {
        return CookieStatus::Discard;
    };

    // Serialize the 60-byte epoch-0 HelloVerifyRequest datagram directly into out_buf:
    //   13-byte DTLSRecord header + 12-byte Handshake header + 35-byte HVR body.
    let seq_be = record.sequence.sequence_number.to_be_bytes();
    out_buf[0] = ContentType::Handshake.as_u8();
    out_buf[1..3].copy_from_slice(&ProtocolVersion::DTLS1_2.as_u16().to_be_bytes());
    out_buf[3..5].copy_from_slice(&0u16.to_be_bytes());
    out_buf[5..11].copy_from_slice(&seq_be[2..8]);
    out_buf[11..13].copy_from_slice(&47u16.to_be_bytes());

    out_buf[13] = MessageType::HelloVerifyRequest.as_u8();
    out_buf[14..17].copy_from_slice(&[0x00, 0x00, 35]);
    out_buf[17..19].copy_from_slice(&message_seq.to_be_bytes());
    out_buf[19..22].copy_from_slice(&[0x00, 0x00, 0x00]);
    out_buf[22..25].copy_from_slice(&[0x00, 0x00, 35]);

    // RFC 6347 §4.2.1: HelloVerifyRequest.server_version MUST be DTLS 1.0 (0xFEFF).
    out_buf[25..27].copy_from_slice(&ProtocolVersion::DTLS1_0.as_u16().to_be_bytes());
    out_buf[27] = 32;
    out_buf[28..60].copy_from_slice(&cookie_tag);

    CookieStatus::SendHelloVerifyRequest(DTLS12_HELLO_VERIFY_REQUEST_LEN)
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use super::*;
    use crate::dtls12::message::Dtls12CipherSuite;
    use crate::{Dtls, Output, PskResolver};

    #[derive(Debug)]
    struct StaticPsk;

    impl PskResolver for StaticPsk {
        fn resolve(&self, identity: &[u8]) -> Option<Vec<u8>> {
            (identity == b"dev-01").then(|| vec![0x42; 32])
        }
    }

    fn server_psk_config(cid: Option<Vec<u8>>) -> Arc<Config> {
        let mut builder = Config::builder()
            .with_psk_server(None, Arc::new(StaticPsk))
            .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8]);
        if let Some(cid) = cid {
            builder = builder.with_connection_id(cid);
        }
        Arc::new(builder.build().unwrap())
    }

    fn client_psk_config(cid: Option<Vec<u8>>) -> Arc<Config> {
        let mut builder = Config::builder()
            .with_psk_client(b"dev-01".to_vec(), Arc::new(StaticPsk))
            .dtls12_cipher_suites(&[Dtls12CipherSuite::PSK_AES128_CCM_8]);
        if let Some(cid) = cid {
            builder = builder.with_connection_id(cid);
        }
        Arc::new(builder.build().unwrap())
    }

    fn poll_packet_and_deadline(dtls: &mut Dtls, now: Instant) -> (Vec<u8>, Instant) {
        dtls.handle_timeout(now).unwrap();
        let mut buf = vec![0u8; 2048];
        let mut pkt = None;
        loop {
            match dtls.poll_output(&mut buf) {
                Output::Packet(p) => {
                    pkt = Some(p.to_vec());
                    dtls.handle_timeout(now).unwrap();
                }
                Output::Timeout(next) => {
                    return (pkt.expect("expected outgoing packet"), next);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn discards_garbage_and_short_packets() {
        let cfg = server_psk_config(None);
        let secrets = [[0xAA; 32]];
        let mut out = [0u8; 128];

        assert_eq!(
            verify_dtls12_cookie(&[], b"127.0.0.1:5000", &secrets, &cfg, &mut out),
            CookieStatus::Discard
        );
        assert_eq!(
            verify_dtls12_cookie(&[0x16; 96], b"127.0.0.1:5000", &secrets, &cfg, &mut out),
            CookieStatus::Discard
        );
        // Empty secrets slice must fail closed.
        assert_eq!(
            verify_dtls12_cookie(&[0x16; 96], b"127.0.0.1:5000", &[], &cfg, &mut out),
            CookieStatus::Discard
        );
    }

    #[test]
    fn full_psk_cid_handshake_after_stateless_cookie_gate() {
        let now = Instant::now();
        let listener_cfg = server_psk_config(None);
        let secrets = [[0x11; 32], [0x22; 32]];
        let peer_ctx = b"192.0.2.10:56840";

        let mut client = Dtls::new_12_psk(client_psk_config(Some(vec![0xC1, 0xD2])), now);
        client.set_active(true);

        // Flight 1: ClientHello without cookie -> stateless HelloVerifyRequest (0 server state).
        let (ch1, _) = poll_packet_and_deadline(&mut client, now);
        let mut hvr_buf = [0u8; 128];
        let status = verify_dtls12_cookie(&ch1, peer_ctx, &secrets, &listener_cfg, &mut hvr_buf);
        let CookieStatus::SendHelloVerifyRequest(hvr_len) = status else {
            panic!("expected SendHelloVerifyRequest, got {status:?}");
        };
        assert_eq!(hvr_len, DTLS12_HELLO_VERIFY_REQUEST_LEN);
        assert!(hvr_len < ch1.len(), "HVR must not amplify ClientHello");

        // Feed stateless HVR back to client -> client emits ClientHello #2 (seq=1) with cookie.
        client.handle_packet(&hvr_buf[..hvr_len]).unwrap();
        let mut buf = vec![0u8; 2048];
        let ch2 = match client.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            other => panic!("expected ClientHello #2 packet, got {other:?}"),
        };

        // Spoofed peer context must NOT verify with this cookie -> issues fresh HVR instead.
        let mut spoof_buf = [0u8; 128];
        assert!(matches!(
            verify_dtls12_cookie(
                &ch2,
                b"198.51.100.99:56840",
                &secrets,
                &listener_cfg,
                &mut spoof_buf
            ),
            CookieStatus::SendHelloVerifyRequest(DTLS12_HELLO_VERIFY_REQUEST_LEN)
        ));

        // Rotating secrets ([new, previous]) must still verify in-flight cookie!
        let rotated_secrets = [[0x99; 32], secrets[0]];
        let status2 = verify_dtls12_cookie(
            &ch2,
            peer_ctx,
            &rotated_secrets,
            &listener_cfg,
            &mut hvr_buf,
        );
        let CookieStatus::Verified(verified) = status2 else {
            panic!("expected Verified after secret rotation, got {status2:?}");
        };
        assert_eq!(verified.message_seq(), 1);
        assert_eq!(verified.record_seq(), 1);

        // Now allocate the real Dtls server and feed CH2 DIRECTLY into handle_packet
        // without calling handle_timeout first (matching the documented API contract).
        let server_cfg = server_psk_config(Some(vec![0x5E, 0x77, 0x01, 0x02]));
        let mut server = Dtls::new_12_psk_cookie_verified(server_cfg, verified, now);
        server.handle_packet(&ch2).unwrap();

        let mut client_connected = false;
        let mut server_connected = false;
        for _ in 0..16 {
            loop {
                match server.poll_output(&mut buf) {
                    Output::Packet(p) => {
                        let pkt = p.to_vec();
                        client.handle_packet(&pkt).unwrap();
                    }
                    Output::Connected => server_connected = true,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            loop {
                match client.poll_output(&mut buf) {
                    Output::Packet(p) => {
                        let pkt = p.to_vec();
                        server.handle_packet(&pkt).unwrap();
                    }
                    Output::Connected => client_connected = true,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            if client_connected && server_connected {
                break;
            }
        }
        assert!(client_connected && server_connected);
        assert_eq!(
            server.negotiated_connection_id(),
            Some(&[0x5E, 0x77, 0x01, 0x02][..])
        );

        // Verify bidirectional encrypted application data (with RFC 9146 CID framing).
        client.send_application_data(b"hello-coap").unwrap();
        let app_pkt = match client.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            other => panic!("expected encrypted app packet, got {other:?}"),
        };
        server.handle_packet(&app_pkt).unwrap();
        let mut got_app = None;
        loop {
            match server.poll_output(&mut buf) {
                Output::ApplicationData(d) => {
                    got_app = Some(d.to_vec());
                    break;
                }
                Output::Timeout(_) => break,
                _ => {}
            }
        }
        assert_eq!(got_app.as_deref(), Some(&b"hello-coap"[..]));
    }

    #[test]
    fn handles_retransmitted_client_hello_before_hvr() {
        let mut now = Instant::now();
        let listener_cfg = server_psk_config(None);
        let secrets = [[0x55; 32]];
        let peer_ctx = b"[2001:db8::1]:5684";

        let mut client = Dtls::new_12_psk(client_psk_config(None), now);
        client.set_active(true);

        // Initial CH1 (record_seq = 0) lost on the network; trigger two client RTO resends.
        let (_lost_ch1, mut deadline) = poll_packet_and_deadline(&mut client, now);
        now = deadline;
        let (_lost_ch1_rto1, next) = poll_packet_and_deadline(&mut client, now);
        deadline = next;
        now = deadline;
        let (ch1_retransmit, _) = poll_packet_and_deadline(&mut client, now);

        let mut hvr_buf = [0u8; 128];
        let CookieStatus::SendHelloVerifyRequest(len) = verify_dtls12_cookie(
            &ch1_retransmit,
            peer_ctx,
            &secrets,
            &listener_cfg,
            &mut hvr_buf,
        ) else {
            panic!("expected HVR on retransmitted CH1");
        };

        client.handle_packet(&hvr_buf[..len]).unwrap();
        let mut buf = vec![0u8; 2048];
        let ch2 = match client.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            other => panic!("expected CH2, got {other:?}"),
        };

        let CookieStatus::Verified(verified) =
            verify_dtls12_cookie(&ch2, peer_ctx, &secrets, &listener_cfg, &mut hvr_buf)
        else {
            panic!("expected Verified on CH2");
        };
        assert_eq!(verified.message_seq(), 1);
        assert_eq!(verified.record_seq(), 3);

        let mut server = Dtls::new_12_psk_cookie_verified(server_psk_config(None), verified, now);
        server.handle_timeout(now).unwrap();
        server.handle_packet(&ch2).unwrap();

        let mut server_connected = false;
        for _ in 0..16 {
            loop {
                match server.poll_output(&mut buf) {
                    Output::Packet(p) => client.handle_packet(p).unwrap(),
                    Output::Connected => server_connected = true,
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            loop {
                match client.poll_output(&mut buf) {
                    Output::Packet(p) => server.handle_packet(p).unwrap(),
                    Output::Timeout(_) => break,
                    _ => {}
                }
            }
            if server_connected {
                break;
            }
        }
        assert!(server_connected);
    }

    #[test]
    fn rejects_cid_swap_between_ch1_and_ch2() {
        let now = Instant::now();
        let listener_cfg = server_psk_config(None);
        let secrets = [[0x77; 32]];
        let peer_ctx = b"10.0.0.5:40000";

        // Client A offers CID [0x01] and obtains cookie; if CH2 mutates CID to [0x02],
        // the cookie bound to CID [0x01] must NOT verify!
        let mut client = Dtls::new_12_psk(client_psk_config(Some(vec![0x01])), now);
        client.set_active(true);
        let (ch1, _) = poll_packet_and_deadline(&mut client, now);

        let mut hvr_buf = [0u8; 128];
        let CookieStatus::SendHelloVerifyRequest(len) =
            verify_dtls12_cookie(&ch1, peer_ctx, &secrets, &listener_cfg, &mut hvr_buf)
        else {
            panic!("expected HVR");
        };
        client.handle_packet(&hvr_buf[..len]).unwrap();

        let mut buf = vec![0u8; 2048];
        let mut ch2 = match client.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            other => panic!("expected CH2, got {other:?}"),
        };
        // ConnectionId extension (0x0036, len 0x0002, cid_len 0x01, cid 0x01) is at the end of CH2.
        let last = ch2.len() - 1;
        assert_eq!(ch2[last], 0x01);
        ch2[last] = 0x02;

        assert!(matches!(
            verify_dtls12_cookie(&ch2, peer_ctx, &secrets, &listener_cfg, &mut hvr_buf),
            CookieStatus::SendHelloVerifyRequest(DTLS12_HELLO_VERIFY_REQUEST_LEN)
        ));
    }

    #[test]
    fn multi_hvr_across_stale_secret_accepts_ch3_at_message_seq_2() {
        let now = Instant::now();
        let listener_cfg = server_psk_config(None);
        let old_secrets = [[0x10; 32]];
        let new_secrets = [[0x20; 32]];
        let peer_ctx = b"192.0.2.55:56840";

        let mut client = Dtls::new_12_psk(client_psk_config(None), now);
        client.set_active(true);
        let (ch1, _) = poll_packet_and_deadline(&mut client, now);

        // 1. CH1(seq=0) gets HVR1 signed with old_secrets.
        let mut hvr1 = [0u8; 128];
        let CookieStatus::SendHelloVerifyRequest(hvr1_len) =
            verify_dtls12_cookie(&ch1, peer_ctx, &old_secrets, &listener_cfg, &mut hvr1)
        else {
            panic!("expected HVR1");
        };
        client.handle_packet(&hvr1[..hvr1_len]).unwrap();
        let mut buf = vec![0u8; 2048];
        let ch2 = match client.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            other => panic!("expected CH2, got {other:?}"),
        };

        // 2. Server restarted / rotated out old_secrets before CH2(seq=1) arrived -> HVR2(seq=1).
        let mut hvr2 = [0u8; 128];
        let CookieStatus::SendHelloVerifyRequest(hvr2_len) =
            verify_dtls12_cookie(&ch2, peer_ctx, &new_secrets, &listener_cfg, &mut hvr2)
        else {
            panic!("expected HVR2");
        };
        assert_eq!(hvr2_len, DTLS12_HELLO_VERIFY_REQUEST_LEN);
        assert_eq!(u16::from_be_bytes([hvr2[17], hvr2[18]]), 1);

        // 3. Standards-compliant client (e.g. mbedTLS/OpenSSL) sends CH3(message_seq=2, record_seq=2)
        //    carrying the new cookie from HVR2[28..60]. Construct CH3 from CH2 by updating record_seq,
        //    handshake message_seq, and the 32-byte cookie in place.
        let mut ch3 = ch2.clone();
        ch3[10] = 2; // epoch-0 record_seq = 2
        ch3[17..19].copy_from_slice(&2u16.to_be_bytes()); // handshake message_seq = 2
        // Cookie in ClientHello starts at: 13 (rec) + 12 (hs) + 2 (ver) + 32 (rand) + 1 (sid_len=0) + 1 (cookie_len=32) = 61
        assert_eq!(ch3[60], 32);
        ch3[61..93].copy_from_slice(&hvr2[28..60]);

        let CookieStatus::Verified(verified) =
            verify_dtls12_cookie(&ch3, peer_ctx, &new_secrets, &listener_cfg, &mut hvr1)
        else {
            panic!("CH3(message_seq=2) with valid refreshed cookie must verify");
        };
        assert_eq!(verified.message_seq(), 2);
        assert_eq!(verified.record_seq(), 2);

        // Server constructed from `verified` emits ServerHello with message_seq = 2!
        let mut server = Dtls::new_12_psk_cookie_verified(server_psk_config(None), verified, now);
        server.handle_packet(&ch3).unwrap();
        let sh_pkt = match server.poll_output(&mut buf) {
            Output::Packet(p) => p.to_vec(),
            other => panic!("expected ServerHello flight, got {other:?}"),
        };
        // First handshake in Flight 4 is ServerHello (msg_type = 2) with message_seq = 2!
        assert_eq!(sh_pkt[13], 2);
        assert_eq!(u16::from_be_bytes([sh_pkt[17], sh_pkt[18]]), 2);
    }
}

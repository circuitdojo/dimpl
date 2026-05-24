//! Session resumption types for the abbreviated DTLS 1.2 handshake (RFC 5246 §7.3).
//!
//! After every successful full handshake dimpl calls [`SessionStore::store`] with
//! the session ID and a [`StoredSession`]. On the next connection the client can
//! offer that ID in its `ClientHello`; if the server's [`SessionStore`] recognises
//! it, both sides skip the key-exchange flights and derive fresh traffic keys from
//! the cached master secret, completing the handshake in a single round-trip.

use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::Arc;

use subtle::ConstantTimeEq;

use crate::Config;
use crate::crypto::{HashAlgorithm, HmacProvider};
use crate::dtls12::message::Dtls12CipherSuite;

/// Domain-separation tag for binding a cached PSK session to the resolving PSK.
const PSK_SESSION_TAG_DOMAIN: &[u8] = b"dimpl-psk-session-v1";

/// Compute a 32-byte HMAC-SHA256 tag binding `(session_id, psk_identity)` to
/// `psk`. Stored on [`StoredSession`] so server-side resumption can verify the
/// current `PskResolver` key still matches without caching the raw PSK.
pub(crate) fn compute_psk_session_tag(
    hmac: &dyn HmacProvider,
    psk: &[u8],
    session_id: &[u8],
    identity: &[u8],
) -> Option<[u8; 32]> {
    if session_id.len() > u8::MAX as usize || identity.len() > u16::MAX as usize {
        return None;
    }
    let mut data = Vec::with_capacity(
        PSK_SESSION_TAG_DOMAIN.len() + 1 + session_id.len() + 2 + identity.len(),
    );
    data.extend_from_slice(PSK_SESSION_TAG_DOMAIN);
    data.push(session_id.len() as u8);
    data.extend_from_slice(session_id);
    data.extend_from_slice(&(identity.len() as u16).to_be_bytes());
    data.extend_from_slice(identity);
    let mut out = [0u8; 32];
    hmac.hmac(HashAlgorithm::SHA256, psk, &data, &mut out)
        .ok()?;
    Some(out)
}

/// Verify that a cached PSK [`StoredSession`] still matches `config`'s current
/// `PskResolver` (and `psk_identity` when `require_identity_match` is `true`,
/// i.e. on the client side).
pub(crate) fn verify_stored_psk_session(
    config: &Config,
    session_id: &[u8],
    session: &StoredSession,
    require_identity_match: bool,
) -> bool {
    let (Some(ident), Some(expected_tag), Some(resolver)) = (
        session.psk_identity.as_deref(),
        session.psk_tag.as_ref(),
        config.psk_resolver(),
    ) else {
        return false;
    };
    if require_identity_match && config.psk_identity() != Some(ident) {
        return false;
    }
    let Some(current_psk) = resolver.resolve(ident) else {
        return false;
    };
    let hmac_provider = config.crypto_provider().hmac_provider;
    let Some(actual_tag) = compute_psk_session_tag(hmac_provider, &current_psk, session_id, ident)
    else {
        return false;
    };
    bool::from(actual_tag.ct_eq(expected_tag))
}

/// A 48-byte master secret that zeroes itself on drop.
///
/// Used inside [`StoredSession`] to hold the master secret from a completed
/// full handshake so it can be reused by an abbreviated handshake without
/// running the key-exchange again.
pub struct MasterSecret([u8; 48]);

impl MasterSecret {
    /// Create from a 48-byte slice. Returns `Err` if `bytes.len() != 48`.
    pub fn new(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 48 {
            return Err(format!(
                "MasterSecret must be 48 bytes, got {}",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 48];
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// Return the raw master secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for MasterSecret {
    fn drop(&mut self) {
        // Zero the secret on drop to limit the window of exposure.
        self.0.fill(0);
    }
}

// Intentionally omit the secret value from debug output.
impl std::fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterSecret([redacted])")
    }
}

/// A cached DTLS 1.2 session produced by a completed full handshake.
///
/// Obtain via a [`SessionStore`]; dimpl calls [`SessionStore::store`] after
/// every successful full handshake and [`SessionStore::lookup`] at the start
/// of each new handshake when a non-empty `session_id` is offered.
#[non_exhaustive]
pub struct StoredSession {
    /// The 48-byte master secret from the original full handshake.
    pub master_secret: MasterSecret,
    /// The cipher suite negotiated during the original full handshake.
    pub cipher_suite: Dtls12CipherSuite,
    /// PSK identity authenticated during the original full handshake (PSK suites only).
    pub psk_identity: Option<Vec<u8>>,
    /// HMAC-SHA256 binding tag over `(session_id, psk_identity)` keyed by the PSK.
    pub(crate) psk_tag: Option<[u8; 32]>,
    /// Server leaf certificate DER from the original full handshake (certificate suites only).
    pub server_certificate: Option<Vec<u8>>,
    /// Client leaf certificate DER when client authentication occurred (certificate suites only).
    pub client_certificate: Option<Vec<u8>>,
}

impl std::fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSession")
            .field("master_secret", &self.master_secret)
            .field("cipher_suite", &self.cipher_suite)
            .field("psk_identity", &self.psk_identity)
            .field("psk_tag", &self.psk_tag.as_ref().map(|_| "[redacted]"))
            .field(
                "server_certificate_len",
                &self.server_certificate.as_ref().map(Vec::len),
            )
            .field(
                "client_certificate_len",
                &self.client_certificate.as_ref().map(Vec::len),
            )
            .finish()
    }
}

/// Persist and retrieve DTLS 1.2 sessions to enable abbreviated handshakes.
///
/// Implement this trait to provide session caching. dimpl calls [`store`]
/// after every successful full handshake and [`lookup`] when a client
/// offers a non-empty `session_id` in its `ClientHello`.
///
/// The same `Arc<dyn SessionStore>` is passed to the `Config` of every
/// connection on the server so entries written by one connection task are
/// visible to future connections without additional synchronisation.
///
/// # Thread safety
///
/// Implementations must be `Send + Sync` because one store instance is
/// shared across many concurrent connection tasks.
///
/// # Example — in-memory store
///
/// ```no_run
/// use std::collections::HashMap;
/// use std::sync::{Arc, Mutex};
/// use dimpl::{SessionStore, StoredSession};
///
/// struct MemoryStore(Mutex<HashMap<Vec<u8>, Arc<StoredSession>>>);
///
/// impl SessionStore for MemoryStore {
///     fn store(&self, id: &[u8], session: Arc<StoredSession>) {
///         self.0.lock().unwrap().insert(id.to_vec(), session);
///     }
///     fn lookup(&self, id: &[u8]) -> Option<Arc<StoredSession>> {
///         self.0.lock().unwrap().get(id).cloned()
///     }
/// }
/// ```
///
/// [`store`]: SessionStore::store
/// [`lookup`]: SessionStore::lookup
pub trait SessionStore: Send + Sync + UnwindSafe + RefUnwindSafe {
    /// Persist a session after a successful full handshake.
    ///
    /// `id` is the `session_id` bytes from the `ServerHello` (1–32 bytes).
    fn store(&self, id: &[u8], session: Arc<StoredSession>);

    /// Retrieve a previously stored session by ID, or `None` if unknown/expired.
    ///
    /// `id` is the `session_id` bytes offered by the client in `ClientHello`.
    fn lookup(&self, id: &[u8]) -> Option<Arc<StoredSession>>;
}

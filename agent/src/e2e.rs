//! End-to-end encryption between this PC and each parent app ("guardian-e2e-v1").
//!
//! The relay only passes messages along, so nothing it carries can be trusted or
//! left readable. Every connection from a parent app (the screen viewer and each
//! approval inbox) gets its own encrypted channel:
//!
//!  1. Both sides stretch the pairing code into a 32-byte key (PBKDF2-HMAC-SHA256,
//!     600,000 rounds, salted with the device ID). The code itself is never sent.
//!  2. Each side makes a one-time P-256 key pair and a random nonce and swaps the
//!     public halves (`e2e_hello` from the PC, `e2e_auth` from the parent app).
//!  3. The session keys come from HKDF over (ECDH secret + stretched code), salted
//!     with a hash of everything exchanged. Both sides then prove they hold those
//!     keys with an HMAC tag, so only someone who knows the pairing code can
//!     finish, in either direction: a fake relay or a fake "PC" gets nowhere, and
//!     a recording of the traffic can't be opened later even if the code leaks.
//!  4. From then on every message is AES-256-GCM with a counter that only goes up
//!     (one key per direction), so messages can't be read, changed or replayed.
//!
//! Inside the channel a parent app also signs the session with its own device key
//! (ECDSA P-256), so an approved parent can't be impersonated by knowing its ID.

use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use p256::{ecdh::EphemeralSecret, ecdsa::signature::Verifier, elliptic_curve::sec1::ToEncodedPoint, PublicKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const VERSION: u64 = 1;
pub const PBKDF2_ROUNDS: u32 = 600_000;
/// Record kinds (authenticated, so one can't be passed off as the other).
pub const JSON: u8 = 0;
pub const FRAME: u8 = 1;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
fn unb64(s: &str) -> Option<Vec<u8>> { B64.decode(s).ok() }
pub fn b64(b: &[u8]) -> String { B64.encode(b) }

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// The pairing code stretched into a key. Slow on purpose: guessing codes offline costs 600,000 hashes each.
pub fn psk(code: &str, device_id: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let salt = format!("guardian-psk-v1|{device_id}");
    pbkdf2::pbkdf2_hmac::<Sha256>(code.trim().to_uppercase().as_bytes(), salt.as_bytes(), PBKDF2_ROUNDS, &mut out);
    out
}

/// What the relay uses to recognise this PC. Derived from the stretched key, so it says nothing useful about the code.
pub fn relay_key(psk: &[u8; 32]) -> String {
    hmac(psk, b"guardian-relay-key-v1").iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Role { Viewer, Inbox }
impl Role { fn byte(self) -> u8 { match self { Role::Viewer => b'c', Role::Inbox => b'p' } } }

/// Hash of everything both sides said, so the keys only work for this exact conversation.
fn transcript(role: Role, device_id: &str, agent_nonce: &[u8], agent_pub: &[u8], parent_nonce: &[u8], parent_pub: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"guardian-e2e-v1\0");
    h.update([role.byte()]);
    h.update(device_id.as_bytes());
    h.update(agent_nonce); h.update(agent_pub); h.update(parent_nonce); h.update(parent_pub);
    h.finalize().into()
}

struct Keys { a2p: [u8; 32], p2a: [u8; 32], confirm_parent: [u8; 32], confirm_agent: [u8; 32] }
fn derive(shared: &[u8], psk: &[u8; 32], th: &[u8; 32]) -> Keys {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(shared); ikm.extend_from_slice(psk);
    let mut okm = [0u8; 128];
    hkdf::Hkdf::<Sha256>::new(Some(th), &ikm).expand(b"guardian-e2e-v1 keys", &mut okm).expect("hkdf length");
    let part = |i: usize| -> [u8; 32] { okm[i * 32..(i + 1) * 32].try_into().unwrap() };
    Keys { a2p: part(0), p2a: part(1), confirm_parent: part(2), confirm_agent: part(3) }
}

fn nonce(n: u64) -> [u8; 12] { let mut v = [0u8; 12]; v[4..].copy_from_slice(&n.to_be_bytes()); v }

/// Encrypts what this PC sends on one channel.
pub struct Sealer { key: Aes256Gcm, n: u64 }
impl Sealer {
    fn new(k: &[u8; 32]) -> Self { Sealer { key: Aes256Gcm::new_from_slice(k).expect("key"), n: 0 } }
    fn seal(&mut self, kind: u8, data: &[u8]) -> (u64, Vec<u8>) {
        self.n += 1;
        let ct = self.key.encrypt(Nonce::from_slice(&nonce(self.n)), Payload { msg: data, aad: &[kind] }).expect("encrypt");
        (self.n, ct)
    }
    /// For the viewer socket: [kind][counter, 8 bytes][ciphertext].
    pub fn seal_bin(&mut self, kind: u8, data: &[u8]) -> Vec<u8> {
        let (n, ct) = self.seal(kind, data);
        let mut out = Vec::with_capacity(9 + ct.len());
        out.push(kind); out.extend_from_slice(&n.to_be_bytes()); out.extend_from_slice(&ct);
        out
    }
    /// For inbox sockets, which carry JSON: {"type":"e2e","n":counter,"c":base64}.
    pub fn seal_json(&mut self, v: &Value) -> Value {
        let (n, ct) = self.seal(JSON, v.to_string().as_bytes());
        json!({"type":"e2e","n":n,"c":b64(&ct)})
    }
}

/// Decrypts what a parent app sends on one channel. Counters must keep rising, so nothing can be replayed.
pub struct Opener { key: Aes256Gcm, last: u64 }
impl Opener {
    fn new(k: &[u8; 32]) -> Self { Opener { key: Aes256Gcm::new_from_slice(k).expect("key"), last: 0 } }
    fn open(&mut self, kind: u8, n: u64, ct: &[u8]) -> Option<Vec<u8>> {
        if n <= self.last { return None; }
        let pt = self.key.decrypt(Nonce::from_slice(&nonce(n)), Payload { msg: ct, aad: &[kind] }).ok()?;
        self.last = n;
        Some(pt)
    }
    pub fn open_bin(&mut self, rec: &[u8]) -> Option<(u8, Vec<u8>)> {
        if rec.len() < 9 + 16 { return None; }
        let n = u64::from_be_bytes(rec[1..9].try_into().ok()?);
        Some((rec[0], self.open(rec[0], n, &rec[9..])?))
    }
    pub fn open_json(&mut self, v: &Value) -> Option<Value> {
        let pt = self.open(JSON, v["n"].as_u64()?, &unb64(v["c"].as_str()?)?)?;
        serde_json::from_slice(&pt).ok()
    }
}

/// The parent app's half of the handshake, as it arrives.
#[derive(Deserialize, Debug)]
pub struct AuthMsg {
    #[serde(default)] pub v: u64,
    #[serde(default)] pub nonce: String,
    #[serde(default, rename = "pub")] pub public: String,
    #[serde(default)] pub tag: String,
}

/// An open channel: both directions plus the hash that names this session.
pub struct Channel { pub sealer: Sealer, pub opener: Opener, pub th: [u8; 32], pub ready: Value }

/// This PC's half of a handshake that has been offered and not yet answered.
pub struct Handshake { secret: EphemeralSecret, nonce: [u8; 32], public: Vec<u8>, role: Role }
impl Handshake {
    pub fn new(role: Role) -> Self {
        let secret = EphemeralSecret::random(&mut rand::rngs::OsRng);
        let public = secret.public_key().to_encoded_point(false).as_bytes().to_vec();
        Handshake { secret, nonce: rand::random(), public, role }
    }
    pub fn hello(&self) -> Value {
        json!({"type":"e2e_hello","v":VERSION,"nonce":b64(&self.nonce),"pub":b64(&self.public)})
    }
    /// Checks the parent app's answer. `None` means it didn't know the pairing code (or sent nonsense).
    pub fn finish(self, psk: &[u8; 32], device_id: &str, m: &AuthMsg) -> Option<Channel> {
        if m.v != VERSION { return None; }
        let (pn, pp, tag) = (unb64(&m.nonce)?, unb64(&m.public)?, unb64(&m.tag)?);
        if pn.len() != 32 || pp.len() != 65 { return None; }
        let peer = PublicKey::from_sec1_bytes(&pp).ok()?; // also checks the point is on the curve
        let shared = self.secret.diffie_hellman(&peer);
        let th = transcript(self.role, device_id, &self.nonce, &self.public, &pn, &pp);
        let k = derive(shared.raw_secret_bytes(), psk, &th);
        if !bool::from(hmac(&k.confirm_parent, &th).ct_eq(&tag)) { return None; }
        Some(Channel {
            sealer: Sealer::new(&k.a2p), opener: Opener::new(&k.p2a), th,
            ready: json!({"type":"e2e_ready","tag":b64(&hmac(&k.confirm_agent, &th))}),
        })
    }
}

/// What a parent app signs with its device key to prove it is the same app as last time.
fn device_message(th: &[u8; 32]) -> Vec<u8> { [b"guardian-device-v1".as_slice(), th].concat() }

/// True if `sig` (base64, r||s) is this session signed by the device key `key` (base64, 65-byte P-256 point).
pub fn verify_device(key: &str, sig: &str, th: &[u8; 32]) -> bool {
    let (Some(k), Some(s)) = (unb64(key), unb64(sig)) else { return false };
    if k.len() != 65 { return false; }
    let (Ok(vk), Ok(sig)) = (p256::ecdsa::VerifyingKey::from_sec1_bytes(&k), p256::ecdsa::Signature::from_slice(&s)) else { return false };
    vk.verify(&device_message(th), &sig).is_ok()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    /// A parent app's side of the handshake, for tests.
    pub struct Parent { pub sealer: Sealer, pub opener: Opener, pub th: [u8; 32], pub auth: Value, confirm_agent: [u8; 32] }
    impl Parent {
        pub fn answer(role: Role, device_id: &str, psk: &[u8; 32], hello: &Value) -> Parent {
            let secret = EphemeralSecret::random(&mut rand::rngs::OsRng);
            let public = secret.public_key().to_encoded_point(false).as_bytes().to_vec();
            let pn: [u8; 32] = rand::random();
            let (an, ap) = (unb64(hello["nonce"].as_str().unwrap()).unwrap(), unb64(hello["pub"].as_str().unwrap()).unwrap());
            let shared = secret.diffie_hellman(&PublicKey::from_sec1_bytes(&ap).unwrap());
            let th = transcript(role, device_id, &an, &ap, &pn, &public);
            let k = derive(shared.raw_secret_bytes(), psk, &th);
            Parent {
                // The parent sends with p2a and reads a2p: the mirror image of the PC.
                sealer: Sealer::new(&k.p2a), opener: Opener::new(&k.a2p), th,
                auth: json!({"type":"e2e_auth","v":VERSION,"nonce":b64(&pn),"pub":b64(&public),"tag":b64(&hmac(&k.confirm_parent, &th))}),
                confirm_agent: k.confirm_agent,
            }
        }
        pub fn agent_is_real(&self, ready: &Value) -> bool {
            unb64(ready["tag"].as_str().unwrap_or("")).map_or(false, |t| bool::from(hmac(&self.confirm_agent, &self.th).ct_eq(&t)))
        }
    }
    pub fn device_key() -> (SigningKey, String) {
        let sk = SigningKey::random(&mut rand::rngs::OsRng);
        let public = b64(sk.verifying_key().to_encoded_point(false).as_bytes());
        (sk, public)
    }
    pub fn sign_device(sk: &SigningKey, th: &[u8; 32]) -> String {
        let s: p256::ecdsa::Signature = sk.sign(&device_message(th));
        b64(&s.to_bytes())
    }
    fn auth_of(p: &Parent) -> AuthMsg { serde_json::from_value(p.auth.clone()).unwrap() }

    #[test]
    fn both_sides_agree_and_talk() {
        let key = psk("ABCDEFGH2345", "123456789");
        let hs = Handshake::new(Role::Inbox);
        let mut parent = Parent::answer(Role::Inbox, "123456789", &key, &hs.hello());
        let mut ch = hs.finish(&key, "123456789", &auth_of(&parent)).expect("right code is accepted");
        assert!(parent.agent_is_real(&ch.ready));
        // parent -> PC
        let m = parent.sealer.seal_json(&json!({"type":"list_apps"}));
        assert_eq!(ch.opener.open_json(&m).unwrap()["type"], "list_apps");
        // PC -> parent, binary
        let rec = ch.sealer.seal_bin(FRAME, b"jpeg bytes");
        assert!(!rec.windows(4).any(|w| w == b"jpeg"), "frames aren't readable in transit");
        assert_eq!(parent.opener.open_bin(&rec).unwrap(), (FRAME, b"jpeg bytes".to_vec()));
    }

    #[test]
    fn wrong_code_is_refused_both_ways() {
        let (real, wrong) = (psk("ABCDEFGH2345", "123456789"), psk("ABCDEFGH2346", "123456789"));
        let hs = Handshake::new(Role::Viewer);
        let parent = Parent::answer(Role::Viewer, "123456789", &wrong, &hs.hello());
        assert!(hs.finish(&real, "123456789", &auth_of(&parent)).is_none(), "PC refuses a parent with the wrong code");
        // A fake PC that doesn't know the code can't convince the parent app either.
        let fake = Handshake::new(Role::Viewer);
        let parent = Parent::answer(Role::Viewer, "123456789", &real, &fake.hello());
        let ch = fake.finish(&wrong, "123456789", &auth_of(&parent));
        assert!(ch.is_none());
        assert!(!parent.agent_is_real(&json!({"tag": b64(&[0u8; 32])})));
    }

    #[test]
    fn answers_cannot_be_moved_between_sessions_or_roles() {
        let key = psk("ABCDEFGH2345", "123456789");
        let (a, b) = (Handshake::new(Role::Inbox), Handshake::new(Role::Inbox));
        let for_a = Parent::answer(Role::Inbox, "123456789", &key, &a.hello());
        assert!(b.finish(&key, "123456789", &auth_of(&for_a)).is_none(), "an answer to one hello doesn't fit another");
        let c = Handshake::new(Role::Viewer);
        let as_inbox = Parent::answer(Role::Inbox, "123456789", &key, &c.hello());
        assert!(c.finish(&key, "123456789", &auth_of(&as_inbox)).is_none(), "inbox answers don't open the viewer");
        let d = Handshake::new(Role::Inbox);
        let other_pc = Parent::answer(Role::Inbox, "987654321", &key, &d.hello());
        assert!(d.finish(&key, "123456789", &auth_of(&other_pc)).is_none());
    }

    #[test]
    fn tampering_and_replays_are_rejected() {
        let key = psk("ABCDEFGH2345", "123456789");
        let hs = Handshake::new(Role::Inbox);
        let mut parent = Parent::answer(Role::Inbox, "123456789", &key, &hs.hello());
        let mut ch = hs.finish(&key, "123456789", &auth_of(&parent)).unwrap();
        let first = parent.sealer.seal_json(&json!({"type":"power","action":"lock"}));
        let second = parent.sealer.seal_json(&json!({"type":"list_apps"}));
        assert!(ch.opener.open_json(&first).is_some());
        assert!(ch.opener.open_json(&first).is_none(), "the same message twice is a replay");
        let mut bent = second.clone();
        let mut ct = unb64(bent["c"].as_str().unwrap()).unwrap(); ct[0] ^= 1; bent["c"] = json!(b64(&ct));
        assert!(ch.opener.open_json(&bent).is_none(), "a changed message doesn't open");
        assert!(ch.opener.open_json(&second).is_some(), "the untouched one still does");
        // A JSON record can't be replayed as a screen frame, or the other way round.
        let mut rec = ch.sealer.seal_bin(JSON, b"{}"); rec[0] = FRAME;
        assert!(parent.opener.open_bin(&rec).is_none());
    }

    #[test]
    fn bad_points_and_garbage_are_refused() {
        let key = psk("ABCDEFGH2345", "123456789");
        for public in [b64(&[4u8; 65]), b64(&[0u8; 65]), "!!".into(), b64(&[4u8; 10])] {
            let m = AuthMsg { v: VERSION, nonce: b64(&[1u8; 32]), public, tag: b64(&[0u8; 32]) };
            assert!(Handshake::new(Role::Inbox).finish(&key, "123456789", &m).is_none());
        }
        let m = AuthMsg { v: 2, nonce: b64(&[1u8; 32]), public: b64(&[4u8; 65]), tag: String::new() };
        assert!(Handshake::new(Role::Inbox).finish(&key, "123456789", &m).is_none());
    }

    #[test]
    fn device_signatures() {
        let (sk, public) = device_key();
        let th = [7u8; 32];
        let sig = sign_device(&sk, &th);
        assert!(verify_device(&public, &sig, &th));
        assert!(!verify_device(&public, &sig, &[8u8; 32]), "a signature for another session is refused");
        assert!(!verify_device(&device_key().1, &sig, &th), "someone else's key is refused");
        assert!(!verify_device("", "", &th));
    }

    /// The same numbers are checked by relay/test/e2e.test.mjs, so the app and the PC can't drift apart.
    #[test]
    fn matches_the_parent_app() {
        let key = psk(" abcdefgh2345 ", "123456789");
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&key), "8b7b04e62d4bfcac782a3df7d17f90a0aa2cff9502ed2c58498b0013214a86c6");
        let th = transcript(Role::Inbox, "123456789", &[1u8; 32], &[2u8; 65], &[3u8; 32], &[4u8; 65]);
        assert_eq!(hex(&th), "6ee9405447c796795ca799fe7b979758b02e3d44784e029dc1398de8fe4fd7b5");
        let k = derive(&[5u8; 32], &key, &th);
        assert_eq!(hex(&k.a2p), "023634f66ddb9d14bfd16bfcaebb88e18e2d5bcb16d8cb944f9ad1e975e319b3");
        assert_eq!(hex(&k.p2a), "d1526e38ed7c56b93a7acb268b52366deafc4a855f00ef5212c1fac13675ca5a");
        assert_eq!(hex(&hmac(&k.confirm_parent, &th)), "32d6193c2d2690275a17fb27e966ed40009c7331f20ca66179e67ac99b1eb237");
        assert_eq!(hex(&hmac(&k.confirm_agent, &th)), "c13a77a7347d661b3360fb354b677d246b05935c300c2841ec37a1635b67f097");
        assert_eq!(hex(&Sealer::new(&k.a2p).seal_bin(JSON, b"{\"type\":\"hi\"}")), "000000000000000001c521269fa47b1100a8f9fcbd80a113315c84b7101b325bd14f8bab721b");
    }
}

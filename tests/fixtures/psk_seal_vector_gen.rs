//! Reference vector generator for KAN-12608 (tests/test_psk_seal.py).
//! Seals fixed plaintexts with muon-link's hpke 0.13 crate (the suite of
//! ADR 0028) so the Python opener is checked against an independent
//! implementation. The sender randomness is a fixed byte stream, so the output is
//! reproducible. Test keys only; none is ever used outside tests.
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable as _, OpModeS, Serializable as _};

struct Fixed(u8);
impl hpke::rand_core::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 { let mut b = [0u8; 4]; self.fill_bytes(&mut b); u32::from_le_bytes(b) }
    fn next_u64(&mut self) -> u64 { let mut b = [0u8; 8]; self.fill_bytes(&mut b); u64::from_le_bytes(b) }
    fn fill_bytes(&mut self, dest: &mut [u8]) { for d in dest.iter_mut() { self.0 = self.0.wrapping_add(7); *d = self.0; } }
}
impl hpke::rand_core::CryptoRng for Fixed {}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn seal(sk: &[u8; 32], seed: u8, info: &[u8], aad: &[u8], pt: &[u8]) -> (String, String, String) {
    let sk_r = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(sk).unwrap();
    let pk_r = <X25519HkdfSha256 as hpke::Kem>::sk_to_pk(&sk_r);
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
        &OpModeS::Base, &pk_r, info, pt, aad, &mut Fixed(seed)).unwrap();
    (hex(&pk_r.to_bytes()), hex(&enc.to_bytes()), hex(&ct))
}

fn main() {
    let sk = [0x42u8; 32];
    let info = b"muon-setup-psk-v1";
    // v=1, kid = 01..08, field "psk", security "wpa2", ssid "Caf\u{e9} \u{1f4f6}" (UTF-8)
    let mut aad = vec![1u8, 8, 1, 2, 3, 4, 5, 6, 7, 8, 3];
    aad.extend_from_slice(b"psk");
    aad.push(4); aad.extend_from_slice(b"wpa2");
    let ssid = "Caf\u{e9} \u{1f4f6}".as_bytes();
    aad.push(ssid.len() as u8); aad.extend_from_slice(ssid);
    let secret = "pa55w0rd \u{fc}mlaut";
    let mut pt = [0u8; 64];
    pt[0] = secret.len() as u8; pt[1..1 + secret.len()].copy_from_slice(secret.as_bytes());
    let (pk, enc, ct) = seal(&sk, 9, info, &aad, &pt);
    println!("sk_r={}\npk_r={}\naad={}\npt={}\nenc={}\nct={}", hex(&sk), pk, hex(&aad), hex(&pt), enc, ct);
}

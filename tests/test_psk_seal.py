"""KAN-12608: the HPKE seal for the set-up Wi-Fi password (psk_seal.py).

Unit tests of the opener, against the RFC 9180 Appendix A.2.1 vector and a
vector sealed by muon-link's `hpke` 0.13 crate (tests/fixtures/
psk_seal_vector_gen.rs), plus the properties the design promises: binding,
padding, replay, rotation, and a key that never reaches a disk or a log. The
test-side `seal()` is the client's half, written from the same envelope
description; every key here is an ephemeral test key.
"""
from __future__ import annotations

import base64
import builtins
import logging
import os
from typing import Any, Dict, Optional

import libnacl
import pytest

from moonraker.components.muon_setup import psk_seal
from moonraker.components.muon_setup.psk_seal import (
    KeyRotated, PskSealer, SealError)

SECRET = "correct horse battery"
SSID = "HomeWiFi"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pad(secret: str, raw: bool = False) -> bytes:
    body = bytes.fromhex(secret) if raw else secret.encode("utf-8")
    head = len(body) | (psk_seal.RAW_FLAG if raw else 0)
    return (bytes([head]) + body).ljust(psk_seal.PLAINTEXT_LEN, b"\x00")


def hpke_seal(pub: bytes, info: bytes, aad: bytes, plain: bytes,
              ek: Optional[bytes] = None) -> Any:
    """RFC 9180 SetupBaseS + Seal at sequence number 0 (the client)."""
    ek = ek or os.urandom(32)
    enc = libnacl.crypto_scalarmult_base(ek)
    import ctypes
    out = ctypes.create_string_buffer(32)
    assert libnacl.nacl.crypto_scalarmult(out, ek, pub) == 0
    shared = psk_seal.kem_shared_secret(out.raw, enc, pub)
    key, nonce = psk_seal.key_schedule(shared, info)
    ct = libnacl.crypto_aead_chacha20poly1305_ietf_encrypt(
        plain, aad, nonce, key)
    return enc, ct


def seal(sealer: PskSealer, secret: str = SECRET, *, field: str = "psk",
         security: str = "wpa2", ssid: str = SSID, raw: bool = False,
         plain: Optional[bytes] = None) -> Dict[str, Any]:
    pub = psk_seal._unb64(sealer.public()["pub"], 32)
    kid = psk_seal._unb64(sealer.public()["kid"], 8)
    aad = psk_seal.build_aad(kid, field, security, ssid)
    enc, ct = hpke_seal(pub, psk_seal.INFO, aad,
                        plain if plain is not None else pad(secret, raw))
    return {"v": 1, "kid": b64(kid), "enc": b64(enc), "ct": b64(ct)}


def opened(sealer: PskSealer, sealed: Any, **kw: Any) -> str:
    kw.setdefault("field", "psk")
    kw.setdefault("security", "wpa2")
    kw.setdefault("ssid", SSID)
    return sealer.open(sealed, **kw)[0]


@pytest.fixture
def sealer() -> PskSealer:
    return PskSealer()


class TestVectors:
    def test_rfc9180_a2_1_base_mode_chacha20poly1305(self):
        """RFC 9180 Appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
        ChaCha20Poly1305, base mode, sequence number 0."""
        sk_rm = bytes.fromhex(
            "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
        pk_rm = bytes.fromhex(
            "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
        enc = bytes.fromhex(
            "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
        info = bytes.fromhex("4f6465206f6e2061204772656369616e2055726e")
        aad = bytes.fromhex("436f756e742d30")
        ct = bytes.fromhex(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db"
            "21993c62ce81883d2dd1b51a28")
        pt = bytes.fromhex(
            "4265617574792069732074727574682c20747275746820626561757479")
        assert libnacl.crypto_scalarmult_base(sk_rm) == pk_rm
        # The intermediate values the RFC prints.
        shared = psk_seal.kem_shared_secret(
            psk_seal._dh(sk_rm, enc), enc, pk_rm)
        assert shared.hex() == (
            "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7")
        key, nonce = psk_seal.key_schedule(shared, info)
        assert key.hex() == (
            "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91")
        assert nonce.hex() == "5c4d98150661b848853b547f"
        assert psk_seal.hpke_open(sk_rm, enc, info, aad, ct) == pt

    def test_rfc_vector_with_a_flipped_bit_is_refused(self):
        sk_rm = bytes.fromhex(
            "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
        enc = bytes.fromhex(
            "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
        ct = bytearray.fromhex(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db"
            "21993c62ce81883d2dd1b51a28")
        ct[3] ^= 1
        with pytest.raises(SealError):
            psk_seal.hpke_open(sk_rm, enc, b"x", b"y", bytes(ct))

    def test_a_vector_sealed_by_the_rust_hpke_crate_opens(self):
        """Sealed by muon-link's `hpke` 0.13 (tests/fixtures/
        psk_seal_vector_gen.rs): the envelope's aad with a non-ASCII SSID
        ("Caf\u00e9 \U0001f4f6") and a non-ASCII secret."""
        sk = bytes.fromhex("42" * 32)
        aad = bytes.fromhex(
            "010801020304050607080370736b04777061320a436166c3a920f09f93b6")
        enc = bytes.fromhex(
            "cfbcd9b2001e2793bf3ff7216d664daf9e868023814045c018925305c9398118")
        ct = bytes.fromhex(
            "3750bf4630de36f65860d1018266688441f97e2dfd7e675fc018b5000c3be1bf"
            "b90529772564fd05d0a2ec74bf001d790c04ae1d05a8f61ba2e2066744696c2e"
            "b320dea105b96aaab06bdfe5c98111f1")
        assert libnacl.crypto_scalarmult_base(sk).hex() == (
            "132c442be010fbd57e72603328aa76e71fccc1503aae219327d14d9c9993f472")
        # Our own aad builder produces the bytes the Rust side used.
        assert psk_seal.build_aad(
            bytes(range(1, 9)), "psk", "wpa2", "Caf\u00e9 \U0001f4f6") == aad
        plain = psk_seal.hpke_open(sk, enc, psk_seal.INFO, aad, ct)
        assert psk_seal.unpad(plain) == "pa55w0rd \u00fcmlaut"

    def test_aad_is_length_prefixed_binary(self):
        aad = psk_seal.build_aad(b"\x01" * 8, "psk", "", "")
        assert aad == bytes([1, 8]) + b"\x01" * 8 + b"\x03psk\x00\x00"


class TestRoundTrip:
    def test_round_trip(self, sealer: PskSealer):
        assert opened(sealer, seal(sealer)) == SECRET

    @pytest.mark.parametrize("ssid", ["a", "Caf\u00e9", "\u5bb6\u5ead WiFi",
                                      "\U0001f4f6net", "x" * 32])
    def test_non_ascii_ssids(self, sealer: PskSealer, ssid: str):
        assert opened(sealer, seal(sealer, ssid=ssid), ssid=ssid) == SECRET

    def test_a_64_hex_psk_travels_as_32_raw_bytes(self, sealer: PskSealer):
        hexpsk = "ab" * 32
        assert opened(sealer, seal(sealer, hexpsk, raw=True)) == hexpsk

    def test_63_byte_secret_and_8_byte_secret(self, sealer: PskSealer):
        assert opened(sealer, seal(sealer, "p" * 63)) == "p" * 63
        assert opened(sealer, seal(sealer, "p" * 8)) == "p" * 8

    @pytest.mark.parametrize("field", ["psk", "password", "printer_password"])
    def test_each_field(self, sealer: PskSealer, field: str):
        sealed = seal(sealer, field=field)
        assert opened(sealer, sealed, field=field) == SECRET

    def test_the_public_value(self, sealer: PskSealer):
        pub = sealer.public()
        assert pub["v"] == 1 and pub["suite"] == psk_seal.SUITE
        assert len(psk_seal._unb64(pub["pub"], 32)) == 32
        assert set(pub) == {"v", "suite", "kid", "pub"}


class TestRefusals:
    def test_another_key_cannot_open(self, sealer: PskSealer):
        """Sealed to a different printer's key, with this printer's kid."""
        other = PskSealer()
        sealed = seal(other)
        sealed["kid"] = sealer.public()["kid"]
        with pytest.raises(SealError):
            opened(sealer, sealed)

    def test_a_stale_kid_is_key_rotated(self, sealer: PskSealer):
        sealed = seal(sealer)
        sealer.rotate()
        with pytest.raises(KeyRotated):
            opened(sealer, sealed)

    @pytest.mark.parametrize("change", [
        {"ssid": "OtherWiFi"}, {"security": "wpa3"}, {"security": None},
        {"field": "password"}, {"field": "printer_password"},
    ])
    def test_binding_mismatch_is_refused(self, sealer: PskSealer,
                                         change: Dict[str, Any]):
        sealed = seal(sealer)
        with pytest.raises(SealError):
            opened(sealer, sealed, **change)

    def test_a_lone_surrogate_ssid_is_a_refusal_not_a_crash(
            self, sealer: PskSealer):
        with pytest.raises(SealError):
            opened(sealer, seal(sealer), ssid="\ud800")

    def test_replay_is_refused_once_recorded(self, sealer: PskSealer):
        sealed = seal(sealer)
        secret, enc = sealer.open(sealed, field="psk", security="wpa2",
                                  ssid=SSID)
        # Not recorded yet (the write may still fail): usable again.
        assert opened(sealer, sealed) == secret
        sealer.record(enc)
        with pytest.raises(SealError):
            opened(sealer, sealed)

    def test_a_fresh_seal_of_the_same_secret_is_not_a_replay(
            self, sealer: PskSealer):
        _, enc = sealer.open(seal(sealer), field="psk", security="wpa2",
                             ssid=SSID)
        sealer.record(enc)
        assert opened(sealer, seal(sealer)) == SECRET

    def test_the_replay_set_is_capped_and_rotates_the_key(
            self, sealer: PskSealer):
        first_kid = sealer.public()["kid"]
        old = seal(sealer)
        for _ in range(psk_seal.REPLAY_CAP - 1):
            sealer.record(os.urandom(32))
        assert sealer.public()["kid"] == first_kid
        sealer.record(os.urandom(32))
        assert sealer.public()["kid"] != first_kid
        assert len(sealer._seen) == 0
        with pytest.raises(KeyRotated):
            opened(sealer, old)

    def test_a_low_order_enc_is_refused(self, sealer: PskSealer):
        """RFC 9180 7.1.4: an all-zero DH output is refused."""
        sealed = seal(sealer)
        for point in (bytes(32), b"\x01" + bytes(31)):
            sealed["enc"] = b64(point)
            with pytest.raises(SealError):
                opened(sealer, sealed)

    def test_a_flipped_ciphertext_bit_is_refused(self, sealer: PskSealer):
        sealed = seal(sealer)
        raw = bytearray(base64.urlsafe_b64decode(sealed["ct"] + "="))
        raw[5] ^= 1
        sealed["ct"] = b64(bytes(raw))
        with pytest.raises(SealError):
            opened(sealer, sealed)

    @pytest.mark.parametrize("mutate", [
        lambda s: s.pop("kid"),
        lambda s: s.update(extra=1),
        lambda s: s.update(v=2),
        lambda s: s.update(v=True),
        lambda s: s.update(v="1"),
        lambda s: s.update(enc=s["enc"] + "="),
        lambda s: s.update(enc=s["enc"][:-1]),
        lambda s: s.update(ct=s["ct"][:-4]),
        lambda s: s.update(ct=s["ct"] + "AAAA"),
        lambda s: s.update(ct="+" + s["ct"][1:]),
        lambda s: s.update(ct=s["ct"] + "\n"),
        lambda s: s.update(enc=5),
        lambda s: s.update(ct=None),
    ])
    def test_malformed_envelopes(self, sealer: PskSealer, mutate: Any):
        sealed = seal(sealer)
        mutate(sealed)
        with pytest.raises(SealError):
            opened(sealer, sealed)

    @pytest.mark.parametrize("sealed", [None, "x", 5, [], {}])
    def test_not_an_envelope(self, sealer: PskSealer, sealed: Any):
        with pytest.raises(SealError):
            opened(sealer, sealed)

    def test_an_unknown_field_name_is_refused(self, sealer: PskSealer):
        with pytest.raises(SealError):
            sealer.open(seal(sealer, field="psk"), field="admin",
                        security="wpa2", ssid=SSID)

    def test_a_non_canonical_base64_alias_is_refused(self, sealer: PskSealer):
        """43 characters carry 258 bits; the last character has two spare
        bits. A second spelling of the same `enc` would dodge the replay
        set, so only the canonical spelling opens."""
        sealed = seal(sealer)
        alphabet = ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                    "0123456789-_")
        last = alphabet.index(sealed["enc"][-1])
        alias = alphabet[last ^ 1]
        sealed["enc"] = sealed["enc"][:-1] + alias
        with pytest.raises(SealError):
            opened(sealer, sealed)


class TestPadding:
    def test_ciphertext_length_does_not_reveal_the_secret_length(
            self, sealer: PskSealer):
        lengths = {len(base64.urlsafe_b64decode(
            seal(sealer, "p" * n)["ct"] + "=")) for n in (8, 20, 40, 63)}
        assert lengths == {psk_seal.CT_LEN}
        assert psk_seal.CT_LEN == psk_seal.PLAINTEXT_LEN + 16

    @pytest.mark.parametrize("plain", [
        bytes([8]) + b"password" + bytes(54) + b"\x01",    # junk in padding
        bytes([64]) + bytes(63),                             # length > 63
        bytes([0x80 | 31]) + bytes(63),                      # raw but not 32
        bytes([0x80 | 33]) + bytes(63),
        bytes([4]) + b"\xff\xfe\xfd\xfc" + bytes(59),        # not UTF-8
        bytes([8]) + b"password" + bytes(50),                # 59 bytes
        bytes([8]) + b"password" + bytes(60),                # 69 bytes
    ])
    def test_malformed_plaintext_is_refused(self, sealer: PskSealer,
                                            plain: bytes):
        with pytest.raises(SealError):
            opened(sealer, seal(sealer, plain=plain))


class TestKeyHandling:
    def test_the_key_is_new_each_time_and_in_ram_only(self):
        a, b = PskSealer(), PskSealer()
        assert a.public()["pub"] != b.public()["pub"]
        old = a.public()["pub"]
        a.rotate()
        assert a.public()["pub"] != old

    def test_the_private_key_is_not_in_any_public_text(self, sealer: PskSealer):
        sk = sealer._sk
        for text in (repr(sealer), str(sealer), repr(sealer.public())):
            assert sk.hex() not in text and b64(sk) not in text
            assert repr(sk) not in text

    def test_nothing_is_written_to_disk_and_nothing_is_logged(
            self, caplog: Any, tmp_path: Any, monkeypatch: Any):
        """Make a key, seal, open, refuse, replay, rotate: no file is opened
        for writing, nothing lands in cwd, and the log carries no key or
        secret."""
        monkeypatch.chdir(tmp_path)
        writes = []
        real_open = builtins.open

        def spy_open(file: Any, mode: str = "r", *a: Any, **kw: Any) -> Any:
            if any(c in str(mode) for c in "wax+"):
                writes.append(file)
            return real_open(file, mode, *a, **kw)

        monkeypatch.setattr(builtins, "open", spy_open)
        real_os_open = os.open

        def spy_os_open(path: Any, flags: int, *a: Any, **kw: Any) -> Any:
            if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
                writes.append(path)
            return real_os_open(path, flags, *a, **kw)

        monkeypatch.setattr(os, "open", spy_os_open)
        with caplog.at_level(logging.DEBUG):
            s = PskSealer()
            sk = s._sk
            sealed = seal(s)
            secret, enc = s.open(sealed, field="psk", security="wpa2",
                                 ssid=SSID)
            s.record(enc)
            with pytest.raises(SealError):
                opened(s, sealed)
            for _ in range(psk_seal.REPLAY_CAP):
                s.record(os.urandom(32))
            repr(s)
        assert writes == []
        assert list(tmp_path.iterdir()) == []
        assert sk.hex() not in caplog.text and b64(sk) not in caplog.text
        assert SECRET not in caplog.text
        assert sealed["ct"] not in caplog.text

    def test_a_refusal_carries_no_detail(self, sealer: PskSealer):
        sealed = seal(sealer)
        sealed["ct"] = b64(bytes(psk_seal.CT_LEN))
        with pytest.raises(SealError) as info:
            opened(sealer, sealed)
        assert str(info.value) == ""
        assert info.value.__cause__ is None
        assert info.value.__suppress_context__ or info.value.__context__ is None


class TestUnavailable:
    def test_without_sodium_there_is_no_key_and_no_capability(
            self, monkeypatch: Any):
        monkeypatch.setattr(psk_seal, "_SODIUM", False)
        assert psk_seal.available() is False
        s = PskSealer()
        assert s.enabled is False and s.public() is None
        s.rotate()
        assert s.public() is None
        with pytest.raises(SealError):
            s.open({"v": 1, "kid": "", "enc": "", "ct": ""}, field="psk",
                   security="wpa2", ssid=SSID)

    def test_a_sealer_can_be_switched_off(self):
        s = PskSealer(enabled=False)
        assert s.public() is None

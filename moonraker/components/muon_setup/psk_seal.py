# MUON, KAN-12608 -- seal the home Wi-Fi password (and the printer password)
# that a phone or the set-up page sends over the plain-HTTP set-up hotspot.
#
# WHAT THIS IS
#
# RFC 9180 HPKE, base mode, open side only: DHKEM(X25519, HKDF-SHA256),
# HKDF-SHA256, ChaCha20-Poly1305 -- the suite of ADR 0028 (alert sealing), so
# the apps carry one HPKE. The primitives are already on the image: libsodium
# (through libnacl 2.1.0, which authorization.py already imports) does the
# X25519 and the AEAD, and the standard library does HKDF-SHA256. No new
# package.
#
# THE KEY
#
# A fresh X25519 key pair made in RAM when Moonraker starts (and again at
# `rotate()`). The private half is held in this object only: it is never
# written to the database, a file or a log, is not in the image, and is not
# in `repr()`. The public half is published as `capabilities.psk_seal` in
# GET /server/muon/setup; the panel puts it in the set-up QR. The key is
# stable for a whole set-up session (HPKE already gives every message its own
# sender key), so a wrong-password retry still matches the scanned QR. It
# rotates when Moonraker starts, when set-up completes or is reset, and when
# the replay set below fills.
#
# THE ENVELOPE (one per secret; sent instead of the plaintext field)
#
#   {"v": 1, "kid": <b64url 8 B>, "enc": <b64url 32 B>, "ct": <b64url 80 B>}
#
#   plaintext (fixed 64 bytes, so the ciphertext does not reveal the length):
#       byte 0   bit 7: 1 = the secret is 32 raw bytes (a 64-hex PSK sent as
#                bytes), 0 = UTF-8 text; bits 0-6: the length (<= 63)
#       1..      the secret, then zero padding (must be all zero)
#   HPKE info:   b"muon-setup-psk-v1"
#   HPKE aad:    u8 v || u8 len || kid || u8 len || field || u8 len ||
#                security || u8 len || ssid (UTF-8)       (all lengths u8)
#                kid is the raw 8 bytes; field, security and ssid are the
#                request's own values ("" for an absent security). A fixed
#                binary encoding, not JSON: JSON differs between Python,
#                Swift and JS for non-ASCII text. A sealed secret therefore
#                cannot be replayed for another SSID, security or field.
#
# WHAT IT DOES NOT DO
#
# It hides the secret from a listener. It does not authenticate the printer:
# a client that fetched the key over the same open hotspot cannot tell a fake
# hotspot's key from the real one. Only a key the person got from the
# printer's own screen (the panel QR) does that, and the client has to hold
# to it. The sender is anonymous (base mode), so anyone may seal a secret to
# the printer; what stops replay is the cache below.
#
# REPLAY
#
# An `enc` that was accepted under the current key is refused. It is recorded
# only after the write that used it has committed (see WriteContext), so a
# `busy` or `stale_rev` refusal leaves it usable and an honest retry works
# (clients seal again on every attempt anyway). The set holds 256 entries;
# the key rotates when it is full, which empties the set.

from __future__ import annotations

import base64
import binascii
import ctypes
import hashlib
import hmac
import logging
import os
import re
import struct
from typing import Any, Dict, Optional, Set, Tuple

try:  # pragma: no cover - exercised by the unavailable-path tests
    import libnacl
    _SODIUM = (
        libnacl.nacl is not None
        and libnacl.HAS_AEAD_CHACHA20POLY1305_IETF
        and hasattr(libnacl.nacl, "crypto_scalarmult")
    )
except (ImportError, OSError, AttributeError):  # pragma: no cover
    libnacl = None  # type: ignore[assignment]
    _SODIUM = False

VERSION = 1
SUITE = "x25519-hkdfsha256-chacha20poly1305"
INFO = b"muon-setup-psk-v1"
#: The fields a sealed secret may be bound to.
FIELDS = frozenset({"psk", "password", "printer_password"})
KID_LEN = 8
ENC_LEN = 32
PLAINTEXT_LEN = 64
CT_LEN = PLAINTEXT_LEN + 16
MAX_SECRET_LEN = 63
RAW_FLAG = 0x80
#: How many accepted `enc` values are remembered before the key rotates.
REPLAY_CAP = 256

_KEM_ID = 0x0020
_KDF_ID = 0x0001
_AEAD_ID = 0x0003
_KEM_SUITE = b"KEM" + struct.pack(">H", _KEM_ID)
_HPKE_SUITE = b"HPKE" + struct.pack(">HHH", _KEM_ID, _KDF_ID, _AEAD_ID)
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_KEYS = frozenset({"v", "kid", "enc", "ct"})


class SealError(Exception):
    """The sealed secret was refused. Carries no detail on purpose: what is
    wrong with a ciphertext is not something to tell whoever sent it."""


class KeyRotated(SealError):
    """`kid` is not the current key's id. The client re-reads the state and
    seals again."""


def available() -> bool:
    """Whether this image has what sealing needs."""
    return bool(_SODIUM)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: Any, length: int) -> bytes:
    """Strict unpadded base64url of exactly `length` bytes, canonical."""
    if not isinstance(text, str) or not _B64URL.fullmatch(text):
        raise SealError
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise SealError from None
    if len(raw) != length or _b64(raw) != text:
        raise SealError
    return raw


# --------------------------------------------------------------------------
# RFC 9180 pieces (base mode, single message: sequence number 0)
# --------------------------------------------------------------------------

def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def _labeled_extract(suite: bytes, salt: bytes, label: bytes,
                     ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + suite + label + ikm)


def _labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes,
                    length: int) -> bytes:
    return _expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite
                   + label + info, length)


def _dh(sk: bytes, pk: bytes) -> bytes:
    """X25519. An all-zero result (a low-order point) is refused, as RFC
    9180 section 7.1.4 requires; libsodium signals it with a non-zero
    return."""
    out = ctypes.create_string_buffer(32)
    if libnacl.nacl.crypto_scalarmult(out, sk, pk) != 0:
        raise SealError
    return out.raw


def key_schedule(shared_secret: bytes, info: bytes) -> Tuple[bytes, bytes]:
    """HPKE KeySchedule, mode 0: returns (key, base_nonce)."""
    psk_id_hash = _labeled_extract(_HPKE_SUITE, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(_HPKE_SUITE, b"", b"info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = _labeled_extract(_HPKE_SUITE, shared_secret, b"secret", b"")
    key = _labeled_expand(_HPKE_SUITE, secret, b"key", context, 32)
    nonce = _labeled_expand(_HPKE_SUITE, secret, b"base_nonce", context, 12)
    return key, nonce


def kem_shared_secret(dh: bytes, enc: bytes, pk_recipient: bytes) -> bytes:
    """DHKEM ExtractAndExpand over kem_context = enc || pkRm."""
    prk = _labeled_extract(_KEM_SUITE, b"", b"eae_prk", dh)
    return _labeled_expand(
        _KEM_SUITE, prk, b"shared_secret", enc + pk_recipient, 32)


def hpke_open(sk: bytes, enc: bytes, info: bytes, aad: bytes,
              ct: bytes) -> bytes:
    """RFC 9180 SetupBaseR + Open at sequence number 0."""
    if len(sk) != 32 or len(enc) != ENC_LEN or len(ct) < 16:
        raise SealError
    pk = libnacl.crypto_scalarmult_base(sk)
    shared = kem_shared_secret(_dh(sk, enc), enc, pk)
    key, nonce = key_schedule(shared, info)
    try:
        return libnacl.crypto_aead_chacha20poly1305_ietf_decrypt(
            ct, aad, nonce, key)
    except (ValueError, libnacl.CryptError):
        raise SealError from None


# --------------------------------------------------------------------------
# The envelope
# --------------------------------------------------------------------------

def _lp(raw: bytes) -> bytes:
    if len(raw) > 255:
        raise SealError
    return bytes([len(raw)]) + raw


def build_aad(kid: bytes, field: str, security: str, ssid: str) -> bytes:
    """The fixed binary aad. Raises SealError for text that cannot be
    encoded (a lone surrogate from a JSON \\ud800)."""
    try:
        return (bytes([VERSION]) + _lp(kid) + _lp(field.encode("ascii"))
                + _lp(security.encode("ascii")) + _lp(ssid.encode("utf-8")))
    except UnicodeEncodeError:
        raise SealError from None


def unpad(plain: bytes) -> str:
    """The secret out of the fixed 64-byte plaintext. Anything not exactly
    in the format is refused, so there is one encoding per secret."""
    if len(plain) != PLAINTEXT_LEN:
        raise SealError
    head = plain[0]
    length = head & 0x7F
    if length > MAX_SECRET_LEN:
        raise SealError
    body, pad = plain[1:1 + length], plain[1 + length:]
    if pad.strip(b"\x00"):
        raise SealError
    if head & RAW_FLAG:
        if length != 32:
            raise SealError
        return body.hex()
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        raise SealError from None


class PskSealer:
    """The printer's per-session key and the open side of the envelope."""

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = bool(enabled) and available()
        self._sk: Optional[bytes] = None
        self._pub = b""
        self._kid = b""
        self._seen: Set[bytes] = set()
        self.rotations = 0
        self.rotate()

    def __repr__(self) -> str:  # never show key material
        return f"<PskSealer enabled={self.enabled} kid={self.kid_text()}>"

    __str__ = __repr__

    def kid_text(self) -> Optional[str]:
        return _b64(self._kid) if self._sk is not None else None

    def rotate(self) -> None:
        """A new key pair, and an empty replay set."""
        self._seen = set()
        if not self.enabled:
            self._sk = None
            return
        sk = os.urandom(32)
        self._pub = libnacl.crypto_scalarmult_base(sk)
        self._kid = hashlib.sha256(self._pub).digest()[:KID_LEN]
        self._sk = sk
        self.rotations += 1

    def public(self) -> Optional[Dict[str, Any]]:
        """The `capabilities.psk_seal` value, or None when sealing is not
        available on this image."""
        if self._sk is None:
            return None
        return {"v": VERSION, "suite": SUITE, "kid": _b64(self._kid),
                "pub": _b64(self._pub)}

    def open(self, sealed: Any, *, field: str, security: Optional[str],
             ssid: str) -> Tuple[str, bytes]:
        """Open one envelope. Returns (secret, enc); the caller calls
        `record(enc)` once the write that used it has committed.

        Raises KeyRotated for another key's id, SealError for anything else
        (shape, replay, wrong binding, bad tag, bad padding).
        """
        if self._sk is None or field not in FIELDS:
            raise SealError
        if not isinstance(sealed, dict) or set(sealed) != _KEYS:
            raise SealError
        version = sealed["v"]
        if isinstance(version, bool) or version != VERSION:
            raise SealError
        kid = _unb64(sealed["kid"], KID_LEN)
        if not hmac.compare_digest(kid, self._kid):
            raise KeyRotated
        enc = _unb64(sealed["enc"], ENC_LEN)
        ct = _unb64(sealed["ct"], CT_LEN)
        if enc in self._seen:
            raise SealError
        aad = build_aad(kid, field, security or "", ssid)
        plain = hpke_open(self._sk, enc, INFO, aad, ct)
        return unpad(plain), enc

    def record(self, enc: bytes) -> None:
        """Remember an accepted `enc`; rotate the key when the set is full."""
        self._seen.add(enc)
        if len(self._seen) >= REPLAY_CAP:
            logging.info("muon_setup: psk seal replay set full, rotating key")
            self.rotate()

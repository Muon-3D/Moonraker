# MUON, KAN-12608, KAN-13265 -- the eight characters a person compares on
# the phone and on the printer's screen before the Wi-Fi password is sent.
#
#   1. POST .../driver/compare {driver_token}
#        -> {ok, error, id, kid, pub, commit}
#   2. POST .../driver/compare {driver_token, id, number}
#        -> {ok, error, id, number}
#
# `pub` is the key the password is sealed to (psk_seal.py). The printer makes
# up a number and answers `commit`, a hash of it and the key, before it has
# seen the client's number; the client checks it once the printer's number is
# there. Both compute the characters from the key and both numbers, and over
# Bluetooth also from the two ends of the connection: the printer's EndpointId
# and the client's, as muon-link proved it. So they are the same only for the
# same key, numbers and connection.
#
# Kept in memory only, for the device that sets the printer up. The screen
# gets the characters in `nearby`, and on a printer that can compare it gets no
# others. `capabilities.compare_required` says so; its value is the version of
# all this, the eight characters included. For a phone whose app does not know
# the comparison, `nearby_reason` is `update_app`.

from __future__ import annotations

import collections
import hashlib
import logging
import os
import re
import secrets
from typing import TYPE_CHECKING, Any, Deque, Dict, Optional

from . import caller, model, psk_seal
from ...utils.exceptions import ServerError

if TYPE_CHECKING:
    from . import MuonSetup
    from ...common import WebRequest

LABEL = b"muon-setup-compare-v1"
#: What `capabilities.compare_required` says. Another number of characters,
#: another label or other parts of the hash are another version.
VERSION = 1
#: Not as many as a Bluetooth connection's own characters have (caller.py).
CHARACTERS = 8
NUMBER_LEN = 16
#: The client answers `commit` with its number within this time.
ANSWER_SECONDS = 60.0
#: Comparisons a minute, all devices together.
PER_MINUTE = 5
_ENDPOINT_ID = re.compile(r"[0-9a-f]{64}")


def commit(pub: bytes, printer_number: bytes) -> bytes:
    return hashlib.sha256(LABEL + b"\x00" + pub + printer_number).digest()


def characters(pub: bytes, printer_number: bytes, client_number: bytes,
               ends: bytes = b"") -> str:
    """The first 40 bits, five at a time. `ends`: over Bluetooth the 32 bytes
    of the printer's EndpointId and the 32 of the client's, else nothing."""
    digest = hashlib.sha256(
        LABEL + b"\x01" + pub + printer_number + client_number + ends).digest()
    bits = int.from_bytes(digest, "big")
    return "".join(
        caller.BLE_CODE_ALPHABET[bits >> (len(digest) * 8 - 5 * n) & 31]
        for n in range(1, CHARACTERS + 1))


def endpoint_id(value: Any) -> Optional[bytes]:
    if not isinstance(value, str) or not _ENDPOINT_ID.fullmatch(value):
        return None
    return bytes.fromhex(value)


class Comparing:
    """The one comparison there is, the holder's."""

    def __init__(self, setup: MuonSetup) -> None:
        self.setup = setup
        #: {id, kid, pub, number, ends, until, code}; `code` once both
        #: numbers are there.
        self._current: Optional[Dict[str, Any]] = None
        self._starts: Deque[float] = collections.deque()

    @property
    def shown(self) -> Optional[Dict[str, Any]]:
        """{code} for the screen; code is None while there is nothing to
        compare yet."""
        current = self._current
        return None if current is None else {"code": current["code"]}

    def drop(self) -> None:
        self._current = None

    async def handle(self, webreq: WebRequest) -> Dict[str, Any]:
        """Changes no `rev`, saves nothing, and answers without the state."""
        setup = self.setup
        kind = setup.begin(webreq)
        if setup.doc is None or setup.read_only_version is not None:
            return setup.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        if setup.doc["state"] == "complete":
            return setup.envelope(model.error(
                "invalid_step", "setup is complete"))
        error = setup.holder.only_the_holder(setup.device(webreq, kind))
        if error is not None:
            return setup.envelope(error)
        args = webreq.get_args()
        ends = self._ends(webreq, kind)
        if "id" in args or "number" in args:
            answer = self._answer(args, ends)
        else:
            answer = self._start(ends)
        if "code" in answer:
            return setup.envelope(answer)
        setup._notify()
        return {"ok": True, "error": None, **answer}

    def _ends(self, webreq: WebRequest, kind: str) -> Optional[bytes]:
        """Nothing on a network, where a connection has no proven ends. None:
        over Bluetooth, but the ends are not known here."""
        if kind != caller.BLUETOOTH:
            return b""
        printer = endpoint_id(self.setup._live.get("endpoint_id"))
        client = endpoint_id(caller.ble_client(webreq))
        return None if printer is None or client is None else printer + client

    def _start(self, ends: Optional[bytes]) -> Dict[str, Any]:
        seal = self.setup.psk_sealer.public()
        if seal is None:
            return model.error(
                "compare_unavailable", "this printer has nothing to compare")
        if ends is None:
            logging.warning("muon_setup: no comparison over Bluetooth, the "
                            "gateway names no client or the printer no id")
            return model.error(
                "compare_not_over_bluetooth",
                "this printer cannot compare over Bluetooth; use a network or "
                "its own screen")
        now = self.setup.holder.clock()
        while self._starts and now - self._starts[0] >= 60.0:
            self._starts.popleft()
        if len(self._starts) >= PER_MINUTE:
            return model.error(
                "busy", "too many comparisons", op="compare",
                retry_in=round(60.0 - (now - self._starts[0]), 1))
        self._starts.append(now)
        pub = psk_seal._unb64(seal["pub"], 32)
        number = os.urandom(NUMBER_LEN)
        self.setup.holder.compared = False
        self._current = {
            "id": f"cmp_{secrets.token_hex(4)}", "kid": seal["kid"],
            "pub": pub, "number": number, "ends": ends,
            "until": now + ANSWER_SECONDS, "code": None}
        return {"id": self._current["id"], "kid": seal["kid"],
                "pub": seal["pub"],
                "commit": psk_seal._b64(commit(pub, number))}

    def _answer(
        self, args: Dict[str, Any], ends: Optional[bytes]
    ) -> Dict[str, Any]:
        try:
            number = psk_seal._unb64(args.get("number"), NUMBER_LEN)
        except psk_seal.SealError:
            raise ServerError(
                "muon_setup: 'number' must be 16 bytes as base64url",
                400) from None
        current = self._current
        seal = self.setup.psk_sealer.public() or {}
        if (
            current is None or args.get("id") != current["id"]
            or current["code"] is not None
            or self.setup.holder.clock() > current["until"]
            or current["ends"] != ends or current["kid"] != seal.get("kid")
        ):
            return model.error(
                "compare_over", "this comparison is over, start a new one",
                id=args.get("id") if isinstance(args.get("id"), str) else None)
        current["code"] = characters(
            current["pub"], current["number"], number, current["ends"])
        self.setup.holder.compared = True
        return {"id": current["id"], "number": psk_seal._b64(current["number"])}


def register(setup: MuonSetup) -> None:
    setup.register_endpoint(
        "/server/muon/setup/driver/compare", ["POST"], setup.comparing.handle)

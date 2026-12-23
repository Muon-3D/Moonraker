"""POST /server/muon/setup/driver/compare (KAN-12608, KAN-13265).

The phone and the printer's screen show the same six characters when, and only
when, both have the same key, the same two numbers and, over Bluetooth, the
same two ends of the connection. `Phone` is the client's half, written from
the description in compare.py and not with its functions.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, Optional

import pytest

from moonraker.components.muon_setup import compare, psk_seal
from moonraker.utils.exceptions import ServerError

from muon_setup_fakes import IDENTITY, Harness, run, state_with
from test_muon_setup_holder import (
    ANDROID, IPHONE, LANGUAGE, OLD_APP, Clock, claim, code, skip_network)

PRINTER_ID = hashlib.sha256(b"printer").hexdigest()
PHONE_ID = hashlib.sha256(b"phone").hexdigest()
OTHER_ID = hashlib.sha256(b"other").hexdigest()
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


@pytest.fixture(autouse=True)
def _sealing():
    if not psk_seal.available():
        pytest.skip("needs libsodium")


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def six(raw: bytes) -> str:
    bits = "".join(f"{byte:08b}" for byte in hashlib.sha256(raw).digest())
    return "".join(ALPHABET[int(bits[i:i + 5], 2)] for i in range(0, 30, 5))


class Mismatch(Exception):
    """The printer's number is not the one it was bound to."""


class Phone:
    def __init__(self, h: Harness, token: str, kind: str = "bluetooth",
                 printer: str = PRINTER_ID, own: Optional[str] = PHONE_ID,
                 device: str = "iphone-1") -> None:
        self.h, self.token, self.kind = h, token, kind
        self.device, self.own = device, own
        # It knows both ends itself: the printer it dialled, and its own key.
        self.ends = (bytes.fromhex(printer) + bytes.fromhex(own or "")
                     if kind == "bluetooth" else b"")
        self.number = bytes(range(16, 32))

    async def post(self, **args: Any) -> Dict[str, Any]:
        kw: Dict[str, Any] = {}
        if self.kind == "bluetooth" and self.own is not None:
            kw["ble_client"] = self.own
        return await self.h.post(
            "/driver/compare", dict(args, driver_token=self.token),
            kind=self.kind, device=self.device, **kw)

    async def start(self) -> Dict[str, Any]:
        self.started = await self.post()
        return self.started

    async def answer(self) -> Dict[str, Any]:
        return await self.post(
            id=self.started["id"], number=b64(self.number))

    def check(self, answer: Dict[str, Any]) -> str:
        pub, theirs = unb64(self.started["pub"]), unb64(answer["number"])
        if hashlib.sha256(b"muon-setup-compare-v1" + b"\x00" + pub + theirs
                          ).digest() != unb64(self.started["commit"]):
            raise Mismatch
        return six(b"muon-setup-compare-v1" + b"\x01" + pub + theirs
                   + self.number + self.ends)

    async def compare(self) -> str:
        assert (await self.start())["ok"], self.started
        return self.check(await self.answer())


async def printer(**identity: Any) -> Harness:
    h = Harness(stored=state_with(language=LANGUAGE), identity=dict(
        IDENTITY, endpoint_id=PRINTER_ID, **identity))
    await h.start()
    h.clock = Clock()
    h.setup.holder.clock = h.clock
    return h


async def phone(h: Harness, kind: str = "bluetooth", **kw: Any) -> Phone:
    token = (await claim(h, IPHONE, kind=kind, ble_code="AAAAAA"
                         if kind == "bluetooth" else None))["driver_token"]
    return Phone(h, token, kind, **kw)


async def screen(h: Harness) -> Optional[str]:
    shown = (await h.get())["nearby"]
    return shown and shown["code"]


def test_the_worked_examples():
    """The same as in the contract; the key is RFC 7748's."""
    pub = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a"
                        "0dbf3a0d26381af4eba4a98eaa9b4e6a")
    theirs, ours = bytes(range(16)), bytes(range(16, 32))
    assert compare.commit(pub, theirs).hex() == (
        "35461ec9f3788ccc58cdc284aa146ace6478c2b344599c0626587a93457438bf")
    assert compare.characters(pub, theirs, ours) == "4ER11V"
    ends = bytes(range(32, 64)) + bytes(range(64, 96))
    assert compare.characters(pub, theirs, ours, ends) == six(
        b"muon-setup-compare-v1\x01" + pub + theirs + ours + ends)
    assert compare.characters(pub, theirs, ours, ends) != "4ER11V"


@pytest.mark.parametrize("kind", ["bluetooth", "hotspot", "lan"])
def test_the_phone_and_the_screen_show_the_same_characters(kind):
    async def go():
        h = await printer()
        p = await phone(h, kind)
        rev = h.doc["rev"]
        started = await p.start()
        assert set(started) == {"ok", "error", "id", "kid", "pub", "commit"}
        assert started["pub"] == (await h.get())["capabilities"][
            "psk_seal"]["pub"]
        # Nothing to compare yet, so nothing to mix up.
        assert await screen(h) is None
        answer = await p.answer()
        assert set(answer) == {"ok", "error", "id", "number"}
        assert await screen(h) == p.check(answer)
        assert h.doc["rev"] == rev
        assert started["id"] not in json.dumps(h.db.namespaces)
    run(go())


@pytest.mark.parametrize("end", ["printer", "own"])
def test_another_end_of_the_connection_gives_other_characters(end):
    """The same key and numbers, passed on word for word."""
    async def go():
        h = await printer()
        p = await phone(h)
        there = Phone(h, p.token, **{end: OTHER_ID})
        p.started = there.started = await p.start()
        answer = await p.answer()
        assert await screen(h) == p.check(answer) != there.check(answer)
    run(go())


def test_a_number_the_printer_was_not_bound_to_is_found():
    async def go():
        h = await printer()
        p = await phone(h)
        await p.start()
        answer = await p.answer()
        with pytest.raises(Mismatch):
            p.check(dict(answer, number=b64(bytes(range(32, 48)))))
        p.started["pub"] = b64(bytes(range(1, 33)))
        with pytest.raises(Mismatch):
            p.check(answer)
    run(go())


def test_the_printer_tells_its_number_once():
    async def go():
        h = await printer()
        p = await phone(h)
        await p.start()
        shown = p.check(await p.answer())
        p.number = bytes(16)
        again = await p.answer()
        assert code(again) == "compare_over"
        assert again["error"]["detail"]["id"] == p.started["id"]
        assert "number" not in again
        assert await screen(h) == shown
    run(go())


@pytest.mark.parametrize("ending", [
    "late", "newer", "another id", "another connection", "key changed"])
def test_a_comparison_that_is_over_tells_nothing(ending):
    async def go():
        h = await printer()
        p = await phone(h)
        await p.start()
        if ending == "late":
            h.clock.now += 20
            await claim(h, IPHONE, token=p.token)
            h.clock.now += 20
            await claim(h, IPHONE, token=p.token)
            h.clock.now += 21
        elif ending == "newer":
            old = p.started
            await p.start()
            p.started = old
        elif ending == "another id":
            p.started = dict(p.started, id="cmp_00000000")
        elif ending == "another connection":
            p.own = OTHER_ID
        else:
            h.setup.rotate_seal()
        answer = await p.answer()
        assert code(answer) == "compare_over"
        assert "number" not in answer
        assert await screen(h) in (None, "AAAAAA")
    run(go())


def test_every_comparison_has_characters_of_its_own():
    async def go():
        h = await printer()
        p = await phone(h)
        assert len({await p.compare() for _ in range(5)}) == 5
        more = await p.start()
        assert code(more) == "busy"
        assert more["error"]["detail"]["op"] == "compare"
        assert 0 < more["error"]["detail"]["retry_in"] <= 60
        h.clock.now += 25
        await claim(h, IPHONE, token=p.token)
        h.clock.now += 25
        await claim(h, IPHONE, token=p.token)
        h.clock.now += 11
        assert (await p.start())["ok"]
    run(go())


def test_only_the_device_that_sets_up_compares():
    async def go():
        h = await printer()
        p = await phone(h)
        await p.start()
        for other in (Phone(h, "0" * 32, own=OTHER_ID, device="x"),
                      Phone(h, "0" * 32, "lan", device="x")):
            other.started = p.started
            assert code(await other.post()) == "held"
            assert code(await other.answer()) == "held"
        assert (await p.answer())["ok"]
        with pytest.raises(ServerError) as refused:
            await Phone(h, p.token, "remote").start()
        assert refused.value.status_code == 403
    run(go())


@pytest.mark.parametrize("number", [
    None, "", "AAAA", b64(bytes(15)), b64(bytes(17)), 16, "=" * 22])
def test_a_malformed_number_is_refused_and_costs_nothing(number):
    async def go():
        h = await printer()
        p = await phone(h)
        await p.start()
        with pytest.raises(ServerError) as refused:
            await p.post(id=p.started["id"], number=number)
        assert refused.value.status_code == 400
        shown = p.check(await p.answer())
        assert await screen(h) == shown
    run(go())


# --------------------------------------------------------------------------
# Old and new
# --------------------------------------------------------------------------

@pytest.mark.parametrize("client", [
    None, "", PHONE_ID[:-1], PHONE_ID.upper(), PHONE_ID + "0", "x" * 64])
def test_without_the_proven_client_the_old_characters_stay(client):
    """An older muon-link sends none. The client goes on as with an older
    printer."""
    async def go():
        h = await printer()
        p = await phone(h)
        assert await screen(h) == "AAAAAA"
        answer = await h.post(
            "/driver/compare", {"driver_token": p.token}, kind="bluetooth",
            device="iphone-1", ble_client=client)
        assert code(answer) == "compare_unavailable"
        assert await screen(h) == "AAAAAA"
    run(go())


def test_without_the_printers_own_id_there_is_nothing_to_compare():
    async def go():
        for own in (None, "", "ab12"):
            h = await printer()
            h.setup._live["endpoint_id"] = own
            p = await phone(h)
            assert code(await p.start()) == "compare_unavailable"
            # On a network a connection has no ends, so there it works.
            token = (await claim(
                h, IPHONE, kind="lan", token=p.token))["driver_token"]
            assert (await Phone(h, token, "lan").start())["ok"]
    run(go())


def test_on_a_network_nobody_can_name_an_end():
    async def go():
        h = await printer()
        p = await phone(h, "lan")
        await p.start()
        answer = await h.post("/driver/compare", {
            "driver_token": p.token, "id": p.started["id"],
            "number": b64(p.number)}, kind="lan", device="iphone-1",
            ble_client=OTHER_ID)
        assert await screen(h) == p.check(answer)
    run(go())


def test_a_client_that_does_not_compare_is_shown_as_before():
    async def go():
        h = await printer()
        await claim(h, OLD_APP, ble_code="BBBBBB")
        assert await screen(h) == "BBBBBB"
        assert (await skip_network(h, device="old-1"))["ok"]
        assert await screen(h) == "BBBBBB"
    run(go())


def test_a_printer_that_cannot_seal_has_nothing_to_compare(monkeypatch):
    monkeypatch.setattr(psk_seal, "_SODIUM", False)

    async def go():
        h = await printer()
        assert code(await (await phone(h)).start()) == "compare_unavailable"
    run(go())


# --------------------------------------------------------------------------
# How long it holds
# --------------------------------------------------------------------------

@pytest.mark.parametrize("ending", [
    "step done", "release", "quiet", "turned away", "continue here",
    "moved", "finish", "new key"])
def test_the_characters_go_when_they_no_longer_hold(ending):
    async def go():
        h = await printer()
        p = await phone(h)
        await p.compare()
        mine = {"driver_token": p.token}

        async def types(kind: str = "bluetooth") -> Any:
            assert (await h.post("/driver/live", dict(mine, live={
                "step": "network", "field": "password", "length": 7}),
                kind=kind, device="iphone-1"))["ok"]
            return (await h.get())["live"]["length"]
        assert await types() == 7
        if ending == "step done":
            await skip_network(h, p.token, device="iphone-1")
        elif ending == "release":
            await h.post("/driver/release", mine, kind="bluetooth")
        elif ending == "quiet":
            h.clock.now += 31
            assert await screen(h) in (None, "AAAAAA")
            await claim(h, IPHONE, token=p.token)
        elif ending == "turned away":
            await h.post("/driver/turn_away", {})
        elif ending == "continue here":
            await h.post("/driver", {"kind": "panel", "client_id": "s"})
        elif ending == "moved":
            await claim(h, IPHONE, kind="lan", token=p.token)
        elif ending == "finish":
            await h.post("/finish", dict(mine, rev=h.doc["rev"]),
                         kind="bluetooth")
            await h.setup.drain()
        else:
            h.setup.rotate_seal()
        state = await h.get()
        assert state["nearby"] is None or state["nearby"]["code"] == "AAAAAA"
        assert state["live"] is None
        if ending in ("quiet", "moved", "new key"):
            # Still in charge, but it has to compare again.
            assert await types(
                "lan" if ending == "moved" else "bluetooth") is None
    run(go())


def test_a_second_try_with_the_password_needs_no_new_comparison():
    async def go():
        h = await printer()
        p = await phone(h)
        await p.compare()
        kid = p.started["kid"]
        out = await h.post("/network", {
            "rev": h.doc["rev"], "kind": "wifi", "ssid": "x" * 40,
            "psk": "never mind", "driver_token": p.token},
            kind="bluetooth", device="iphone-1")
        assert code(out) == "invalid_network"
        assert await screen(h) is not None
        assert (await h.get())["capabilities"]["psk_seal"]["kid"] == kid
    run(go())


def test_during_a_question_the_screen_shows_the_asking_phone():
    async def go():
        h = await printer()
        p = await phone(h)
        await p.compare()
        await skip_network(h, p.token, device="iphone-1")
        h.clock.now += 31
        await claim(h, ANDROID, ble_code="CCCCCC")
        assert await screen(h) == "CCCCCC"
    run(go())

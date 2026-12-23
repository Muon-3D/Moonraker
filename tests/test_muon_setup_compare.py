"""POST /server/muon/setup/driver/compare (KAN-12608, KAN-13265).

The phone and the printer's screen show the same eight characters when, and only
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

from moonraker.components.muon_setup import caller, compare, psk_seal
from moonraker.utils.exceptions import ServerError

from muon_setup_fakes import (
    IDENTITY, Harness, cannot_seal, run, state_with)
from test_muon_setup_holder import (
    ANDROID, IPHONE, LANGUAGE, OLD_APP, Clock, Listener, claim, code,
    skip_network)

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


def eight(raw: bytes) -> str:
    bits = "".join(f"{byte:08b}" for byte in hashlib.sha256(raw).digest())
    return "".join(ALPHABET[int(bits[i:i + 5], 2)] for i in range(0, 40, 5))


def test_the_version_stands_for_the_form():
    """Version 1 is these eight characters under this label. A change of
    either is a new version, which an app can tell apart."""
    assert (compare.VERSION, compare.CHARACTERS, compare.LABEL) == (
        1, 8, b"muon-setup-compare-v1")
    for n in range(50):
        shown = compare.characters(bytes(32), bytes([n]) * 16, bytes(16))
        assert len(shown) == 8 and set(shown) <= set(ALPHABET)
        # Never of the form that a Bluetooth connection's own ones have.
        assert not caller._BLE_CODE_RE.fullmatch(shown)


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
        return eight(b"muon-setup-compare-v1" + b"\x01" + pub + theirs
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
    assert compare.characters(pub, theirs, ours) == "4ER11VV0"
    ends = bytes(range(32, 64)) + bytes(range(64, 96))
    assert compare.characters(pub, theirs, ours, ends) == eight(
        b"muon-setup-compare-v1\x01" + pub + theirs + ours + ends)
    assert compare.characters(pub, theirs, ours, ends) == "GV9SQ392"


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
        assert await screen(h) is None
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
def test_without_the_proven_client_it_says_so_and_shows_nothing(client):
    """The gateway names no client. That is not an older printer, and it has
    a code of its own."""
    async def go():
        h = await printer()
        p = await phone(h)
        answer = await h.post(
            "/driver/compare", {"driver_token": p.token}, kind="bluetooth",
            device="iphone-1", ble_client=client)
        assert code(answer) == "compare_not_over_bluetooth"
        assert await screen(h) is None
        assert answer["state"]["capabilities"]["compare_required"] == 1
    run(go())


def test_without_the_printers_own_id_only_a_network_works():
    async def go():
        for own in (None, "", "ab12"):
            h = await printer()
            h.setup._live["endpoint_id"] = own
            p = await phone(h)
            assert code(await p.start()) == "compare_not_over_bluetooth"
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


def test_a_printer_that_cannot_seal_is_like_an_older_one(monkeypatch):
    cannot_seal(monkeypatch)

    async def go():
        h = await printer()
        p = await phone(h)
        assert code(await p.start()) == "compare_unavailable"
        state = await h.get()
        assert "compare_required" not in state["capabilities"]
        assert state["nearby"] == {"code": "AAAAAA"}
        assert state["nearby_reason"] is None
    run(go())


# --------------------------------------------------------------------------
# Only the characters of a comparison
# --------------------------------------------------------------------------

@pytest.mark.parametrize("app", [IPHONE, OLD_APP])
def test_a_connections_own_characters_are_never_shown(app):
    """Whoever is connected, and whatever it does except compare."""
    async def go():
        h = await printer()
        panel = Listener("panel")

        async def nothing() -> None:
            for kind in ("panel", "lan", "hotspot", "bluetooth"):
                state = await h.get(kind=kind)
                assert state["nearby"] is None
                assert (state["ask"] or {"code": None})["code"] is None
                assert "K3V9ZP" not in json.dumps(state)
        phone_1 = dict(kind="bluetooth", device="one", ble_code="K3V9ZP",
                       ble_client=OTHER_ID)
        await h.call("bluetooth", "/server/muon/setup", method="GET", **{
            k: v for k, v in phone_1.items() if k != "kind"})
        await nothing()                                      # Connected.
        token = (await claim(h, app, **phone_1)).get("driver_token")
        await nothing()                                      # In charge.
        if token:
            await h.post("/driver/compare", {"driver_token": token}, **phone_1)
            await nothing()                                  # Half way.
        await skip_network(h, token, **phone_1)
        await nothing()                                      # A step done.
        h.clock.now += 31
        await nothing()                                      # Gone quiet.
        await h.post("/driver/turn_away", {})
        await nothing()
        asked = await claim(h, dict(app, client_id="new"), kind="bluetooth",
                            device="two", ble_code="K3V9ZP")
        assert code(asked) in ("ask_at_printer", "held")
        await nothing()                                      # Asking.
        assert "K3V9ZP" not in json.dumps(panel.hears(h))
    run(go())


@pytest.mark.parametrize("kind", ["lan", "hotspot", "bluetooth", "panel"])
def test_everybody_reads_from_the_first_state_on_that_it_is_required(kind):
    async def go():
        h = Harness()
        await h.start()
        state = await h.get(kind=kind)
        assert state["state"] == "new"
        assert state["capabilities"]["compare_required"] == 1
        assert state["capabilities"]["psk_seal"]["v"] == 1
    run(go())


def test_an_older_app_is_named_as_the_reason():
    async def go():
        h = await printer()
        await claim(h, OLD_APP, ble_code="BBBBBB")
        state = await h.get()
        assert state["nearby"] is None
        assert state["nearby_reason"] == "update_app"
        # It is told, not stopped.
        assert (await skip_network(h, device="old-1"))["ok"]
        await claim(h, OLD_APP, kind="lan")
        assert (await h.get())["nearby_reason"] is None
    run(go())


def test_an_older_app_that_waits_for_characters_is_noticed():
    """It compares before it claims, so it only reads."""
    async def go():
        h = await printer()
        h.setup.nearby_clock = h.clock

        async def reads() -> Any:
            await h.call("bluetooth", "/server/muon/setup", method="GET",
                         device="old-1", ble_code="BBBBBB")
            return (await h.get())["nearby_reason"]
        assert await reads() is None
        h.clock.now += 9
        assert await reads() is None
        panel = Listener("panel")
        h.clock.now += 1.5
        h.setup._on_nearby_timer()
        assert [s["nearby_reason"] for s in panel.hears(h)][-1] == "update_app"
        assert await reads() == "update_app"
        h.clock.now += 21
        h.setup._on_nearby_timer()
        assert (await h.get())["nearby_reason"] is None
    run(go())


def test_an_older_app_is_noticed_beside_a_newer_one():
    """The newer one was there first, and has let go."""
    async def go():
        h = await printer()
        h.setup.nearby_clock = h.clock
        p = await phone(h)
        await h.post("/driver/release", {"driver_token": p.token},
                     kind="bluetooth", device="iphone-1", ble_code="AAAAAA")
        for wait, reason in ((0, None), (6, None), (6, "update_app")):
            h.clock.now += wait
            await h.call("bluetooth", "/server/muon/setup", method="GET",
                         device="old-1", ble_code="BBBBBB")
            assert (await h.get())["nearby_reason"] == reason
        # Somebody with a newer app is in charge: the screen is about that one.
        await claim(h, IPHONE, ble_code="AAAAAA")
        assert (await h.get())["nearby_reason"] is None
    run(go())


def test_an_app_that_can_compare_is_never_called_old():
    async def go():
        h = await printer()
        h.setup.nearby_clock = h.clock
        p = await phone(h)
        for _ in range(3):
            assert (await h.get())["nearby_reason"] is None
            h.clock.now += 15
            await claim(h, IPHONE, token=p.token, ble_code="AAAAAA")
        await h.post("/finish", {
            "driver_token": p.token, "rev": h.doc["rev"]}, kind="bluetooth")
        await h.setup.drain()
        assert (await h.get())["nearby_reason"] is None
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
            assert await screen(h) is None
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
        assert state["nearby"] is None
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


def test_during_a_question_there_are_no_characters():
    async def go():
        h = await printer()
        p = await phone(h)
        await p.compare()
        await skip_network(h, p.token, device="iphone-1")
        h.clock.now += 31
        await claim(h, ANDROID, ble_code="CCCCCC")
        state = await h.get()
        assert state["ask"] is not None and state["ask"]["code"] is None
        assert state["nearby"] is None
    run(go())


def test_a_question_is_not_shown_with_the_characters_of_a_quiet_phone():
    async def go():
        h = await printer()
        p = await phone(h)
        await skip_network(h, p.token, device="iphone-1")
        shown = await p.compare()
        assert await screen(h) == shown
        h.clock.now += 31
        assert code(await claim(h, ANDROID)) == "ask_at_printer"
        assert await screen(h) is None
    run(go())


def test_after_the_step_the_length_stays_out_again():
    async def go():
        h = await printer()
        p = await phone(h)
        await p.compare()
        assert h.setup.holder.compared
        await skip_network(h, p.token, device="iphone-1")
        assert not h.setup.holder.compared
    run(go())

"""KAN-13115: which device sets the printer up.

What a phone, a second device and the printer's own screen see: one device
holds setup at a time, the person at the printer can turn it away, the printer
then asks before the next one, and everybody can always stop the printer.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import time
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from moonraker import muon_access_policy as policy
from moonraker import muon_floor
from moonraker.common import (
    APIDefinition, JsonRPC, RequestType, TransportType
)
from moonraker.components.muon_gateway import GatewayUser
from moonraker.components.muon_link import MuonLink
from moonraker.components.muon_setup import holder as holder_mod
from moonraker.components.muon_setup import lights
from moonraker.utils import redact
from moonraker.utils.exceptions import ServerError

from muon_setup_fakes import (
    FakeConfig, FakeMuonLink, Harness, JoinScript, fresh_aux, request, run,
    state_with
)

PSK = "correct horse battery"
LANGUAGE = {"status": "done", "value": "en", "source": "panel"}
IPHONE = {"kind": "app", "client_id": "iphone-1", "app_setup": 1,
          "device": "iphone", "person": "Jack"}
ANDROID = {"kind": "app", "client_id": "android-1", "app_setup": 1,
           "device": "android"}
OLD_APP = {"kind": "app", "client_id": "old-1"}
OLD_PAGE = {"kind": "phone", "client_id": "old-2"}


@pytest.fixture(autouse=True)
def _reset():
    muon_floor.set_setup_complete_source(None)
    yield
    muon_floor.set_setup_complete_source(None)
    policy.set_state(None)


class Clock:
    """The monotonic clock, moved by hand."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


async def printer(aux: Any = None, link: Any = None, **steps: Any) -> Harness:
    """A printer in setup whose language is chosen."""
    steps.setdefault("language", LANGUAGE)
    h = Harness(stored=state_with(**steps), aux=aux)
    if link is not None:
        h.with_muon_link(link)
    await h.start()
    h.clock = Clock()
    h.setup.holder.clock = h.clock
    return h


async def claim(h: Harness, who: Dict[str, Any], kind: str = "bluetooth",
                token: Optional[str] = None, **kw: Any) -> Dict[str, Any]:
    args = dict(who)
    if token is not None:
        args["driver_token"] = token
    return await h.post("/driver", args, kind=kind, **kw)


async def skip_network(h: Harness, token: Optional[str] = None,
                       kind: str = "bluetooth", **args: Any) -> Dict[str, Any]:
    if token is not None:
        args["driver_token"] = token
    return await h.post(
        "/skip", dict(args, rev=h.doc["rev"], step="network"), kind=kind)


def code(answer: Dict[str, Any]) -> Optional[str]:
    return None if answer["ok"] else answer["error"]["code"]


# --------------------------------------------------------------------------
# One device at a time
# --------------------------------------------------------------------------

def test_a_client_can_tell_that_this_printer_knows_app_setup():
    async def go():
        h = await printer()
        return await h.get(kind="bluetooth")
    assert run(go())["capabilities"]["app_setup"] == 1


def test_two_devices_claim_in_the_same_second_and_exactly_one_gets_it():
    async def go():
        h = await printer()
        return await asyncio.gather(
            claim(h, IPHONE), claim(h, ANDROID, kind="lan"))
    answers = run(go())
    assert sorted(code(a) or "" for a in answers) == ["", "held"]
    won = next(a for a in answers if a["ok"])
    lost = next(a for a in answers if not a["ok"])
    assert len(won["driver_token"]) == 32
    assert "driver_token" not in lost
    shown = lost["error"]["detail"]["driver"]
    assert shown["device"] == won["state"]["driver"]["device"]
    assert shown["lapsed"] is False


@pytest.mark.parametrize("route, body", [
    ("/language", {"code": "de"}),
    ("/clock", {"epoch_ms": 1790251200000}),
    ("/timezone", {"tz": "Europe/London"}),
    ("/network", {"kind": "wifi", "ssid": "Home", "psk": PSK}),
    ("/network/cancel", {}),
    ("/region", {"country": "DE"}),
    ("/name", {"name": "Bob"}),
    ("/update", {"action": "skip"}),
    ("/remote", {"mode": "later"}),
    ("/remote/cancel", {}),
    ("/goto", {"step": "language"}),
    ("/skip", {"step": "network"}),
    ("/finish", {}),
])
@pytest.mark.parametrize("kind", ["bluetooth", "hotspot", "lan"])
def test_another_device_can_look_but_not_change_anything(route, body, kind):
    async def go():
        h = await printer()
        mine = (await claim(h, IPHONE))["driver_token"]
        if route == "/clock" and kind == "lan":
            pytest.skip("the clock is only taken from the hotspot side")
        before = await h.get(kind=kind)
        for extra in ({}, {"driver_token": "0" * 32}):
            answer = await h.post(
                route, dict(body, rev=h.doc["rev"], **extra), kind=kind)
            assert code(answer) == "held", answer["error"]
        after = await h.get(kind=kind)
        assert (after["rev"], after["steps"]) == (
            before["rev"], before["steps"])
        assert (await skip_network(h, mine))["ok"]
    run(go())


def test_the_holder_moves_from_bluetooth_to_the_home_network_and_stays_it():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        moved = await claim(h, IPHONE, kind="lan", token=token)
        assert moved["ok"] and moved["driver_token"] == token
        assert moved["state"]["driver"]["kind"] == "app"
        assert moved["state"]["driver"]["person"] == "Jack"
        assert code(await claim(h, ANDROID, kind="lan")) == "held"
        assert code(await skip_network(h, kind="lan")) == "held"
        written = await skip_network(h, token, kind="lan")
        assert written["ok"]
        assert written["state"]["driver"]["client_id"] == "iphone-1"
        # And back, without a new claim.
        back = await h.post("/goto", {
            "rev": h.doc["rev"], "step": "network", "driver_token": token,
        }, kind="bluetooth")
        assert back["state"]["driver"]["kind"] == "bluetooth"
    run(go())


def test_setting_the_printers_clock_ends_nobodys_claim(monkeypatch):
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        real = time.time()
        monkeypatch.setattr(time, "time", lambda: real + 5_000_000)
        assert (await h.get())["driver"]["lapsed"] is False
        assert code(await claim(h, ANDROID)) == "held"
        assert (await skip_network(h, token))["ok"]
    run(go())


def test_thirty_quiet_seconds_free_the_printer():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        h.clock.now += 29
        assert (await claim(h, IPHONE, token=token))["ok"]
        h.clock.now += 29
        assert code(await claim(h, ANDROID)) == "held"
        h.clock.now += 2
        assert (await h.get())["driver"]["lapsed"] is True
        taken = await claim(h, ANDROID)
        assert taken["state"]["driver"]["device"] == "android"
        # The first one comes back too late.
        assert code(await skip_network(h, token)) == "held"
        assert code(await claim(h, IPHONE, token=token)) == "held"
    run(go())


def test_a_quiet_holder_carries_on_when_nobody_took_over():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        h.clock.now += 300
        assert (await skip_network(h, token))["ok"]
        assert (await h.get())["driver"]["lapsed"] is False
    run(go())


def test_release_frees_the_printer_at_once_and_changes_no_step():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        steps = (await h.get(kind="bluetooth"))["steps"]
        assert code(await h.post(
            "/driver/release", {}, kind="lan")) == "held"
        freed = await h.post(
            "/driver/release", {"driver_token": token}, kind="bluetooth")
        assert freed["ok"] and freed["state"]["driver"] is None
        assert freed["state"]["steps"] == steps
        assert freed["state"]["can_turn_away"] is False
        assert (await claim(h, ANDROID))["ok"]
    run(go())


def test_the_holder_survives_a_restart_of_the_printer():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        again = Harness(stored=h.stored())
        await again.start()
        assert code(await claim(again, ANDROID)) == "held"
        assert (await skip_network(again, token))["ok"]
    run(go())


# --------------------------------------------------------------------------
# Older clients, and the printer's own screen
# --------------------------------------------------------------------------

def test_older_clients_work_among_themselves_as_before():
    async def go():
        h = await printer()
        first = await claim(h, OLD_APP)
        assert first["ok"] and "driver_token" not in first
        assert first["state"]["driver"]["device"] is None
        assert (await skip_network(h))["ok"]
        second = await claim(h, OLD_PAGE, kind="hotspot")
        assert second["state"]["driver"]["client_id"] == "old-2"
        assert (await h.post("/goto", {
            "rev": h.doc["rev"], "step": "network"}, kind="lan"))["ok"]
    run(go())


def test_an_older_client_waits_while_a_newer_one_sets_up_and_the_reverse():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        assert code(await claim(h, OLD_APP)) == "held"
        await h.post(
            "/driver/release", {"driver_token": token}, kind="bluetooth")
        assert (await claim(h, OLD_APP))["ok"]
        assert code(await claim(h, IPHONE)) == "held"
    run(go())


def test_an_older_client_that_carries_on_after_a_quiet_one_is_the_holder():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        h.clock.now += 31
        taken = await skip_network(h, client_id="old-1")
        assert taken["ok"]
        assert taken["state"]["driver"]["client_id"] == "old-1"
        assert (await h.post("/goto", {
            "rev": h.doc["rev"], "step": "network", "client_id": "old-1",
        }, kind="bluetooth"))["ok"]
        assert code(await skip_network(h, token)) == "held"
        assert code(await claim(h, IPHONE, token=token)) == "held"
    run(go())


def test_a_press_at_the_printer_does_not_take_setup_from_the_phone():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        pressed = await skip_network(h, kind="panel")
        assert pressed["ok"]
        assert pressed["state"]["driver"]["device"] == "iphone"
        renewed = await claim(h, IPHONE, token=token)
        assert renewed["ok"]
    run(go())


def test_a_language_chosen_at_the_printer_keeps_no_phone_out():
    async def go():
        h = Harness()
        await h.start()
        chosen = await h.post(
            "/language", {"rev": h.doc["rev"], "code": "de"}, kind="panel")
        assert chosen["state"]["driver"]["kind"] == "panel"
        assert chosen["state"]["driver"]["lapsed"] is True
        assert (await claim(h, IPHONE))["ok"]
    run(go())


def test_continue_here_makes_the_printers_screen_the_holder():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        panel = {"kind": "panel", "client_id": "screen"}
        here = await h.post("/driver", panel)
        assert here["state"]["driver"]["kind"] == "panel"
        assert here["state"]["driver"]["lapsed"] is False
        assert code(await skip_network(h, token)) == "held"
        blocked = await claim(h, IPHONE, token=token)
        assert blocked["error"]["detail"]["driver"]["kind"] == "panel"
        # It renews like everybody, so an abandoned screen locks nobody out.
        h.clock.now += 20
        await h.post("/driver", panel)
        h.clock.now += 20
        assert code(await claim(h, IPHONE)) == "held"
        h.clock.now += 11
        assert (await claim(h, IPHONE))["ok"]
    run(go())


@pytest.mark.parametrize("route, body", [
    ("/driver/turn_away", {}),
    ("/driver/answer", {"id": "x", "allow": True}),
])
@pytest.mark.parametrize("kind", ["bluetooth", "hotspot", "lan", "remote"])
def test_only_the_printers_screen_turns_away_and_answers(route, body, kind):
    async def go():
        h = await printer()
        await claim(h, IPHONE)
        with pytest.raises(ServerError) as refused:
            await h.post(route, body, kind=kind)
        assert refused.value.status_code == 403
        assert (await h.get())["driver"]["device"] == "iphone"
    run(go())


# --------------------------------------------------------------------------
# "Not me"
# --------------------------------------------------------------------------

def test_not_me_starts_again_after_the_language_and_locks_the_device_out():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        await skip_network(h, token)
        assert (await h.get())["can_turn_away"] is True
        answer = await h.post("/driver/turn_away", {})
        state = answer["state"]
        assert answer["ok"]
        assert state["driver"] is None and state["ask_first"] is True
        assert state["can_turn_away"] is False
        assert [(g["device"], g["person"]) for g in state["turned_away"]] == [
            ("iphone", "Jack")]
        assert state["steps"]["language"]["value"] == "en"
        assert state["steps"]["network"]["status"] == "pending"
        assert state["cursor"] == "network"
        gone = state["turned_away"][0]["id"]
        for refused in (await claim(h, IPHONE, token=token),
                        await claim(h, IPHONE),
                        await claim(h, dict(IPHONE, client_id="new"),
                                    token=token),
                        await skip_network(h, token)):
            assert code(refused) == "turned_away"
            assert refused["error"]["detail"]["id"] == gone
        # It can still look.
        assert (await h.get(kind="bluetooth"))["ask_first"] is True
    run(go())


def test_nobody_to_turn_away():
    async def go():
        h = await printer()
        assert code(await h.post("/driver/turn_away", {})) == "invalid_step"
        assert (await h.get())["ask_first"] is False
    run(go())


async def _join(h: Harness, token: str, ssid: str) -> Dict[str, Any]:
    return await h.post("/network", {
        "rev": h.doc["rev"], "kind": "wifi", "ssid": ssid, "psk": PSK,
        "driver_token": token}, kind="bluetooth")


def test_not_me_during_a_join_leaves_no_wifi_behind_and_keeps_a_saved_one():
    async def go(saved: bool) -> List[str]:
        script = JoinScript(
            saved=["Home"] if saved else [],
            device_states=["connecting (prepare)"] * 1000)
        aux = fresh_aux()
        aux.routes.update(script.routes())
        h = await printer(aux=aux)
        token = (await claim(h, IPHONE))["driver_token"]
        assert (await _join(h, token, "Home"))["ok"]
        for _ in range(200):
            if script.connects:
                break
            await asyncio.sleep(0.01)
        assert script.connects and h.doc["op"]["kind"] == "join"
        state = (await h.post("/driver/turn_away", {}))["state"]
        assert state["op"] is None
        await h.setup.drain()
        assert (await h.get())["steps"]["network"]["ssid"] is None
        return script.forgets
    assert run(go(saved=False)) == ["Home"]
    assert run(go(saved=True)) == []


def _joined_printer_aux(script: JoinScript) -> Any:
    aux = fresh_aux()
    aux.routes.update(script.routes())
    aux.routes[("GET", "/wifi/uplink")] = {
        "kind": "wifi", "ssid": "Home", "addresses": ["192.168.1.37"],
        "internet": True}
    return aux


async def _wait_joined(h: Harness) -> None:
    for _ in range(300):
        if h.doc["op"] is None:
            break
        await asyncio.sleep(0.01)
    assert h.doc["steps"]["network"]["kind"] == "wifi", h.doc["steps"]


def test_not_me_after_a_join_forgets_what_the_device_added():
    async def go(saved: bool):
        script = JoinScript(saved=["Home"] if saved else [])
        h = await printer(aux=_joined_printer_aux(script))
        token = (await claim(h, IPHONE))["driver_token"]
        assert (await _join(h, token, "Home"))["ok"]
        await _wait_joined(h)
        await h.post("/driver/turn_away", {})
        await h.setup.drain()
        return script
    script = run(go(saved=False))
    # Not disconnected by request, so a network saved earlier may come back.
    assert script.forgets == ["Home"] and script.disconnects == []
    script = run(go(saved=True))
    assert script.forgets == [] and script.disconnects == []


def test_a_wifi_that_cannot_be_forgotten_now_is_forgotten_later():
    async def go():
        script = JoinScript(saved=[])
        aux = _joined_printer_aux(script)
        h = await printer(aux=aux)
        token = (await claim(h, IPHONE))["driver_token"]
        await _join(h, token, "Home")
        await _wait_joined(h)
        aux.down = True
        assert (await h.post("/driver/turn_away", {}))["ok"]
        await h.setup.drain()
        assert script.forgets == []
        aux.down = False
        # Also after a restart: the next refresh does it.
        again = Harness(stored=h.stored(), aux=aux, namespaces={
            "muon_setup": h.db.namespaces["muon_setup"]})
        await again.start()
        assert script.forgets == ["Home"]
    run(go())


def test_not_me_takes_back_a_name_of_the_device_but_not_one_from_the_knob():
    async def go(kind: str) -> Any:
        h = await printer(network={"status": "skipped"})
        h.aux.friendly_name = "Workshop"
        h.db.namespaces["muon"] = {"friendly_name": "Workshop"}
        token = (await claim(h, IPHONE))["driver_token"]
        named = await h.post(
            "/name", {"rev": h.doc["rev"], "name": "Bob",
                      "driver_token": token}, kind=kind)
        assert named["ok"] and h.aux.friendly_name == "Bob"
        await h.post("/driver/turn_away", {})
        return h.aux.friendly_name
    assert run(go("bluetooth")) == "Workshop"
    assert run(go("panel")) == "Bob"


def test_not_me_stops_a_link_that_nobody_confirmed_and_keeps_a_finished_one():
    async def go(phase: Dict[str, Any], status: str):
        link = FakeMuonLink([])
        link.last = phase
        h = await printer(
            link=link, network={"status": "done", "internet": True},
            name={"status": "done"}, update={"status": "hidden"},
            remote={"status": status, "mode": "cloud", "link": phase})
        await claim(h, IPHONE)
        state = (await h.post("/driver/turn_away", {}))["state"]
        await h.setup.drain()
        return link.cancels, state["steps"]["remote"]["status"]
    offer = {"phase": "offer", "account": "a@example.com"}
    assert run(go(offer, "pending")) == (1, "pending")
    linked = {"phase": "linked", "account": "a@example.com"}
    assert run(go(linked, "done")) == (0, "done")


def test_not_me_leaves_a_running_check_running():
    async def go():
        h = await printer()
        await claim(h, IPHONE)
        h.doc["op"] = {"kind": "ready_item", "id": "op_1", "item": "self_test",
                       "phase": "running", "progress": None, "started": 1.0}
        state = (await h.post("/driver/turn_away", {}))["state"]
        # The clients go by this to show the emergency stop.
        assert state["op"]["kind"] == "ready_item"
    run(go())


def test_not_me_after_setup_until_the_first_press_or_print():
    async def go(after: str) -> Dict[str, Any]:
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        done = await h.post(
            "/finish", {"rev": h.doc["rev"], "driver_token": token},
            kind="bluetooth")
        await h.setup.drain()
        assert done["state"]["state"] == "complete"
        assert done["state"]["can_turn_away"] is True
        if after == "print":
            await h.setup._on_print_started()
        elif after == "press":
            await h.post("/ready", {
                "rev": h.doc["rev"], "item": "load_filament",
                "action": "confirm"})
        answer = await h.post("/driver/turn_away", {})
        await h.setup.drain()
        return dict(answer, cleared=("DELETE", "/setup/complete", None)
                    in h.aux.calls)
    again = run(go("nothing"))
    assert again["ok"] and again["state"]["state"] == "in_progress"
    assert again["state"]["ask_first"] is True and again["cleared"]
    for after in ("print", "press"):
        late = run(go(after))
        assert code(late) == "invalid_step"
        assert late["state"]["can_turn_away"] is False
        assert late["state"]["state"] == "complete"


# --------------------------------------------------------------------------
# The printer asks
# --------------------------------------------------------------------------

async def asking(h: Harness) -> Dict[str, Any]:
    """The iPhone was turned away and the Android phone asks."""
    await claim(h, IPHONE)
    await h.post("/driver/turn_away", {})
    answer = await claim(h, ANDROID)
    assert code(answer) == "ask_at_printer"
    return answer


def test_let_it_makes_the_asking_device_the_holder():
    async def go():
        h = await printer()
        asked = await asking(h)
        shown = (await h.get())["ask"]
        assert shown["device"] == "android" and shown["person"] is None
        assert 0 < shown["expires_in"] <= 60
        assert asked["error"]["detail"]["id"] == shown["id"]
        assert "client_id" not in shown
        token = asked["driver_token"]
        assert code(await skip_network(h, token)) == "ask_at_printer"
        yes = await h.post(
            "/driver/answer", {"id": shown["id"], "allow": True})
        assert yes["state"]["ask"] is None
        assert yes["state"]["driver"]["client_id"] == "android-1"
        assert (await claim(h, ANDROID, token=token))["ok"]
        assert (await skip_network(h, token))["ok"]
        # The answer counts for the whole setup, also after a quiet time.
        h.clock.now += 100
        await h.post("/driver", {"kind": "panel", "client_id": "screen"})
        h.clock.now += 100
        assert (await claim(h, ANDROID, token=token))["ok"]
    run(go())


def test_a_no_turns_the_device_away_and_can_be_taken_back():
    async def go():
        h = await printer()
        asked = await asking(h)
        token = asked["driver_token"]
        no = await h.post("/driver/answer", {
            "id": asked["error"]["detail"]["id"], "allow": False})
        assert [g["device"] for g in no["state"]["turned_away"]] == [
            "android", "iphone"]
        h.clock.now += 1000
        assert code(await claim(h, ANDROID, token=token)) == "turned_away"
        assert (await h.get())["ask"] is None
        # "Let it in after all"
        after_all = await h.post("/driver/answer", {
            "id": no["state"]["turned_away"][0]["id"], "allow": True})
        assert after_all["ok"] and after_all["state"]["driver"] is None
        assert [g["device"] for g in after_all["state"]["turned_away"]] == [
            "iphone"]
        assert (await claim(h, ANDROID, token=token))["ok"]
    run(go())


def test_not_me_can_be_taken_back_too():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        state = (await h.post("/driver/turn_away", {}))["state"]
        await h.post("/driver/answer", {
            "id": state["turned_away"][0]["id"], "allow": True})
        assert (await claim(h, IPHONE, token=token))["ok"]
    run(go())


def test_no_answer_is_not_a_no():
    async def go():
        h = await printer()
        h.setup.holder.ask_seconds = 0.05
        asked = await asking(h)
        token = asked["driver_token"]
        await asyncio.sleep(0.1)
        assert h.server.changes()[-1]["ask"] is None
        assert [g["device"] for g in h.server.changes()[-1]["turned_away"]] \
            == ["iphone"]
        for _ in range(3):
            unanswered = await claim(h, ANDROID, token=token)
            assert code(unanswered) == "no_answer"
            assert 0 < unanswered["error"]["detail"]["retry_in"] <= 60
            h.clock.now += 61
            assert code(await claim(h, ANDROID)) == "ask_at_printer"
            await asyncio.sleep(0.1)
    run(go())


def test_one_question_at_a_time_and_a_pause_after_a_no():
    async def go():
        h = await printer()
        asked = await asking(h)
        third = dict(ANDROID, client_id="third", device="windows")
        waits = await claim(h, third, kind="lan")
        assert code(waits) == "busy"
        assert waits["error"]["detail"]["op"] == "ask"
        assert waits["state"]["ask"]["device"] == "android"
        await h.post("/driver/answer", {
            "id": asked["error"]["detail"]["id"], "allow": False})
        paused = await claim(h, third, kind="lan")
        assert code(paused) == "busy"
        assert 0 < paused["error"]["detail"]["retry_in"] <= 60
        h.clock.now += 61
        assert code(await claim(h, third, kind="lan")) == "ask_at_printer"
    run(go())


def test_an_answer_that_got_lost_is_given_again_to_the_same_connection_only():
    async def go():
        h = await printer()
        await claim(h, IPHONE)
        await h.post("/driver/turn_away", {})
        first = await claim(h, ANDROID, ble_code="F6QTDH")
        again = await claim(h, ANDROID, ble_code="F6QTDH")
        assert code(again) == "ask_at_printer"
        assert again["error"]["detail"]["id"] == first["error"]["detail"]["id"]
        assert code(await claim(h, ANDROID, ble_code="ABCDEF")) == "busy"
        assert code(await claim(h, ANDROID, kind="lan")) == "busy"
        await h.post("/driver/answer", {
            "id": first["error"]["detail"]["id"], "allow": True})
        assert (await skip_network(h, again["driver_token"]))["ok"]
    run(go())


def test_a_question_that_is_over_cannot_be_answered():
    async def go():
        h = await printer()
        asked = await asking(h)
        ask_id = asked["error"]["detail"]["id"]
        await h.post("/driver/answer", {"id": ask_id, "allow": False})
        late = await h.post("/driver/answer", {"id": ask_id, "allow": True})
        assert code(late) == "invalid_step"
        assert late["state"]["driver"] is None
        with pytest.raises(ServerError):
            await h.post("/driver/answer", {"id": ask_id, "allow": "yes"})
    run(go())


def test_a_device_that_did_not_claim_is_told_to_ask():
    async def go():
        h = await printer()
        await claim(h, IPHONE)
        await h.post("/driver/turn_away", {})
        answer = await skip_network(h, kind="lan")
        assert code(answer) == "ask_at_printer"
        assert answer["error"]["detail"]["id"] is None
        assert answer["state"]["ask"] is None
    run(go())


# --------------------------------------------------------------------------
# What a device says about itself
# --------------------------------------------------------------------------

@pytest.mark.parametrize("sent, shown", [
    ("iphone", "iphone"), ("browser", "browser"), ("fridge", "other"),
    (5, "other"), (None, None),
])
def test_device(sent, shown):
    assert holder_mod.clean_device(sent) == shown


@pytest.mark.parametrize("sent, shown", [
    ("Jack", "Jack"), (" Ana Maria ", "Ana Maria"), ("O'Neill", "O'Neill"),
    ("Zoë", "Zoë"), ("Иван", "Иван"), ("", None), ("  ", None),
    ("x" * 21, None), ("Jack\n", "Jack"), ("Ja\nck", None), ("<b>", None),
    ("Press Let it!", None), ("Jack\u202e", None), ("''", None), (7, None),
])
def test_person(sent, shown):
    assert holder_mod.clean_person(sent) == shown


# --------------------------------------------------------------------------
# Show me which one
# --------------------------------------------------------------------------

class FakeKlippy:
    """klippy_connection and klippy_apis in one."""

    def __init__(self, lit: bool = True, **state: Any) -> None:
        self.lit = lit
        self.ready = state.get("ready", True)
        self.printing = state.get("printing", False)
        self.job = state.get("job", "standby")
        self.idle = state.get("idle", "Ready")
        self.missing = state.get("missing", False)
        self.scripts: List[str] = []

    def is_ready(self) -> bool:
        return self.ready

    def is_printing(self) -> bool:
        return self.printing

    async def get_object_list(self, default: Any = None) -> List[str]:
        names = ["led_effect ready", "led_effect info", "print_stats",
                 "delayed_gcode STOP_CONNECTED",
                 "delayed_gcode LED_TIMEOUT_HANDLER"]
        return names[:1] if self.missing else names

    async def query_objects(self, objects: Any, default: Any = None) -> Any:
        status = {"led_effect ready": {"enabled": self.lit},
                  "led_effect info": {"enabled": False},
                  "print_stats": {"state": self.job},
                  "idle_timeout": {"state": self.idle}}
        return {name: status[name] for name in objects if name in status}

    async def run_gcode(self, script: str, default: Any = None) -> str:
        self.scripts.append(script)
        return "ok"


def with_klippy(h: Harness, klippy: FakeKlippy) -> Harness:
    h.server.components.update(klippy_connection=klippy, klippy_apis=klippy)
    return h


def test_show_lights_the_printer_and_names_it_for_ten_seconds():
    async def go():
        klippy = FakeKlippy()
        h = with_klippy(await printer(), klippy)
        shown = await h.post("/show", {}, kind="bluetooth")
        await h.setup.drain()
        assert shown["ok"] and shown["state"]["show"]["expires_in"] == 10
        assert shown["state"]["driver"] is None
        assert len(klippy.scripts) == 1
        again = await h.post("/show", {}, kind="lan")
        assert code(again) == "busy"
        assert again["error"]["detail"]["op"] == "show"
        h.clock.now += 10
        assert (await h.get())["show"] is None
        assert (await h.post("/show", {}, kind="lan"))["ok"]
    run(go())


@pytest.mark.parametrize("lit, back", [
    (True, "STOP_CONNECTED"), (False, "LED_TIMEOUT_HANDLER")])
def test_the_lights_end_as_they_were(lit, back):
    async def go():
        klippy = FakeKlippy(lit=lit)
        h = with_klippy(await printer(), klippy)
        assert await lights.pulse(h.setup, 10.0)
        return klippy.scripts
    assert run(go()) == [
        "SET_LED_EFFECT EFFECT=info REPLACE=1 FADETIME=0.25\n"
        f"UPDATE_DELAYED_GCODE ID={back} DURATION=10"]


@pytest.mark.parametrize("state", [
    {"ready": False}, {"printing": True}, {"job": "paused"},
    {"idle": "Printing"}, {"missing": True}])
def test_no_light_when_klipper_is_busy_or_away_and_setup_goes_on(state):
    async def go():
        klippy = FakeKlippy(**state)
        h = with_klippy(await printer(), klippy)
        assert (await claim(h, IPHONE))["ok"]
        await h.setup.drain()
        return klippy.scripts
    assert run(go()) == []


def test_a_new_holder_lights_the_printer_once_and_a_renewal_does_not():
    async def go():
        klippy = FakeKlippy()
        h = with_klippy(await printer(), klippy)
        token = (await claim(h, IPHONE))["driver_token"]
        await claim(h, IPHONE, token=token)
        await claim(h, ANDROID)
        await h.setup.drain()
        return klippy.scripts
    assert len(run(go())) == 1


# --------------------------------------------------------------------------
# What the phone is doing, live on the printer's screen
# --------------------------------------------------------------------------

async def live(h: Harness, token: Optional[str], value: Any,
               kind: str = "bluetooth") -> Dict[str, Any]:
    args: Dict[str, Any] = {"live": value}
    if token is not None:
        args["driver_token"] = token
    return await h.post("/driver/live", args, kind=kind)


class Listener:
    """A websocket connection, for the notification filter."""

    def __init__(self, kind: str) -> None:
        made = request(kind, "/websocket")
        self.ip_addr = made.get_ip_address()
        self.user_info = made.get_current_user()

    def hears(self, h: Harness) -> List[Dict[str, Any]]:
        heard = [policy.filter_notification("muon_setup_changed", [s], self)
                 for s in h.server.changes()]
        return [data[0] for data in heard if data is not None]


def test_the_printer_shows_what_the_phone_types_at_once():
    async def go():
        h = await printer(network={"status": "skipped"})
        token = (await claim(h, IPHONE))["driver_token"]
        rev = h.doc["rev"]
        h.server.events.clear()
        for text in ("J", "Ja", "Jac"):
            answer = await live(
                h, token, {"step": "name", "field": "name", "text": text})
            assert answer == {"ok": True, "error": None}
            h.clock.now += 0.2
        screen = Listener("panel")
        assert [s["live"]["text"] for s in screen.hears(h)] == [
            "J", "Ja", "Jac"]
        assert (await h.get())["live"] == {
            "step": "name", "field": "name", "text": "Jac", "length": None,
            "choice": None}
        # Nobody else is told anything, and everybody else reads nothing.
        for kind in ("lan", "hotspot", "remote", "bluetooth"):
            assert Listener(kind).hears(h) == []
            assert (await h.get(kind=kind))["live"] is None
        assert (await claim(h, IPHONE, token=token))["state"]["live"] is None
        assert h.doc["rev"] == rev
        assert "Jac\"" not in json.dumps(h.db.namespaces)
    run(go())


def test_fast_typing_is_bundled_and_the_last_letter_is_always_shown():
    async def go():
        h = await printer()
        h.setup.holder.clock = time.monotonic
        token = (await claim(h, IPHONE))["driver_token"]
        h.server.events.clear()
        for length in range(1, 21):
            await live(h, token, {
                "step": "network", "field": "password", "length": length})
        await asyncio.sleep(0.2)
        shown = [s["live"]["length"] for s in Listener("panel").hears(h)]
        assert shown[0] == 1 and shown[-1] == 20 and len(shown) <= 4
    run(go())


def test_a_password_is_never_taken_only_its_length(caplog):
    caplog.set_level(logging.DEBUG)

    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        with pytest.raises(ServerError) as refused:
            await live(h, token, {
                "step": "network", "field": "password", "text": PSK})
        assert refused.value.status_code == 400
        assert PSK not in str(refused.value)
        assert (await h.get())["live"] is None
        await live(h, token, {"step": "network", "field": "password",
                              "length": 21, "choice": "Home"})
        shown = (await h.get())["live"]
        assert shown["length"] == 21 and shown["text"] is None
        assert shown["choice"] == "Home"
        assert PSK not in json.dumps(h.server.events, default=str)
    run(go())
    assert PSK not in caplog.text
    assert "Jack" not in str(redact.redact(
        {"live": {"field": "name", "text": "Jack"}}))


@pytest.mark.parametrize("value", [
    "typing", {"step": "printing"}, {"field": "name"},
    {"step": "name", "field": "psk", "text": "x"},
    {"step": "name", "field": "name", "text": "x" * 33},
    {"step": "name", "field": "name", "text": 5},
    {"step": "network", "field": "password"},
    {"step": "network", "field": "password", "length": 65},
    {"step": "network", "field": "password", "length": True},
    {"step": "network", "choice": "x" * 65},
])
def test_live_takes_nothing_else(value):
    with pytest.raises(ServerError) as refused:
        holder_mod.clean_live(value)
    assert refused.value.status_code == 400


def test_live_text_cannot_turn_the_screen_around():
    shown = holder_mod.clean_live({
        "step": "network", "field": "network", "text": "a\u202eb\nc",
        "choice": "Caf\u00e9\u0007"})
    assert shown["text"] == "abc" and shown["choice"] == "Caf\u00e9"


def test_only_the_holder_shows_anything():
    async def go():
        h = await printer()
        page = {"step": "network"}
        assert code(await live(h, None, page)) == "held"
        token = (await claim(h, IPHONE))["driver_token"]
        assert code(await live(h, None, page, kind="lan")) == "held"
        assert code(await live(h, "0" * 32, page)) == "held"
        assert (await h.get())["live"] is None
        assert (await live(h, token, page, kind="lan"))["ok"]
    run(go())


@pytest.mark.parametrize("ending", [
    "write", "press", "release", "quiet", "turned away", "continue here",
    "finish", "closed"])
def test_what_the_phone_shows_is_gone_when_the_step_ends(ending):
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        await live(h, token, {"step": "network", "choice": "Home"})
        assert (await h.get())["live"]["choice"] == "Home"
        mine = {"driver_token": token}
        if ending == "write":
            await skip_network(h, token)
        elif ending == "press":
            await skip_network(h, kind="panel")
        elif ending == "release":
            await h.post("/driver/release", mine, kind="bluetooth")
        elif ending == "quiet":
            h.clock.now += 31
        elif ending == "turned away":
            await h.post("/driver/turn_away", {})
        elif ending == "continue here":
            await h.post("/driver", {"kind": "panel", "client_id": "s"})
        elif ending == "finish":
            await h.post("/finish", dict(mine, rev=h.doc["rev"]),
                         kind="bluetooth")
            await h.setup.drain()
        else:
            await live(h, token, None)
        assert (await h.get())["live"] is None
    run(go())


# --------------------------------------------------------------------------
# An account without a number to read or type
# --------------------------------------------------------------------------

LINK_CODE = {"phase": "code", "code": "482913", "expires_at": 4102444800,
             "url": "https://control.muon3d.com/link?code=482913"}


@pytest.mark.parametrize("finished, kind", [
    (False, "bluetooth"), (False, "hotspot"), (False, "lan"), (True, "lan")])
def test_the_phone_gets_the_code_itself_and_only_a_press_links(finished, kind):
    async def go():
        link = FakeMuonLink()
        h = await printer(
            link=link, network={"status": "done", "internet": True},
            name={"status": "done"}, update={"status": "hidden"})
        h.setup._live["clock"]["synced"] = True
        token = (await claim(h, IPHONE, kind=kind))["driver_token"]
        mine = {"driver_token": token}
        if finished:
            await h.post("/finish", dict(mine, rev=h.doc["rev"]), kind=kind)
        link.last = {"phase": "offer"}
        link.queue = [LINK_CODE]

        async def start() -> Dict[str, Any]:
            return dict(LINK_CODE)
        link.start = start  # type: ignore[method-assign]
        asked = await h.post(
            "/remote", dict(mine, rev=h.doc["rev"], mode="cloud"), kind=kind)
        assert asked["ok"], asked["error"]
        state = await h.get(kind=kind)
        assert state["steps"]["remote"]["link"]["code"] == "482913"
        assert state["steps"]["remote"]["status"] == "pending"
        # No route of setup confirms the link: that is a press at the printer.
        assert not [path for path in h.server.endpoints if "confirm" in path]
    run(go())


# --------------------------------------------------------------------------
# The emergency stop, and what must stay secret
# --------------------------------------------------------------------------

BLUETOOTH = ipaddress.ip_address("192.0.2.2")
STOP_TOKENS = [
    GatewayUser("muon-link:0123456789abcdef", "", source="muon_gateway"),
    # A connection over the limit, let in for the stop only.
    GatewayUser("muon-link:fedcba9876543210", "", source="muon_gateway",
                principal="device:abcd", access_level="signed_out_guest",
                access_role="viewer", access_home=False),
]


async def _reach(endpoint: str, rtype: RequestType, user: Any) -> str:
    async def handler(webreq: Any) -> str:
        return "ok"
    APIDefinition._cache.pop(endpoint, None)
    api = APIDefinition.create(
        endpoint, ["GET", "POST"], handler,
        is_remote=not endpoint.startswith("/"))
    try:
        return await api.request({}, rtype, None, BLUETOOTH, user)
    finally:
        APIDefinition._cache.pop(endpoint, None)


@pytest.mark.parametrize("user", STOP_TOKENS)
@pytest.mark.parametrize("table", [False, True])
def test_every_phone_in_bluetooth_setup_can_stop_the_printer(user, table):
    async def go():
        h = await printer()
        await claim(h, IPHONE)
        await h.post("/driver/turn_away", {})  # The stop asks nobody.
        h.doc["op"] = {"kind": "ready_item", "id": "op_1", "phase": None}
        if table:
            policy.set_state(policy.AccessState(entry="protected"))
        assert await _reach("emergency_stop", RequestType.POST, user) == "ok"
        for endpoint, rtype in (
            ("emergency_stop", RequestType.GET),
            ("emergency_stop/x", RequestType.POST),
            ("gcode/script", RequestType.POST),
            ("gcode/firmware_restart", RequestType.POST),
            ("/printer/print/start", RequestType.POST),
        ):
            with pytest.raises(ServerError) as refused:
                await _reach(endpoint, rtype, user)
            assert refused.value.status_code == 403
    run(go())


def test_no_token_and_no_password_in_a_log_a_notification_or_a_state(caplog):
    caplog.set_level(logging.DEBUG)

    async def go():
        script = JoinScript(saved=[])
        h = await printer(aux=_joined_printer_aux(script))
        first = (await claim(h, IPHONE, ble_code="F6QTDH"))["driver_token"]
        await _join(h, first, "Home")
        await _wait_joined(h)
        await h.post("/driver/turn_away", {})
        second = (await claim(h, ANDROID))["driver_token"]
        state = await h.get(kind="bluetooth")
        await h.post(
            "/driver/answer", {"id": state["ask"]["id"], "allow": True})
        await h.setup.drain()
        everything = json.dumps([
            h.server.events, h.db.namespaces, state,
            await h.get(kind="lan")], default=str) + caplog.text
        for secret in (first, second, PSK):
            assert secret not in everything
        assert "F6QTDH" not in caplog.text
        for notified in h.server.changes():
            assert "access" not in notified and "claimed" not in (
                notified["driver"] or {})
    run(go())
    sent = {"driver_token": "0" * 32, "client_id": "c"}
    assert "0" * 32 not in str(redact.redact(sent))
    assert "0" * 32 not in str(redact.redact_json_text(json.dumps(sent)))


def test_a_setup_answer_keeps_its_secrets_out_of_the_debug_log(caplog):
    """The token, what is typed, and the account link's code. An error's own
    code stays readable."""
    caplog.set_level(logging.DEBUG)
    rpc = JsonRPC(SimpleNamespace(
        is_debug_enabled=lambda: True, is_verbose_enabled=lambda: True))
    rpc._log_response({"jsonrpc": "2.0", "id": 1, "result": {
        "driver_token": "00112233445566778899aabbccddeeff",
        "error": {"code": "held"},
        "state": {
            "live": {"field": "name", "text": "Jack's wal"},
            "steps": {"remote": {"link": LINK_CODE}},
        }}}, TransportType.WEBSOCKET)
    assert "Response::" in caplog.text and "held" in caplog.text
    for secret in ("00112233", "Jack's wal", "482913"):
        assert secret not in caplog.text


# --------------------------------------------------------------------------
# muon_link's own routes
# --------------------------------------------------------------------------

def test_another_device_cannot_start_or_stop_the_account_link():
    async def go():
        h = await printer()
        token = (await claim(h, IPHONE))["driver_token"]
        link = MuonLink(FakeConfig(h.server))
        h.server.components["muon_setup"] = h.setup
        calls: List[str] = []

        async def call(method: str, path: str) -> Dict[str, Any]:
            calls.append(path)
            return {"phase": "unlinked"}
        link.call = call  # type: ignore[method-assign]
        for path in ("start", "cancel"):
            handler = h.server.endpoints[f"/server/muon/link/{path}"][1]
            with pytest.raises(ServerError) as refused:
                await handler(request("lan", f"/server/muon/link/{path}", {}))
            assert refused.value.status_code == 409
            await handler(request(
                "bluetooth", f"/server/muon/link/{path}",
                {"driver_token": token}))
            await handler(request("panel", f"/server/muon/link/{path}", {}))
        return calls
    assert run(go()) == ["/link/start"] * 2 + ["/link/cancel"] * 2

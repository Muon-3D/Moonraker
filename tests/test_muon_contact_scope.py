"""Account contact details are returned only to the owner and admins: the
link's routes, muon_setup's state and answers, and its notification."""
from __future__ import annotations

import asyncio
import json
import pathlib
from typing import Any, Dict

import pytest

from moonraker.common import RequestType, WebRequest
from moonraker.components.muon_link import MuonLink
from moonraker.components.muon_setup import caller as setup_caller

from muon_access_fakes import GatewayUser, HTTP, caller as access_caller
from muon_setup_fakes import (
    FakeMuonLink, FakeServer, Harness, request, run, state_with
)

CASES = json.loads(
    (pathlib.Path(__file__).parent / "assets" / "muon_access_contract.json")
    .read_text(encoding="utf-8")
)["forOtherCallers"]

ACCOUNT = "sam@example.com"
LINKED = {"phase": "linked", "account": ACCOUNT, "connected": True}
OFFER = {"phase": "offer", "account": ACCOUNT, "authority": "Muon3D",
         "fingerprint": "3f9a51c207de8b14"}

OTHERS = ["hotspot", "lan", "bluetooth", "remote"]


def gateway(level: str, role: str = "operator") -> Any:
    return access_caller({"kind": "gateway", "level": level, "role": role,
                          "home": False, "principal": "device:x"})


def stored(state: str = "in_progress") -> Dict[str, Any]:
    doc = state_with(
        language={"status": "done", "value": "en"},
        remote={"status": "done", "mode": "cloud", "account": ACCOUNT,
                "link": dict(LINKED)},
    )
    doc["state"] = state
    return doc


class _Link(MuonLink):
    #: No muon_setup on it: nobody is setting this printer up.
    server = FakeServer()

    def __init__(self, phase: Dict[str, Any]) -> None:
        self.phase = phase

    async def status(self) -> Dict[str, Any]:
        return self.phase

    start = cancel = status


def link_answer(phase: Dict[str, Any], who: Any) -> Any:
    transport, ip, user = who
    web = WebRequest("/server/muon/link", {}, RequestType.GET, transport, ip,
                     user)
    return run(_Link(phase)._status(web))


def who_of(kind: str) -> Any:
    web = request(kind, "/server/muon/link", method="GET")
    return (web.get_subscribable(), web.get_ip_address(),
            web.get_current_user())


@pytest.mark.parametrize("phase", [LINKED, OFFER], ids=["linked", "offer"])
class TestTheLink:
    def test_the_owner_and_admins_get_the_account(self, phase):
        for who in (who_of("panel"), who_of("internal"), gateway("admin")):
            assert link_answer(phase, who) == phase

    def test_other_callers_get_the_phase_with_the_same_shape(self, phase):
        others = [who_of(kind) for kind in OTHERS]
        others += [gateway("member"), gateway("signed-out-guest"),
                   gateway("admin", "viewer")]
        for who in others:
            assert link_answer(phase, who) == dict(
                phase, account="", linked=phase["phase"] == "linked")
        assert phase["account"] == ACCOUNT


@pytest.mark.parametrize("state", ["in_progress", "complete"])
class TestSetupState:
    def test_the_panel_gets_the_account(self, state):
        async def go():
            h = await Harness(stored=stored(state)).start()
            step = (await h.get(kind="panel"))["steps"]["remote"]
            assert step["account"] == ACCOUNT
            assert step["link"]["account"] == ACCOUNT
        run(go())

    def test_other_callers_get_an_empty_account(self, state):
        async def go():
            h = await Harness(stored=stored(state)).start()
            kinds = list(OTHERS)
            if state == "complete":
                kinds.remove("bluetooth")
            for kind in kinds:
                answer = await h.get(kind=kind)
                assert ACCOUNT not in json.dumps(answer), kind
                assert answer["steps"]["remote"]["account"] == ""
                assert answer["steps"]["remote"]["linked"] is True
                assert answer["steps"]["remote"]["link"]["linked"] is True
                assert answer["steps"]["remote"]["link"]["phase"] == "linked"
            assert h.doc["steps"]["remote"]["account"] == ACCOUNT
        run(go())


class TestLinkedIsNotHidden:
    """An empty account is told apart from an unlinked printer."""

    @pytest.mark.parametrize(
        "case", CASES["link"], ids=[c["name"] for c in CASES["link"]])
    def test_link_answers_as_the_fixture(self, case):
        assert link_answer(case["stored"], who_of("lan")) == case["answer"]
        assert link_answer(case["stored"], who_of("panel")) == case["stored"]

    @pytest.mark.parametrize("method", ["_start", "_cancel"])
    def test_start_and_cancel_follow_the_fixture(self, method):
        for case in CASES["link"]:
            link = _Link(case["stored"])
            link._check_write = link._count_start = lambda web_request: None
            for kind, expected in (("lan", case["answer"]),
                                   ("panel", case["stored"])):
                web = request(kind, f"/server/muon/link/{method[1:]}")
                assert run(getattr(link, method)(web)) == expected

    @pytest.mark.parametrize(
        "case", CASES["setupRemote"],
        ids=[c["name"] for c in CASES["setupRemote"]])
    def test_setup_and_its_notification_answer_as_the_fixture(self, case):
        state = {"state": "complete", "steps": {"remote": case["stored"]}}
        for kind, expected in (("lan", case["answer"]),
                               ("panel", case["stored"])):
            web = request(kind, "/websocket", websocket=True)
            answer = setup_caller.answer_for(state, web)
            assert answer["steps"]["remote"] == expected, kind
            connection = web.get_subscribable()
            connection.ip_addr = web.get_ip_address()
            connection.user_info = web.get_current_user()
            sent = setup_caller.filter_changed_notification([state], connection)
            assert sent[0]["steps"]["remote"] == expected, kind


class TestSetupWritesAndNotification:
    def test_a_write_answer_follows_the_same_rule(self):
        async def go():
            h = await Harness(stored=stored()).start()
            h.with_muon_link(FakeMuonLink([dict(LINKED)]))
            for kind in ("hotspot", "panel"):
                answer = await h.post("/remote", {"mode": "cloud", "rev": h.doc["rev"]},
                                      kind=kind)
                has_it = ACCOUNT in json.dumps(answer)
                assert has_it is (kind == "panel"), (kind, answer)
                assert "state" in answer
        run(go())

    def test_the_notification_follows_the_same_rule(self):
        state = {"state": "in_progress", "steps": {"remote": {
            "account": ACCOUNT, "link": dict(LINKED)}}}
        for kind in ("panel",) + tuple(OTHERS):
            web = request(kind, "/websocket", websocket=True)
            connection = web.get_subscribable()
            connection.ip_addr = web.get_ip_address()
            connection.user_info = web.get_current_user()
            sent = setup_caller.filter_changed_notification([state], connection)
            assert (ACCOUNT in json.dumps(sent)) is (kind == "panel"), kind
        assert state["steps"]["remote"]["account"] == ACCOUNT

    def test_an_owners_paired_phone_gets_the_account(self):
        owner = GatewayUser(
            "muon-link:0123456789abcdef", "", source="muon_gateway",
            principal="device:o", access_level="admin",
            access_role="operator", access_home=False)
        web = WebRequest("/server/muon/setup", {}, RequestType.GET, HTTP,
                         gateway("admin")[1], owner)
        answer = setup_caller.answer_for(stored("complete"), web)
        assert answer["steps"]["remote"]["account"] == ACCOUNT

"""KAN-13018: the answer to the question a print start asks, and a print start
that is refused rather than run late."""
from __future__ import annotations

import asyncio
import dataclasses
import time
from typing import Any, Dict, List, Optional
from unittest.mock import Mock

import pytest

from moonraker import muon_access_policy as policy
from moonraker import muon_floor
from moonraker.common import RequestType, WebRequest
from moonraker.components import klippy_apis, klippy_connection
from moonraker.components.muon_gateway import GatewayUser
from moonraker.eventloop import EventLoop
from moonraker.utils.exceptions import ServerError


class _Klippy:
    def __init__(self) -> None:
        self.requests: List[WebRequest] = []
        self.answer: Any = "ok"

    async def request(self, web_request: WebRequest) -> Any:
        self.requests.append(web_request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    async def wait_started(self) -> bool:
        return True


class _Guard:
    """gcode_preprocessor: how long the check of the file takes."""

    def __init__(self) -> None:
        self.seconds = 0.

    async def ensure_verified(self, filename: str) -> None:
        await asyncio.sleep(self.seconds)


class _Server:
    error = ServerError

    def __init__(self) -> None:
        self.klippy, self.guard = _Klippy(), _Guard()
        self.endpoints: Dict[str, Any] = {}
        self.events: List[str] = []

    def lookup_component(self, name: str, default: Any = None) -> Any:
        return {"klippy_connection": self.klippy,
                "gcode_preprocessor": self.guard}.get(name, default)

    def get_event_loop(self) -> None:
        return None

    def get_app_args(self) -> Dict[str, Any]:
        return {}

    def register_endpoint(self, uri: str, types: Any, cb: Any) -> None:
        self.endpoints[uri] = (types, cb)

    def register_event_handler(self, *args: Any) -> None:
        pass

    def send_event(self, event: str, *args: Any) -> None:
        self.events.append(event)


@pytest.fixture
def server() -> _Server:
    server = _Server()
    klippy_apis.KlippyAPI(
        type("Config", (), {"get_server": lambda self: server})()
    )
    return server


def ask(server: _Server, uri: str, args: Optional[Dict[str, Any]] = None) -> Any:
    types, cb = server.endpoints[uri]
    assert types == RequestType.POST
    return asyncio.run(cb(WebRequest(uri, args or {}, RequestType.POST)))


class TestConfirm:
    def test_goes_to_klipper_with_the_id(self, server: _Server) -> None:
        assert ask(server, "/printer/print/confirm", {"id": "abc"}) == "ok"
        request, = server.klippy.requests
        assert request.get_endpoint() == "m1_machine/confirm_start"
        assert request.get_args() == {"id": "abc"}

    def test_needs_an_id(self, server: _Server) -> None:
        with pytest.raises(ServerError):
            ask(server, "/printer/print/confirm")
        assert server.klippy.requests == []

    def test_a_refusal_reaches_the_client(self, server: _Server) -> None:
        server.klippy.answer = ServerError(
            "No print is waiting for an answer.", 400)
        with pytest.raises(ServerError, match="No print is waiting"):
            ask(server, "/printer/print/confirm", {"id": "abc"})

    @pytest.mark.parametrize("endpoint", [
        "/printer/print/confirm", "m1_machine/confirm_start"])
    def test_who_may_start_a_print_may_answer(self, endpoint: str) -> None:
        start = policy.classify("/printer/print/start", RequestType.POST, {})
        assert policy.classify(
            endpoint, RequestType.POST, {"id": "abc"}) == start
        assert [action.name for action in start] == ["print"]

    #: Who asks, and whether each value of CONFIRM_START_ACTION lets them.
    CALLERS = {
        "the printer's own screen": (True, True, True),
        "somebody on the home network": (True, True, False),
        "an approved device at home": (True, True, False),
        "an approved device over Bluetooth": (True, True, False),
        "an approved device from away": (True, False, False),
        "a viewer at home": (False, False, False),
        "a guest at home, printing needs more": (False, False, False),
    }

    @pytest.mark.parametrize("endpoint", [
        "/printer/print/confirm", "m1_machine/confirm_start"])
    @pytest.mark.parametrize("caller", CALLERS)
    def test_who_may_answer_is_one_name(
        self, endpoint: str, caller: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def user(role: str, home: bool) -> GatewayUser:
            return GatewayUser(
                username="muon-link:a", password="", source="muon_gateway",
                principal="a", access_level="admin", access_role=role,
                access_home=home)

        monkeypatch.setattr(muon_floor, "bluetooth_setup_caller",
                            lambda *args: False)
        home = policy.HomeNetwork.from_interface_addresses(
            [("192.168.1.5", 24)])
        open_state = policy.AccessState(
            entry=policy.ENTRY_OPEN, owner=policy.OWNER_ACCOUNT, home=home)
        address, who, state = {
            "the printer's own screen": ("127.0.0.1", None, open_state),
            "somebody on the home network":
                ("192.168.1.9", None, open_state),
            "an approved device at home":
                ("192.0.2.1", user("operator", True), open_state),
            "an approved device over Bluetooth":
                ("192.0.2.2", user("operator", False), open_state),
            "an approved device from away":
                ("192.0.2.1", user("operator", False), open_state),
            "a viewer at home":
                ("192.0.2.1", user("viewer", True), open_state),
            "a guest at home, printing needs more":
                ("192.168.1.9", None, dataclasses.replace(
                    open_state, overrides={"print": policy.ADMIN})),
        }[caller]
        transport = type("T", (), {
            "transport_type": type("N", (), {"name": "HTTP"})()})()
        principal = policy.resolve_principal(
            transport, address, who, state.entry, home)
        assert principal is not None
        allowed = []
        for value in ("print", "at_printer_or_home", "panel_only"):
            monkeypatch.setattr(policy, "CONFIRM_START_ACTION", value)
            action, = policy.classify(endpoint, RequestType.POST, {"id": "a"})
            allowed.append(
                policy.decide_action(action, principal, state).allowed)
        assert tuple(allowed) == self.CALLERS[caller]

    def test_today_it_is_whoever_may_start_a_print(self) -> None:
        assert policy.CONFIRM_START_ACTION == "print"


class TestStartTime:
    def test_a_start_tells_klipper_until_when(self, server: _Server) -> None:
        before = time.monotonic()
        ask(server, "/printer/print/start", {"filename": "a.gcode"})
        args = server.klippy.requests[0].get_args()
        assert args["script"] == 'SDCARD_PRINT_FILE FILENAME="a.gcode"'
        limit = klippy_connection.START_TIME
        assert before + limit <= args["start_by"] <= time.monotonic() + limit

    def test_the_file_check_counts(
        self, server: _Server, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(klippy_apis, "START_TIME", .05)
        server.guard.seconds = .1
        with pytest.raises(ServerError, match="Start it again") as exc:
            ask(server, "/printer/print/start", {"filename": "a.gcode"})
        assert exc.value.status_code == 400
        # not sent, so it cannot run later either
        assert server.klippy.requests == []
        assert server.events == []

    @pytest.mark.asyncio
    async def test_scripts_and_resume_straight_to_klipper(self) -> None:
        sent: List[Dict[str, Any]] = []
        event_loop = EventLoop()
        server = Mock(get_event_loop=lambda: event_loop, is_running=lambda: False)
        connection = klippy_connection.KlippyConnection(Mock(
            get_server=lambda: server, getpath=lambda _, default: default,
            getboolean=lambda _, default: default))
        connection.writer = Mock()

        async def write(request: Any) -> None:
            sent.append(request.to_dict())
            request.set_result("ok")
        connection._write_request = write  # type: ignore[method-assign]
        before = time.monotonic()
        for method, args, limited in (
            ("gcode/script", {"script": "SDCARD_PRINT_FILE FILENAME=a"}, True),
            ("gcode/script", {"script": "M107\nresume"}, True),
            ("pause_resume/resume", {}, True),
            ("gcode/script", {"script": "G28"}, False),
            ("pause_resume/cancel", {}, False),
        ):
            request = WebRequest(method, dict(args))
            assert await connection.request(request) == "ok"
            params = sent.pop()["params"]
            assert ("start_by" in params) == limited, (method, args)
            assert params.get("script") == args.get("script")
            if limited:
                assert params["start_by"] >= (
                    before + klippy_connection.START_TIME)
        # an earlier limit, from start_print, is kept
        await connection.request(WebRequest(
            "gcode/script", {"script": "M24", "start_by": 1.}))
        assert sent.pop()["params"]["start_by"] == 1.

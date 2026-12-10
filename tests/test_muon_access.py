"""ACC-7 to ACC-11, ACC-23, ACC-24: the level table, and the component that
holds its settings.

Pure unit tests with stub servers, in the shape of test_muon_protection.py.
The table is written out here as literals rather than imported, so a change
to the table in muon_access_policy.py fails a test instead of moving the
expectation with it. The matrix tests drive real requests through
APIDefinition.request, so endpoint classification, the decision and the call
in common.py are all under test together.
"""
from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
from typing import Any, Dict, List, Optional, Tuple

import pytest

from moonraker import muon_access_policy as policy
from moonraker import muon_floor
from moonraker.common import APIDefinition, RequestType, UserInfo, WebRequest
from moonraker.components import application, muon_gateway
from moonraker.components.muon_access import MuonAccess
from moonraker.components.muon_gateway import GatewayUser, parse_principal
from moonraker.components.muon_protection import MuonProtection
from moonraker.utils.exceptions import ServerError

LOOPBACK = ipaddress.ip_address("127.0.0.1")
LAN = ipaddress.ip_address("192.168.1.50")
SENTINEL = ipaddress.ip_address("192.0.2.1")
HOTSPOT = ipaddress.ip_address("10.42.0.23")
PUBLIC = ipaddress.ip_address("203.0.113.9")

# The printer's own interfaces in these tests: a /24 LAN and an IPv6 /64.
IP_JSON = [
    {"ifname": "lo", "addr_info": [
        {"family": "inet", "local": "127.0.0.1", "prefixlen": 8},
        {"family": "inet6", "local": "::1", "prefixlen": 128}]},
    {"ifname": "wlan0", "addr_info": [
        {"family": "inet", "local": "192.168.1.10", "prefixlen": 24},
        {"family": "inet6", "local": "2001:db8:1:2::10", "prefixlen": 128},
        {"family": "inet6", "local": "fe80::1", "prefixlen": 64}]},
]

TRUSTED_USER = UserInfo("_TRUSTED_USER_", "")
PASSWORD_USER = UserInfo("admin", "", source="moonraker",
                         groups=[muon_floor.PANEL_LOGIN_GROUP])
LEGACY_GATEWAY_USER = GatewayUser(
    "muon-link:0123456789abcdef", "", source="muon_gateway"
)

HOME = policy.HomeNetwork.from_interface_addresses(
    policy.interface_addresses(IP_JSON))

LEVELS = ("signed_out_guest", "signed_in_guest", "member", "admin")
RANK = {name: rank for rank, name in enumerate(LEVELS, start=1)}

# Section 3 of access-model.md, row by row. Written out on purpose.
STANDARD = {
    "read": "signed_out_guest",
    "emergency_stop": "signed_out_guest",
    "print": "signed_in_guest",
    "files": "signed_in_guest",
    "motion": "member",
    "heat": "member",
    "files_others": "admin",
    "console": "admin",
    "wifi": "member",
    "hotspot": "admin",
    "updates": "admin",
    "rename": "admin",
    "config": "admin",
    "calibration": "admin",
    "protection": "admin",
}
RELAXED = dict(
    STANDARD, print="signed_out_guest", files="signed_out_guest",
    motion="signed_out_guest", heat="signed_out_guest",
    files_others="member", console="member",
    wifi="signed_out_guest", rename="signed_out_guest",
)
STRICT = dict(
    STANDARD, read="signed_in_guest", print="member", files="member",
    wifi="admin",
)
READ_ROWS = {"read"}
VIEWER_ROWS = {"read", "emergency_stop"}
HOME_ONLY = {"wifi", "hotspot", "updates", "config"}
ADMIN_FROM_AWAY = {"wifi", "hotspot", "updates"}

# One request for each row, as a client would send it.
SAMPLES: Dict[str, Tuple[str, RequestType, Dict[str, Any]]] = {
    "read": ("/server/files/list", RequestType.GET, {}),
    "emergency_stop": ("emergency_stop", RequestType.POST, {}),
    "print": ("/printer/print/start", RequestType.POST, {"filename": "a.gcode"}),
    "files": ("/server/files/copy", RequestType.POST,
              {"source": "gcodes/a.gcode", "dest": "gcodes/b.gcode"}),
    "motion": ("gcode/script", RequestType.POST, {"script": "G28\nG1 X10 F600"}),
    "heat": ("gcode/script", RequestType.POST, {"script": "M104 S200"}),
    "files_others": ("/server/files/delete_file", RequestType.DELETE,
                     {"path": "gcodes/a.gcode"}),
    "console": ("gcode/script", RequestType.POST,
                {"script": "SET_KINEMATIC_POSITION Z=0"}),
    "wifi": ("/server/aux/wifi/connect", RequestType.POST, {}),
    "hotspot": ("/server/aux/wifi/ap/up", RequestType.POST, {}),
    "updates": ("/machine/update/full", RequestType.POST, {}),
    "rename": ("/server/muon/identity/name", RequestType.POST, {"name": "m1"}),
    "config": ("/server/files/copy", RequestType.POST,
               {"source": "config/printer.cfg", "dest": "config/old.cfg"}),
    "calibration": ("/server/files/copy", RequestType.POST,
                    {"source": "calibration/a.cfg",
                     "dest": "calibration/b.cfg"}),
    "protection": ("/server/muon/access", RequestType.POST, {"entry": "open"}),
}


class _Transport:
    def __init__(self, name: str) -> None:
        self.transport_type = type("_T", (), {"name": name})()


HTTP = _Transport("HTTP")
INTERNAL = _Transport("INTERNAL")


def gateway(level: str, role: str, home: bool = True,
            may_edit_calibration: bool = True) -> GatewayUser:
    # may_edit_calibration is True here so the level/role matrix tests keep
    # asking only about levels; the claim itself is tested in
    # test_muon_config_guard.py.
    return GatewayUser(
        "muon-link:0123456789abcdef", "", source="muon_gateway",
        principal="device:abcd", access_level=level, access_role=role,
        access_home=home, may_edit_calibration=may_edit_calibration,
    )


def state(**kwargs: Any) -> policy.AccessState:
    kwargs.setdefault("entry", policy.ENTRY_PROTECTED)
    kwargs.setdefault("owner", policy.OWNER_ORGANISATION)
    kwargs.setdefault("home", HOME)
    return policy.AccessState(**kwargs)


@pytest.fixture(autouse=True)
def _reset():
    # APIDefinition.create() returns an existing definition for an endpoint.
    # Keep these unit tests independent of definitions registered by tests
    # which happened to run before them.
    api_cache = dict(APIDefinition._cache)
    file_guard = policy._files
    APIDefinition._cache.clear()
    policy.set_files(None)
    try:
        yield
    finally:
        APIDefinition._cache.clear()
        APIDefinition._cache.update(api_cache)
        policy.set_files(file_guard)
        policy.set_state(None)
        muon_floor.set_protection_level(muon_floor.LEVEL_OPEN)


def _api(endpoint: str) -> APIDefinition:
    async def callback(web_request: WebRequest) -> Dict[str, Any]:
        return {"reached": web_request.get_endpoint()}

    # Klippy's own endpoints are registered by bare name, as remote
    return APIDefinition.create(
        endpoint, ["GET", "POST", "DELETE"], callback,
        is_remote=not endpoint.startswith("/"),
    )


def send(row: str, ip_addr: Any, user: Any, transport: Any = HTTP) -> Any:
    endpoint, request_type, args = SAMPLES[row]
    api = _api(endpoint)
    return asyncio.run(
        api.request(dict(args), request_type, transport, ip_addr, user)
    )


def refused(row: str, ip_addr: Any, user: Any) -> Optional[str]:
    """The 403 message, or None when the handler was reached."""
    try:
        send(row, ip_addr, user)
    except ServerError as err:
        assert err.status_code == 403
        return str(err)
    return None


class TestTheTableIsTheDesign:
    def test_each_preset_matches_section_3(self):
        for name, table in (("relaxed", RELAXED), ("standard", STANDARD),
                            ("strict", STRICT)):
            for row, level in table.items():
                action = policy.ACTIONS[row]
                got = policy.LEVEL_NAMES[action.level_for(name)]
                assert got == level, (name, row)

    def test_flags_match_section_3(self):
        assert {n for n, a in policy.ACTIONS.items() if a.home_only} == HOME_ONLY
        assert {n for n, a in policy.ACTIONS.items()
                if a.admin_from_away} == ADMIN_FROM_AWAY
        # access_request: asking the panel is not acting (design 2.5)
        assert {n for n, a in policy.ACTIONS.items()
                if a.read or a.viewer_allowed} == VIEWER_ROWS | {
            "read", "access_request"}

    def test_the_fixed_rows(self):
        # ACC-24, plus emergency stop's "never above this"
        fixed = {n for n, a in policy.ACTIONS.items() if a.fixed}
        assert fixed == {"emergency_stop", "protection", "owner", "dev_mode",
                         "setup", "access_api", "access_request",
                         "panel_only"}

    def test_each_sample_is_classified_as_its_row(self):
        for row, (endpoint, rtype, args) in SAMPLES.items():
            names = {a.name for a in policy.classify(endpoint, rtype, args)}
            assert names == {row}, (row, names)


class TestStandardForEveryLevelAndRole:
    """The acceptance matrix: an organisation's printer at Standard, every
    row, every level, both roles, through APIDefinition.request."""

    @pytest.mark.parametrize("entry", ["open", "protected"])
    @pytest.mark.parametrize("role", ["operator", "viewer"])
    @pytest.mark.parametrize("level", LEVELS)
    def test_matrix(self, level: str, role: str, entry: str):
        policy.set_state(state(entry=entry, preset="standard"))
        for row, needed in STANDARD.items():
            message = refused(row, SENTINEL, gateway(level, role))
            may = RANK[level] >= RANK[needed]
            if role == "viewer":
                may = may and row in VIEWER_ROWS
            if may:
                assert message is None, (level, role, row, message)
            else:
                assert message is not None, (level, role, row)
                assert message.startswith(f"access-denied:{row}:"), message

    def test_a_viewer_is_refused_every_write(self):
        policy.set_state(state(preset="standard"))
        for row in STANDARD:
            message = refused(row, SENTINEL, gateway("admin", "viewer"))
            if row in VIEWER_ROWS:
                assert message is None, row
            else:
                assert message is not None and "Viewer" in message, row

    def test_an_estop_line_in_a_script_is_allowed_to_a_viewer(self):
        policy.set_state(state(preset="standard"))
        api = _api("gcode/script")
        asyncio.run(api.request({"script": "M112"}, RequestType.POST, HTTP,
                                SENTINEL, gateway("signed_out_guest", "viewer")))

    def test_a_script_is_judged_line_by_line(self):
        policy.set_state(state(preset="standard"))
        api = _api("gcode/script")
        # a member may move, not use the console: the console line refuses
        with pytest.raises(ServerError) as err:
            asyncio.run(api.request(
                {"script": "G28\nSET_KINEMATIC_POSITION Z=0\nG1 Z5"},
                RequestType.POST, HTTP, SENTINEL, gateway("member", "operator"),
            ))
        assert str(err.value).startswith("access-denied:console:")


class TestTheFloorAndThePanel:
    @pytest.mark.parametrize("endpoint,verb", [
        ("/access/login", RequestType.POST),
        ("/access/info", RequestType.GET),
        ("/access/refresh_jwt", RequestType.POST),
        ("/server/connection/identify", RequestType.POST),
    ])
    def test_home_callers_can_bootstrap_authentication_under_protected(
        self, endpoint, verb
    ):
        policy.set_state(state(entry="protected", preset="strict",
                               overrides={"read": policy.ADMIN}))
        for addr in (LAN, HOTSPOT):
            assert asyncio.run(_api(endpoint).request(
                {}, verb, HTTP, addr, None))["reached"] == endpoint

    @pytest.mark.parametrize("endpoint,verb", [
        ("/access/login", RequestType.POST),
        ("/access/info", RequestType.GET),
        ("/access/refresh_jwt", RequestType.POST),
        ("/server/connection/identify", RequestType.POST),
    ])
    def test_bootstrap_does_not_admit_remote_or_unknown_addresses(
        self, endpoint, verb
    ):
        policy.set_state(state(entry="protected", preset="strict"))
        for addr in (SENTINEL, None, ipaddress.ip_address("203.0.113.10")):
            with pytest.raises(ServerError):
                asyncio.run(_api(endpoint).request({}, verb, HTTP, addr, None))

    @pytest.mark.parametrize("endpoint,verb", [
        ("/access/login/other", RequestType.POST),
        ("/access/info", RequestType.POST),
        ("/access/login", RequestType.GET),
        ("/server/info", RequestType.GET),
    ])
    def test_bootstrap_exception_keeps_other_reads_and_methods_gated(
        self, endpoint, verb
    ):
        policy.set_state(state(entry="protected", preset="strict"))
        with pytest.raises(ServerError):
            asyncio.run(_api(endpoint).request({}, verb, HTTP, LAN, None))

    def test_the_floor_still_refuses_an_admin(self):
        policy.set_state(state(preset="relaxed"))
        api = _api("/server/aux/bms/ship")
        with pytest.raises(ServerError) as err:
            asyncio.run(api.request({}, RequestType.POST, HTTP, SENTINEL,
                                    gateway("admin", "operator")))
        assert err.value.status_code == 403
        # The floor's own refusal, not the table's
        assert "not available over the network" in str(err.value)

    @pytest.mark.parametrize("owner", policy.OWNERS)
    @pytest.mark.parametrize("entry", ["open", "protected"])
    def test_the_panel_is_allowed_everything_outside_the_floor(
        self, owner: str, entry: str
    ):
        policy.set_state(state(entry=entry, owner=owner, preset="strict",
                               overrides={"read": policy.ADMIN}))
        for row in STANDARD:
            assert send(row, LOOPBACK, TRUSTED_USER)["reached"]
            assert send(row, None, None, INTERNAL)["reached"]

    def test_the_floor_still_holds_for_the_panel_too(self):
        # The floor admits the panel; the table must not refuse it either
        policy.set_state(state())
        api = _api("/server/aux/bms/ship")
        assert asyncio.run(api.request({}, RequestType.POST, HTTP, LOOPBACK,
                                       TRUSTED_USER))["reached"]


class TestPrincipals:
    def test_anyone_at_home_under_open_is_a_signed_out_guest_operator(self):
        p = policy.resolve_principal(HTTP, LAN, TRUSTED_USER, "open", HOME)
        assert p is not None
        assert (p.kind, p.level, p.role, p.home, p.identified) == (
            "home", policy.SIGNED_OUT_GUEST, "operator", True, False)

    def test_anyone_at_home_under_protected_is_not_admitted(self):
        policy.set_state(state(entry="protected", preset="relaxed"))
        message = refused("read", LAN, TRUSTED_USER)
        assert message is not None and "Protected" in message

    def test_the_password_is_a_signed_out_guest_at_home(self):
        p = policy.resolve_principal(HTTP, LAN, PASSWORD_USER, "protected", HOME)
        assert p is not None
        assert (p.kind, p.level, p.role, p.identified) == (
            "password", policy.SIGNED_OUT_GUEST, "operator", True)
        policy.set_state(state(entry="protected", owner="account"))
        assert refused("read", LAN, PASSWORD_USER) is None

    def test_the_password_does_not_work_from_away(self):
        # ACC-16: the same login through the gateway is not admitted
        assert policy.resolve_principal(
            HTTP, SENTINEL, PASSWORD_USER, "open", HOME) is None

    def test_the_gateway_address_without_its_token_is_nobody(self):
        assert policy.resolve_principal(
            HTTP, SENTINEL, TRUSTED_USER, "open", HOME) is None
        assert policy.resolve_principal(HTTP, SENTINEL, None, "open", HOME) is None

    def test_no_address_is_nobody(self):
        assert policy.resolve_principal(None, None, TRUSTED_USER, "open", HOME) is None

    def test_a_token_naming_no_principal_is_the_least_there_is(self):
        # KAN-877: it used to be admin with Operator
        p = policy.resolve_principal(HTTP, SENTINEL, LEGACY_GATEWAY_USER, "open", HOME)
        assert p is not None
        assert (p.kind, p.level, p.role, p.home, p.identified) == (
            "gateway", policy.SIGNED_OUT_GUEST, "viewer", False, False)

    def test_a_half_named_principal_is_not_admin_either(self):
        # Level without role (or the reverse) never reaches the parser, but
        # the resolver must not read it as admin: the lowest level, or a
        # Viewer's role, comes of whatever is missing.
        for level, role in ((None, "operator"), ("admin", None)):
            user = GatewayUser(
                "muon-link:0123456789abcdef", "", source="muon_gateway",
                principal="device:abcd", access_level=level, access_role=role)
            p = policy.resolve_principal(HTTP, SENTINEL, user, "open", HOME)
            assert p is not None
            assert (p.level, p.role) in (
                (policy.SIGNED_OUT_GUEST, "operator"), (policy.ADMIN, "viewer"))

    def test_a_principal_less_token_may_not_touch_any_write_row(self):
        # The fix, per row and per preset: only reads and (a Viewer's)
        # emergency stop get through, nothing that changes the printer.
        for preset in ("relaxed", "standard", "strict"):
            policy.set_state(state(entry="open", preset=preset,
                                   owner="account"))
            for row in SAMPLES:
                message = refused(row, SENTINEL, LEGACY_GATEWAY_USER)
                if row in ("read", "emergency_stop") and not (
                    preset == "strict" and row == "read"
                ):
                    continue
                assert message is not None, (preset, row)

    def test_a_principal_less_token_cannot_reach_admin_rows_with_an_open_entry(self):
        policy.set_state(state(entry="open", preset="relaxed", owner="none"))
        for row in ("console", "protection", "updates", "hotspot", "wifi",
                    "rename", "files_others", "print", "motion"):
            assert refused(row, SENTINEL, LEGACY_GATEWAY_USER) is not None, row

    def test_control_an_explicit_admin_principal_still_reaches_every_row(self):
        # Negative control for the refusals above: the same requests are
        # reached by a token that names an admin Operator at home, so the
        # refusals come from the missing principal, not a blanket deny.
        policy.set_state(state(entry="protected", preset="standard",
                               owner="account"))
        for row in SAMPLES:
            assert refused(row, SENTINEL, gateway("admin", "operator")) is None, row

    def test_the_panel_and_in_process_callers_do_not_need_a_principal(self):
        policy.set_state(state(entry="protected", preset="strict",
                               owner="account"))
        for row in SAMPLES:
            assert refused(row, LOOPBACK, None) is None, row
        assert policy.resolve_principal(
            INTERNAL, None, None, "protected", HOME
        ) is policy.INTERNAL_PRINCIPAL

    def test_a_token_carries_level_role_and_home(self):
        p = policy.resolve_principal(
            HTTP, SENTINEL, gateway("member", "viewer", home=False), "open")
        assert p is not None
        assert (p.name, p.level, p.role, p.home) == (
            "device:abcd", policy.MEMBER, "viewer", False)

    @pytest.mark.parametrize("level", sorted(policy.PRINCIPAL_LEVELS))
    @pytest.mark.parametrize("role", list(policy.ROLES))
    @pytest.mark.parametrize("home", [True, False])
    def test_a_token_naming_a_principal_resolves_exactly_as_before(
        self, level, role, home
    ):
        # KAN-877 regression guard: every explicit (level, role, home) token
        # is untouched by the least-privilege change. It is identified, and
        # carries exactly what it named.
        p = policy.resolve_principal(
            HTTP, SENTINEL, gateway(level, role, home=home), "open")
        assert p is not None
        assert (p.kind, p.name, p.level, p.role, p.home, p.identified) == (
            "gateway", "device:abcd", policy.PRINCIPAL_LEVELS[level], role,
            home, True)

    def test_only_an_identified_gateway_principal_may_tag_uploads(self):
        from moonraker import muon_access_files as files
        named = policy.resolve_principal(
            HTTP, SENTINEL, gateway("admin", "operator"), "open")
        nameless = policy.resolve_principal(
            HTTP, SENTINEL, LEGACY_GATEWAY_USER, "open")
        assert named is not None and nameless is not None
        assert files.can_tag(named) is True
        assert files.can_tag(nameless) is False

    def test_the_password_login_name_agrees_with_moonraker_32(self):
        panel_login = getattr(muon_floor, "PANEL_LOGIN_USER", None)
        if panel_login is None:
            pytest.skip("Moonraker#32 (the password) is not merged here")
        assert policy.PASSWORD_LOGIN_USER == panel_login


class TestTheHomeNetwork:
    """ACC-4 and ACC-16, by muon-link#42's rule (Codex P1 on #35)."""

    def test_the_rule(self):
        subnets = set(HOME.describe())
        assert subnets == {"10.42.0.0/24", "192.168.1.0/24",
                           "2001:db8:1:2::/64", "fe80::/64"}

    def test_the_hotspot_is_home_before_anything_is_read(self):
        assert policy.HomeNetwork().describe() == ["10.42.0.0/24"]
        assert policy.HomeNetwork().contains(HOTSPOT)
        assert not policy.HomeNetwork().contains(LAN)

    def test_a_short_ipv4_prefix_is_not_the_home_network(self):
        home = policy.HomeNetwork.from_interface_addresses(
            [("10.1.2.3", 7), ("172.16.0.5", 8)])
        assert home.describe() == ["10.42.0.0/24", "172.0.0.0/8"]

    def test_an_ipv4_mapped_address_is_compared_as_ipv4(self):
        assert HOME.contains(ipaddress.ip_address("::ffff:192.168.1.77"))
        assert not HOME.contains(ipaddress.ip_address("::ffff:203.0.113.9"))

    def test_ipv6_is_the_slash_64(self):
        assert HOME.contains(ipaddress.ip_address("2001:db8:1:2:abcd::1"))
        assert not HOME.contains(ipaddress.ip_address("2001:db8:1:3::1"))

    def test_the_password_from_a_public_address_is_refused(self):
        assert policy.resolve_principal(
            HTTP, PUBLIC, PASSWORD_USER, "protected", HOME) is None
        policy.set_state(state(entry="protected", owner="account"))
        message = refused("read", PUBLIC, PASSWORD_USER)
        assert message is not None and message.startswith(
            "access-denied:read:")
        assert refused("read", LAN, PASSWORD_USER) is None

    def test_anyone_at_home_must_be_at_home(self):
        policy.set_state(state(entry="open", owner="none"))
        assert refused("print", PUBLIC, TRUSTED_USER) is not None
        assert refused("print", LAN, TRUSTED_USER) is None
        assert refused("print", HOTSPOT, TRUSTED_USER) is None
        assert refused("print", ipaddress.ip_address("2001:db8:1:2::99"),
                       TRUSTED_USER) is None

    def test_before_the_interfaces_are_read_only_the_hotspot_is_home(self):
        policy.set_state(state(entry="open", owner="none",
                               home=policy.HomeNetwork()))
        assert refused("print", LAN, TRUSTED_USER) is not None
        assert refused("print", HOTSPOT, TRUSTED_USER) is None


class TestOwnerReadings:
    def test_one_owner_reads_member_as_owner(self):
        s = state(owner="account", entry="protected")
        assert policy.effective_preset(s) == "standard"
        assert policy.effective_table(s)["motion"] == "admin"
        assert policy.effective_table(s)["wifi"] == "admin"

    def test_one_owner_uses_relaxed_while_open(self):
        s = state(owner="account", entry="open")
        assert policy.effective_preset(s) == "relaxed"
        policy.set_state(s)
        # Jack's single-owner Open case: a guest at home may print, Wi-Fi
        assert refused("print", LAN, TRUSTED_USER) is None
        assert refused("wifi", LAN, TRUSTED_USER) is None
        assert refused("hotspot", LAN, TRUSTED_USER) is not None
        assert refused("updates", LAN, TRUSTED_USER) is not None
        assert refused("protection", LAN, TRUSTED_USER) is not None

    @pytest.mark.parametrize("owner", ["none"])
    def test_no_owner_open_is_todays_printer(self, owner: str):
        policy.set_state(state(owner=owner, entry="open", preset="strict"))
        for row in STANDARD:
            message = refused(row, LAN, TRUSTED_USER)
            if row == "protection":
                assert message is not None and "panel" in message
            else:
                assert message is None, (row, message)

    @pytest.mark.parametrize("owner", ["none"])
    def test_no_owner_protected_needs_an_approved_device(self, owner: str):
        policy.set_state(state(owner=owner, entry="protected"))
        # the password: signed-out guest rows only
        assert refused("read", LAN, PASSWORD_USER) is None
        assert refused("emergency_stop", LAN, PASSWORD_USER) is None
        assert refused("print", LAN, PASSWORD_USER) is not None
        # a gateway principal below admin is not an approved device: it
        # keeps the signed-out guest rows and nothing above them
        guest = gateway("signed_in_guest", "operator")
        assert refused("read", SENTINEL, guest) is None
        message = refused("print", SENTINEL, guest)
        assert message is not None and "needs admin" in message
        # an approved device acts at the admin level...
        for row in STANDARD:
            message = refused(row, SENTINEL, gateway("admin", "operator"))
            if row == "protection":
                # ...except Protection, which is the panel's
                assert message is not None and "panel" in message
            else:
                assert message is None, (row, message)


class TestTheUnknownOwnerWindow:
    """Before the link answers, the printer must not be more open than its
    real owner state, whichever that turns out to be (supervisor, #35)."""

    PRINCIPALS = (
        [policy.Principal("home", "h", 1, "operator", True, False),
         policy.Principal("password", "p", 1, "operator", True, True)]
        + [policy.Principal("gateway", "g", level, role, home, True)
           for level in (1, 2, 3, 4) for role in ("operator", "viewer")
           for home in (True, False)]
    )

    @pytest.mark.parametrize("entry", ["open", "protected"])
    @pytest.mark.parametrize("preset", [None, "relaxed", "standard", "strict"])
    @pytest.mark.parametrize("overrides", [{}, {"print": 4, "console": 1}])
    def test_never_more_open_than_any_real_owner(self, entry, preset,
                                                 overrides):
        unknown = state(entry=entry, preset=preset, overrides=overrides,
                        owner="unknown")
        for principal in self.PRINCIPALS:
            for action in policy.ACTIONS.values():
                if not policy.decide_action(action, principal, unknown).allowed:
                    continue
                for owner in ("none", "account"):
                    real = state(entry=entry, preset=preset,
                                 overrides=overrides, owner=owner)
                    assert policy.decide_action(action, principal,
                                                real).allowed, (
                        principal, action.name, owner)

    def test_open_keeps_the_guest_rows_and_puts_admin_rows_at_the_panel(self):
        policy.set_state(state(entry="open", owner="unknown"))
        for row in ("read", "emergency_stop", "print", "files", "motion",
                    "wifi"):
            assert refused(row, LAN, TRUSTED_USER) is None, row
        # KAN-3603: Relaxed lets anyone at home rename (it needed a signed-in
        # guest before Jack's 17 Nov rule for an Open printer)
        assert refused("rename", LAN, TRUSTED_USER) is None
        trusted = gateway("admin", "operator")
        for row in ("protection", "hotspot", "updates", "console", "config",
                    "files_others"):
            message = refused(row, SENTINEL, trusted)
            assert message is not None and "panel" in message, row

    def test_protected_is_reads_and_the_panel(self):
        policy.set_state(state(entry="protected", owner="unknown"))
        assert refused("read", LAN, PASSWORD_USER) is None
        assert refused("print", LAN, PASSWORD_USER) is not None
        message = refused("print", SENTINEL, gateway("admin", "operator"))
        assert message is not None and "panel" in message

    def test_the_component_stays_closed_until_the_link_answers(self):
        class _Silent:
            phase = "linked"
            answers = False

            async def status(self) -> Dict[str, Any]:
                if not self.answers:
                    raise ConnectionError("muon-link is not up yet")
                return {"phase": self.phase}

        server = _Server()
        _db(server, "muon_protection").values["level"] = 0
        link = _Silent()
        server.components["muon_link"] = link
        protection = MuonProtection(_Config(server))
        server.components["muon_protection"] = protection
        access = MuonAccess(_Config(server))
        _fake_interfaces(access)

        async def start() -> None:
            await protection.component_init()
            await access.component_init()
            await access.close()
            policy.set_state(access.access_state())
            policy.set_files(access.guard)

        asyncio.run(start())
        assert access.owner == "unknown"
        trusted = gateway("admin", "operator")
        assert "panel" in (refused("hotspot", SENTINEL, trusted) or "")
        link.answers = True
        asyncio.run(access.refresh_owner())
        assert access.owner == "account"
        assert refused("hotspot", SENTINEL, trusted) is None
        # a later poll that fails keeps the owner last known
        link.answers = False
        asyncio.run(access.refresh_owner())
        assert access.owner == "account"


class TestHomeOnly:
    def test_a_home_only_row_is_refused_from_away(self):
        policy.set_state(state(preset="relaxed"))
        message = refused("wifi", SENTINEL,
                          gateway("member", "operator", home=False))
        assert message is not None and "home network" in message
        assert refused("wifi", SENTINEL,
                       gateway("member", "operator", home=True)) is None

    def test_a_trusted_device_may_change_wifi_hotspot_updates_from_away(self):
        policy.set_state(state(preset="standard"))
        admin_away = gateway("admin", "operator", home=False)
        for row in ("wifi", "hotspot", "updates"):
            assert refused(row, SENTINEL, admin_away) is None, row
        # printer.cfg stays home only (parity table)
        assert refused("config", SENTINEL, admin_away) is not None


class TestTheHeatRow:
    """KAN-878: heat is its own row, at motion's levels, so that a caller can
    later be capped on heating apart from moving."""

    def test_heater_targets_are_heat_and_moves_are_motion(self):
        for script in ("M104 S200", "M109 S200", "M140 S60", "M190 S60",
                       "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=200",
                       "TEMPERATURE_WAIT SENSOR=extruder MINIMUM=190"):
            assert [a.name for a in policy.gcode_actions(script)] == [
                "heat"], script
        for script in ("G28", "G1 X10", "M106 S255", "TURN_OFF_HEATERS"):
            assert [a.name for a in policy.gcode_actions(script)] == [
                "motion"], script

    def test_a_script_that_moves_and_heats_needs_both_rows(self):
        names = [a.name for a in policy.gcode_actions("G28\nM104 S200")]
        assert names == ["motion", "heat"]

    def test_heat_needs_what_motion_needs_on_every_printer(self):
        # The split changes nothing by itself: same level, every preset,
        # owner and entry.
        for owner in policy.OWNERS:
            for entry in policy.ENTRIES:
                for preset in (None,) + policy.PRESETS:
                    s = state(owner=owner, entry=entry, preset=preset)
                    assert policy.required_level(
                        policy.ACTIONS["heat"], s
                    ) == policy.required_level(
                        policy.ACTIONS["motion"], s
                    ), (owner, entry, preset)

    def test_a_motion_override_made_before_the_split_still_covers_heat(self):
        s = state(owner=policy.OWNER_ORGANISATION,
                  overrides={"motion": policy.ADMIN})
        assert policy.effective_table(s)["heat"] == "admin"

    def test_heat_can_be_set_apart_from_motion(self):
        s = state(owner=policy.OWNER_ORGANISATION,
                  overrides=policy.parse_overrides(
                      {"motion": "signed_out_guest", "heat": "admin"}))
        table = policy.effective_table(s)
        assert (table["motion"], table["heat"]) == ("signed_out_guest", "admin")

    def test_a_heat_override_leaves_motion_alone(self):
        s = state(owner=policy.OWNER_ORGANISATION,
                  overrides={"heat": policy.ADMIN})
        assert policy.effective_table(s)["motion"] == "member"

    def test_heat_capped_apart_from_motion_refuses_only_heat(self):
        policy.set_state(state(
            owner=policy.OWNER_ORGANISATION,
            overrides={"motion": policy.MEMBER, "heat": policy.ADMIN}))
        member = gateway("member", "operator")
        assert refused("motion", SENTINEL, member) is None
        assert refused("heat", SENTINEL, member) is not None


class TestClassification:
    def test_unrecognised_writes_fail_closed_to_admin(self):
        actions = policy.classify("/server/something/new", RequestType.POST, {})
        assert [a.name for a in actions] == ["system"]
        actions = policy.classify("some/klippy_thing", RequestType.POST, {})
        assert [a.name for a in actions] == ["console"]

    def test_an_unknown_macro_is_the_console(self):
        assert [a.name for a in policy.gcode_actions("MY_MACRO")] == ["console"]
        assert [a.name for a in policy.gcode_actions("LOAD_FILAMENT")] == [
            "filament"]

    def test_gcode_parsing(self):
        assert policy.gcode_commands(
            "N10 G1X10 ; move\n\nset_fan_speed FAN=a\n; c\nM112") == [
            "G1", "SET_FAN_SPEED", "M112"]

    def test_the_aux_proxy_is_classified_by_its_path(self):
        names = lambda path, method: [a.name for a in policy.classify(  # noqa
            "/server/aux/proxy", RequestType.POST,
            {"path": path, "method": method})]
        assert names("/wifi/ap/up", "POST") == ["hotspot"]
        assert names("/wifi/scan", "GET") == ["read"]
        assert names("/update/../wifi/ap/up", "POST") == ["hotspot"]
        assert names("/brand/new", "POST") == ["system"]

    def test_an_upload_that_prints_is_a_print_too(self):
        names = [a.name for a in policy.classify(
            "/server/files/upload", RequestType.POST,
            {"root": "gcodes", "print": "true"})]
        assert names == ["files", "print"]
        names = [a.name for a in policy.classify(
            "/server/files/upload", RequestType.POST, {"root": "config"})]
        assert names == ["config"]

    @pytest.mark.parametrize("path", [
        "diagnostics/muon-diag-x.tar.gz", "/diagnostics/muon-diag-x.tar.gz",
        "//diagnostics/muon-diag-x.tar.gz", "Diagnostics/muon-diag-x.tar.gz",
    ])
    def test_a_diagnostics_download_is_system(self, path: str):
        """KAN-378: a bundle holds this boot's journal."""
        names = [a.name for a in policy.classify(
            "/server/files/download", RequestType.GET, {"path": path})]
        assert names == ["system"]

    def test_other_downloads_and_the_listing_stay_reads(self):
        for args in ({"path": "gcodes/a.gcode"}, {"path": "logs/klippy.log"}):
            names = [a.name for a in policy.classify(
                "/server/files/download", RequestType.GET, args)]
            assert names == ["read"], args
        names = [a.name for a in policy.classify(
            "/server/files/list", RequestType.GET, {"root": "diagnostics"})]
        assert names == ["read"]

    @pytest.mark.parametrize("user,allowed", [
        (gateway("admin", "operator", home=False), True),
        (gateway("admin", "viewer"), False),
        (gateway("member", "operator"), False),
    ])
    def test_who_may_download_a_bundle(self, user: Any, allowed: bool):
        """The owner from away (Iroh) may; a Viewer or a member may not."""
        policy.set_state(state(entry="open", owner="account", preset="standard"))
        args = {"path": "diagnostics/muon-diag-x.tar.gz"}
        try:
            policy.check_access("/server/files/download", RequestType.GET,
                                args, None, SENTINEL, user)
        except ServerError as err:
            assert err.status_code == 403
            assert not allowed, str(err)
        else:
            assert allowed

    def test_delegated_rows_are_left_to_their_own_checks(self):
        policy.set_state(state(entry="open", owner="account", preset="strict"))
        api = _api("/server/muon/setup/name")
        assert asyncio.run(api.request({}, RequestType.POST, HTTP, LAN,
                                       TRUSTED_USER))["reached"]
        # but a Viewer still may not write them
        with pytest.raises(ServerError):
            asyncio.run(api.request({}, RequestType.POST, HTTP, SENTINEL,
                                    gateway("admin", "viewer")))

    def test_without_the_component_nothing_is_refused(self):
        policy.set_state(None)
        assert refused("protection", SENTINEL, gateway("signed_out_guest",
                                                       "viewer")) is None


class TestTheFileHandlers:
    """Uploads and the file DELETE do not pass APIDefinition.request."""

    class _Request:
        def __init__(self, ip: str) -> None:
            self.remote_ip = ip

    def test_the_helper_refuses_with_a_403(self):
        import tornado.web
        policy.set_state(state(owner="account", entry="protected"))
        with pytest.raises(tornado.web.HTTPError) as err:
            application._check_file_access(
                self._Request("192.168.1.50"), PASSWORD_USER,
                "/server/files/upload", RequestType.POST, {"root": "gcodes"})
        assert err.value.status_code == 403
        assert "access-denied:files:" in str(err.value.reason)
        application._check_file_access(
            self._Request("127.0.0.1"), TRUSTED_USER,
            "/server/files/upload", RequestType.POST, {"root": "config"})

    def test_the_handlers_call_it(self):
        delete = inspect.getsource(application.FileRequestHandler.delete)
        prepare = inspect.getsource(application.FileUploadHandler.prepare)
        post = inspect.getsource(application.FileUploadHandler.post)
        assert "_check_file_access" in delete
        assert "_check_file_access" in prepare
        assert "_check_file_access" in post


class TestTheGatewayRequest:
    def test_a_full_principal(self):
        fields = parse_principal(
            b'{"client":"ab","principal":"acct:sam","level":"member",'
            b'"role":"viewer","home":true}')
        assert fields == {"access_level": "member", "access_role": "viewer",
                          "access_home": True, "principal": "acct:sam"}

    def test_none_is_the_gateway_as_it_was(self):
        assert parse_principal(b'{"client":"ab"}') == {}

    @pytest.mark.parametrize("body", [
        b'{"client":"ab","level":"member"}',
        b'{"client":"ab","role":"operator"}',
        b'{"client":"ab","principal":"x"}',
        b'{"client":"ab","level":"owner","role":"operator"}',
        b'{"client":"ab","level":"panel","role":"operator"}',
        b'{"client":"ab","level":"member","role":"admin"}',
        b'{"client":"ab","level":"member","role":"viewer","home":"yes"}',
        b'{"client":"ab","level":"member","role":"viewer","principal":"a b"}',
    ])
    def test_a_partial_or_wrong_principal_is_refused(self, body: bytes):
        with pytest.raises(ValueError):
            parse_principal(body)

    def test_the_longest_valid_request_fits(self):
        # Codex P2 on #35: a 128-character principal did not fit in 256
        line = json.dumps({
            "client": "a" * 64, "principal": "p" * 128,
            "level": "signed_out_guest", "role": "operator", "home": False,
        }).encode()
        assert len(line) > 256
        assert muon_gateway.parse_request(line) == "a" * 64
        assert parse_principal(line)["principal"] == "p" * 128

    def test_the_request_limit_is_a_limit(self):
        def padded(size: int) -> bytes:
            base = b'{"client":"ab","pad":""}'
            line = base.replace(b'""', b'"' + b"x" * (size - len(base)) + b'"')
            assert len(line) == size
            return line
        assert muon_gateway.parse_request(padded(muon_gateway.MAX_REQUEST)) == "ab"
        with pytest.raises(ValueError):
            muon_gateway.parse_request(padded(muon_gateway.MAX_REQUEST + 1))

    def test_the_user_is_still_a_gateway_user(self):
        user = gateway("member", "operator")
        assert isinstance(user, UserInfo)
        assert user.source == muon_floor.GATEWAY_USER_SOURCE
        assert muon_gateway.SENTINEL == muon_floor.GATEWAY_SENTINEL


# ---------------------------------------------------------------------------
# The component: storage, migration, the dual write
# ---------------------------------------------------------------------------


class _Namespace:
    def __init__(self) -> None:
        self.values: Dict[str, Any] = {}
        self.fail_get = False
        self.fail_insert = False

    async def get(self, key: str, default: Any = None) -> Any:
        if self.fail_get:
            raise RuntimeError("database unreadable")
        return self.values.get(key, default)

    async def insert(self, key: str, value: Any) -> None:
        if self.fail_insert:
            raise RuntimeError("database read-only")
        self.values[key] = value


class _Database:
    def __init__(self) -> None:
        self.namespaces: Dict[str, _Namespace] = {}

    async def get_batch(self, namespace, keys):
        ns = self.namespaces.setdefault(namespace, _Namespace())
        if ns.fail_get:
            raise RuntimeError("database unreadable")
        return {key: ns.values[key] for key in keys if key in ns.values}

    async def delete_batch(self, namespace, keys):
        ns = self.namespaces.setdefault(namespace, _Namespace())
        for key in keys:
            ns.values.pop(key, None)

    def register_local_namespace(
        self, namespace: str, forbidden: bool = False, parse_keys: bool = False
    ) -> _Namespace:
        assert forbidden, namespace
        return self.namespaces.setdefault(namespace, _Namespace())


class _Link:
    def __init__(self, phase: str) -> None:
        self.phase = phase

    async def status(self) -> Dict[str, Any]:
        return {"phase": self.phase}


class _Server:
    error = ServerError

    def __init__(self) -> None:
        self.components: Dict[str, Any] = {"database": _Database()}
        self.events: List[Tuple[str, Tuple[Any, ...]]] = []
        self.event_handlers: Dict[str, List[Any]] = {}

    def lookup_component(self, name: str, default: Any = None) -> Any:
        return self.components.get(name, default)

    def load_component(self, config: Any, name: str, default: Any = None) -> Any:
        return self.components.get(name, default)

    def register_endpoint(self, *args: Any) -> None:
        pass

    def register_notification(self, *args: Any) -> None:
        pass

    def register_event_handler(self, event: str, callback: Any) -> None:
        self.event_handlers.setdefault(event, []).append(callback)

    def send_event(self, event: str, *args: Any) -> None:
        self.events.append((event, args))


class _Config:
    error = ValueError

    def __init__(self, server: _Server, dual_write: bool = True) -> None:
        self.server = server
        self.dual_write = dual_write

    def get_server(self) -> _Server:
        return self.server

    def getboolean(self, name: str, default: bool) -> bool:
        assert name == "dual_write_protection_level"
        return self.dual_write


def _db(server: _Server, name: str) -> _Namespace:
    return server.components["database"].register_local_namespace(
        name, forbidden=True)


def _printer(
    old_level: Any = None, record: Any = None, link: Optional[str] = None
) -> Tuple[MuonAccess, MuonProtection, _Server]:
    server = _Server()
    if old_level is not None:
        _db(server, "muon_protection").values["level"] = old_level
    if record is not None:
        _db(server, "muon_access").values["record"] = record
    if link is not None:
        server.components["muon_link"] = _Link(link)
    protection = MuonProtection(_Config(server))
    server.components["muon_protection"] = protection
    access = MuonAccess(_Config(server))
    server.components["muon_access"] = access
    _fake_interfaces(access)

    async def start() -> None:
        await protection.component_init()
        await access.component_init()
        await access.close()   # stop the owner poll; state stays published
        policy.set_state(access.access_state())
        policy.set_files(access.guard)

    asyncio.run(start())
    return access, protection, server


def _fake_interfaces(access: MuonAccess, ip_json: Any = None,
                     fail: bool = False) -> None:
    async def read_interfaces() -> Any:
        if fail:
            raise RuntimeError("ip is not there")
        return IP_JSON if ip_json is None else ip_json
    access.read_interfaces = read_interfaces  # type: ignore[assignment]


def _post(component: Any, ip_addr: Any, args: Dict[str, Any],
          user: Any = TRUSTED_USER) -> Dict[str, Any]:
    request = WebRequest("/x", args, RequestType.POST, HTTP, ip_addr, user)
    return asyncio.run(component._handle(request))


class TestMigrationAndRollback:
    def test_a_protected_printer_migrates_to_protected(self):
        access, _p, server = _printer(old_level=1)
        assert access.record["entry"] == "protected"
        assert _db(server, "muon_access").values["record"]["entry"] == "protected"

    def test_an_open_or_new_printer_migrates_to_open(self):
        for old in (0, None):
            access, _p, _s = _printer(old_level=old)
            assert access.record["entry"] == "open"

    def test_a_garbled_old_level_migrates_to_protected(self):
        access, _p, _s = _printer(old_level="1")
        assert access.record["entry"] == "protected"

    def test_the_old_key_wins_after_a_rollback_changed_it(self):
        # This release wrote Protected (1); the release before it, booted by a
        # rollback, was set to Open at its panel; then this one came back.
        record = {"version": 1, "entry": "protected", "preset": None,
                  "overrides": {}, "written_level": 1}
        access, _p, _s = _printer(old_level=0, record=record)
        assert access.record["entry"] == "open"

    def test_an_unreadable_record_enforces_protected(self):
        server = _Server()
        _db(server, "muon_access").fail_get = True
        protection = MuonProtection(_Config(server))
        server.components["muon_protection"] = protection
        access = MuonAccess(_Config(server))
        asyncio.run(access.component_init())
        assert policy.state() is not None
        assert policy.state().entry == "protected"

    def test_dual_write_needs_muon_protection(self):
        server = _Server()
        with pytest.raises(ValueError):
            MuonAccess(_Config(server))


class TestTheDualWrite:
    def test_protected_writes_level_1_and_open_writes_level_0(self):
        access, protection, server = _printer(old_level=0, link="linked")
        old = _db(server, "muon_protection")
        policy.set_state(access.access_state())
        policy.set_files(access.guard)
        _post(access, LOOPBACK, {"entry": "protected"})
        assert old.values["level"] == 1
        assert muon_floor.protection_level() == muon_floor.LEVEL_PROTECTED
        assert access.record["written_level"] == 1
        _post(access, LOOPBACK, {"entry": "open"})
        assert old.values["level"] == 0
        assert muon_floor.protection_level() == muon_floor.LEVEL_OPEN

    def test_a_failed_old_write_refuses_the_change_and_keeps_both(self):
        access, protection, server = _printer(old_level=1)
        _db(server, "muon_protection").fail_insert = True
        with pytest.raises(ServerError) as err:
            _post(access, LOOPBACK, {"entry": "open"})
        assert err.value.status_code == 500
        assert access.record["entry"] == "protected"
        assert _db(server, "muon_access").values["record"]["entry"] == "protected"
        assert policy.state().entry == "protected"
        assert muon_floor.protection_level() == muon_floor.LEVEL_PROTECTED

    def test_a_failed_new_write_changes_nothing(self):
        access, protection, server = _printer(old_level=1)
        _db(server, "muon_access").fail_insert = True
        with pytest.raises(RuntimeError):
            _post(access, LOOPBACK, {"entry": "open"})
        assert _db(server, "muon_protection").values["level"] == 1
        assert policy.state().entry == "protected"

    def test_the_panels_protection_post_moves_the_entry_too(self):
        access, protection, server = _printer(old_level=0)
        request = WebRequest("/server/muon/protection", {"level": 1},
                             RequestType.POST, HTTP, LOOPBACK, TRUSTED_USER)
        asyncio.run(protection._handle(request))
        assert access.record["entry"] == "protected"
        assert _db(server, "muon_access").values["record"]["written_level"] == 1
        assert _db(server, "muon_protection").values["level"] == 1

    def test_without_dual_write_the_old_key_is_deleted(self):
        server = _Server()
        _db(server, "muon_protection").values["level"] = 0
        protection = MuonProtection(_Config(server))
        server.components["muon_protection"] = protection
        access = MuonAccess(_Config(server, dual_write=False))
        _fake_interfaces(access)
        asyncio.run(protection.component_init())
        asyncio.run(access.component_init())
        asyncio.run(access.close())
        _post(access, LOOPBACK, {"entry": "protected"})
        assert "level" not in _db(server, "muon_protection").values
        # ...but what check_protection enforces follows the entry
        assert muon_floor.protection_level() == muon_floor.LEVEL_PROTECTED

    def test_without_dual_write_protected_to_open_takes_effect(self):
        # Codex P2 on #35: check_protection runs before check_access, so a
        # stale in-memory level would go on refusing after the entry opened.
        record = {"version": 1, "entry": "protected", "preset": None,
                  "overrides": {}, "written_level": 1}
        server = _Server()
        _db(server, "muon_protection").values["level"] = 1
        _db(server, "muon_access").values["record"] = record
        protection = MuonProtection(_Config(server))
        server.components["muon_protection"] = protection
        access = MuonAccess(_Config(server, dual_write=False))
        server.components["muon_access"] = access
        _fake_interfaces(access)
        asyncio.run(protection.component_init())
        asyncio.run(access.component_init())
        asyncio.run(access.close())
        api = _api("/server/aux/wifi/connect")
        with pytest.raises(ServerError):
            asyncio.run(api.request({}, RequestType.POST, HTTP, LAN,
                                    TRUSTED_USER))
        _post(access, LOOPBACK, {"entry": "open"})
        assert muon_floor.protection_level() == muon_floor.LEVEL_OPEN
        assert asyncio.run(api.request({}, RequestType.POST, HTTP, LAN,
                                       TRUSTED_USER))["reached"]
        # The rollback window is closed: the old key is gone.
        assert "level" not in _db(server, "muon_protection").values
        protection2 = MuonProtection(_Config(server))
        server.components["muon_protection"] = protection2
        access2 = MuonAccess(_Config(server, dual_write=False))
        _fake_interfaces(access2)
        asyncio.run(protection2.component_init())
        asyncio.run(access2.component_init())
        asyncio.run(access2.close())
        assert muon_floor.protection_level() == muon_floor.LEVEL_OPEN

    def test_the_home_network_is_read_and_kept_when_a_read_fails(self):
        access, _p, _s = _printer(old_level=0)
        assert access.home == HOME
        _fake_interfaces(access, fail=True)
        asyncio.run(access.refresh_home())
        assert access.home == HOME

    def test_an_unreadable_interface_list_leaves_only_the_hotspot(self):
        server = _Server()
        protection = MuonProtection(_Config(server))
        server.components["muon_protection"] = protection
        access = MuonAccess(_Config(server))
        _fake_interfaces(access, fail=True)
        asyncio.run(protection.component_init())
        asyncio.run(access.component_init())
        asyncio.run(access.close())
        assert access.home == policy.HomeNetwork()


class TestTheSettings:
    def test_the_owner_follows_the_link(self):
        access, _p, _s = _printer(old_level=0, link="linked")
        assert access.owner == "account"
        access, _p, _s = _printer(old_level=0, link="unlinked")
        assert access.owner == "none"
        access, _p, _s = _printer(old_level=0)
        assert access.owner == "none"

    def test_overrides_change_a_row_and_can_be_cleared(self):
        access, _p, _s = _printer(old_level=0, link="linked")
        result = _post(access, LOOPBACK, {"overrides": {"print": "admin"}})
        assert result["overrides"] == {"print": "admin"}
        assert result["table"]["print"] == "admin"
        result = _post(access, LOOPBACK, {"overrides": {"print": None}})
        assert result["overrides"] == {}

    @pytest.mark.parametrize("overrides", [
        {"protection": "member"},
        {"emergency_stop": "admin"},
        {"dev_mode": "admin"},
        {"print": "panel"},
        {"print": "owner"},
        {"nonsense": "admin"},
    ])
    def test_fixed_rows_and_unknown_levels_are_refused(self, overrides):
        access, _p, _s = _printer(old_level=0, link="linked")
        with pytest.raises(ServerError) as err:
            _post(access, LOOPBACK, {"overrides": overrides})
        assert err.value.status_code == 400

    def test_the_preset_can_follow_the_owner_again(self):
        access, _p, _s = _printer(old_level=0, link="linked")
        assert _post(access, LOOPBACK, {"preset": "strict"})[
            "effective_preset"] == "strict"
        assert _post(access, LOOPBACK, {"preset": "auto"})[
            "effective_preset"] == "relaxed"

    def test_a_caller_is_told_what_it_may_do(self):
        access, _p, _s = _printer(old_level=0, link="linked")
        request = WebRequest("/server/muon/access", {}, RequestType.GET, HTTP,
                             LAN, TRUSTED_USER)
        result = asyncio.run(access._handle(request))
        assert result["caller"]["kind"] == "home"
        assert "print" in result["caller_allowed"]
        assert "protection" not in result["caller_allowed"]

    def test_a_lan_caller_cannot_change_the_settings(self):
        access, _p, _s = _printer(old_level=0, link="linked")
        api = _api("/server/muon/access")
        with pytest.raises(ServerError) as err:
            asyncio.run(api.request({"entry": "protected"}, RequestType.POST,
                                    HTTP, LAN, TRUSTED_USER))
        assert str(err.value).startswith("access-denied:protection:")


# ---------------------------------------------------------------------------
# KAN-9580 (D-307): a gateway Operator is never admin
# ---------------------------------------------------------------------------

ADMIN_ROWS = (
    "system", "updates", "console", "protection", "wifi", "hotspot",
    "files_others", "rename", "timezone", "dev_mode_request", "calibration",
    "config",
)


def _claims(level: str = "admin", role: str = "operator",
            muon_role: Any = None, may_edit: bool = False,
            home: bool = True) -> policy.Principal:
    user = GatewayUser(
        "muon-link:0123456789abcdef", "", source="muon_gateway",
        principal="acct:sam", access_level=level, access_role=role,
        access_home=home, may_edit_calibration=may_edit, muon_role=muon_role,
    )
    return policy._gateway_principal(user)


class TestTheOperatorClamp:
    """Owner and Operator both arrive as level admin, role operator. Only the
    owner evidence (muon_role=owner, or the legacy may_edit_calibration)
    keeps admin; any other admin-level Operator is capped at MEMBER."""

    def test_owner_new_form_is_admin(self):
        who = _claims(muon_role="owner", may_edit=True)
        assert who.level == policy.ADMIN

    def test_owner_new_form_without_the_legacy_claim_is_still_admin(self):
        assert _claims(muon_role="owner").level == policy.ADMIN

    def test_skew_old_muon_link_new_moonraker_owner_is_not_clamped(self):
        # legacy owner: level admin, role operator, may_edit_calibration,
        # no muon_role
        assert _claims(may_edit=True).level == policy.ADMIN

    def test_skew_old_muon_link_new_moonraker_operator_is_member(self):
        who = _claims()
        assert who.level == policy.MEMBER and who.role == policy.OPERATOR

    def test_skew_new_muon_link_operator_is_member(self):
        assert _claims(muon_role="operator").level == policy.MEMBER

    def test_skew_new_muon_link_operator_with_the_legacy_claim_is_member(self):
        who = _claims(muon_role="operator", may_edit=True)
        assert who.level == policy.MEMBER and not who.may_edit_calibration

    @pytest.mark.parametrize("muon_role", ["viewer", "support"])
    def test_other_known_roles_are_never_above_member(self, muon_role):
        who = _claims(muon_role=muon_role, may_edit=True)
        assert who.level == policy.MEMBER and not who.may_edit_calibration

    def test_a_muon_viewer_is_a_viewer(self):
        assert _claims(muon_role="viewer").role == policy.VIEWER

    @pytest.mark.parametrize("muon_role", ["root", "", "OWNER", "admin"])
    def test_skew_unknown_muon_role_is_the_least(self, muon_role):
        who = _claims(muon_role=muon_role, may_edit=True)
        assert who.level == policy.SIGNED_OUT_GUEST
        assert who.role == policy.VIEWER and not who.may_edit_calibration

    def test_a_non_string_muon_role_is_the_least(self):
        from moonraker.components.muon_gateway import parse_principal
        for bad in ("1", "null", "true", '["owner"]', '{"a":1}'):
            fields = parse_principal((
                '{"client":"ab","level":"admin","role":"operator",'
                '"may_edit_calibration":true,"muon_role":%s}' % bad).encode())
            user = GatewayUser("muon-link:ab", "", source="muon_gateway",
                               **fields)
            who = policy._gateway_principal(user)
            assert who.level == policy.SIGNED_OUT_GUEST, bad

    def test_the_clamp_never_raises_a_lower_level(self):
        assert _claims(level="signed_in_guest").level == policy.SIGNED_IN_GUEST
        assert _claims(level="member").level == policy.MEMBER

    def test_a_viewer_role_without_muon_role_is_untouched(self):
        who = _claims(role="viewer")
        assert who.level == policy.ADMIN and who.role == policy.VIEWER

    def test_muon_role_is_carried_through_the_gateway_parse(self):
        from moonraker.components.muon_gateway import parse_principal
        fields = parse_principal(
            b'{"client":"ab","level":"admin","role":"operator",'
            b'"muon_role":"owner"}')
        assert fields["muon_role"] == "owner"
        assert "muon_role" not in parse_principal(
            b'{"client":"ab","level":"admin","role":"operator"}')

    def test_muon_role_needs_a_level_and_a_role(self):
        from moonraker.components.muon_gateway import parse_principal
        with pytest.raises(ValueError):
            parse_principal(b'{"client":"ab","muon_role":"owner"}')

    @pytest.mark.parametrize("owner", [policy.OWNER_ACCOUNT,
                                       policy.OWNER_ORGANISATION])
    @pytest.mark.parametrize("preset", ["relaxed", "standard", "strict"])
    @pytest.mark.parametrize("who", [
        _claims(), _claims(muon_role="operator"),
        _claims(muon_role="operator", may_edit=True),
        _claims(muon_role="viewer"), _claims(muon_role="support"),
    ], ids=["legacy-operator", "new-operator", "operator+claim", "viewer",
            "support"])
    def test_a_clamped_operator_is_refused_every_admin_row(
        self, who, owner, preset
    ):
        # OWNER_ACCOUNT lifts a MEMBER row to ADMIN as the *requirement*;
        # a MEMBER principal is below it, so the promotion cannot lift them.
        st = state(owner=owner, preset=preset)
        for row in ADMIN_ROWS:
            action = policy.ACTIONS[row]
            required = policy.required_level(action, st)
            if required < policy.ADMIN:
                # not an admin row here (e.g. wifi is a MEMBER row under an
                # organisation owner): MEMBER may do it by the table
                # (or relaxed lowers it further, for everyone)
                assert required <= policy.MEMBER, row
                continue
            assert not policy.decide_action(action, who, st).allowed, (
                row, owner, preset)

    def test_the_admin_rows_are_admin_in_standard_and_control_owner_passes(
        self
    ):
        st = state(owner=policy.OWNER_ACCOUNT, preset="standard")
        owner = _claims(muon_role="owner", may_edit=True)
        for row in ADMIN_ROWS:
            action = policy.ACTIONS[row]
            assert policy.required_level(action, st) == policy.ADMIN, row
            assert policy.decide_action(action, owner, st).allowed, row

    def test_an_account_owned_member_row_is_admin_for_a_clamped_operator(self):
        # files_others is MEMBER under relaxed; with an account owner the
        # requirement becomes ADMIN, which a clamped Operator does not meet.
        st = state(owner=policy.OWNER_ACCOUNT, preset="relaxed")
        action = policy.ACTIONS["files_others"]
        assert policy.required_level(action, st) == policy.ADMIN
        assert not policy.decide_action(action, _claims(), st).allowed


class TestTheOperatorKeepsItsRows:
    """KAN-9580 option (a): a clamped gateway Operator keeps print, files,
    motion and heat under every preset and owner type (including the account
    owner's MEMBER-to-ADMIN reading) and gets no admin row anywhere."""

    KEPT = ("print", "files", "motion", "heat", "filament")
    OWNERS = (policy.OWNER_ACCOUNT, policy.OWNER_ORGANISATION,
              policy.OWNER_NONE)
    PRESETS = ("relaxed", "standard", "strict")

    def _allowed(self, who, row, owner, preset, entry="protected"):
        st = state(owner=owner, preset=preset, entry=entry)
        return policy.decide_action(policy.ACTIONS[row], who, st).allowed

    @pytest.mark.parametrize("owner", OWNERS)
    @pytest.mark.parametrize("preset", PRESETS)
    @pytest.mark.parametrize("entry", ["open", "protected"])
    @pytest.mark.parametrize("form", ["legacy", "new"])
    def test_operator_keeps_its_rows_and_gets_no_admin_row(
        self, owner, preset, entry, form
    ):
        who = _claims() if form == "legacy" else _claims(muon_role="operator")
        assert who.clamped_operator and who.level == policy.MEMBER
        for row in self.KEPT:
            assert self._allowed(who, row, owner, preset, entry), (row,)
        for row in policy.OPERATOR_DENIED:
            assert not self._allowed(who, row, owner, preset, entry), (row,)
        # Filament has no row of its own: LOAD_FILAMENT and UNLOAD_FILAMENT
        # are classified as `motion` (GCODE_MOTION), so the Operator keeps
        # them with it.
        st = state(owner=owner, preset=preset, entry=entry)
        for script in ("LOAD_FILAMENT", "UNLOAD_FILAMENT", "M104 S200"):
            for action in policy.gcode_actions(script):
                assert action.name in policy.OPERATOR_ROWS, script
                assert policy.decide_action(action, who, st).allowed, script

    def test_the_denied_rows_are_the_admin_rows(self):
        assert set(policy.OPERATOR_DENIED) == set(ADMIN_ROWS)

    @pytest.mark.parametrize("owner", OWNERS)
    @pytest.mark.parametrize("preset", PRESETS)
    def test_owner_is_unaffected(self, owner, preset):
        who = _claims(muon_role="owner", may_edit=True)
        assert not who.clamped_operator
        st = state(owner=owner, preset=preset)
        for row in self.KEPT + ADMIN_ROWS:
            action = policy.ACTIONS[row]
            if row == "dev_mode_request" or action.panel_only:
                continue
            assert policy.decide_action(action, who, st).allowed == (
                policy.required_level(action, st) <= policy.ADMIN), row

    @pytest.mark.parametrize("owner", OWNERS)
    @pytest.mark.parametrize("preset", PRESETS)
    def test_viewer_does_none_of_them(self, owner, preset):
        for who in (_claims(muon_role="viewer"),
                    _claims(level="admin", role="viewer", may_edit=True)):
            for row in self.KEPT + ADMIN_ROWS:
                assert not self._allowed(who, row, owner, preset), row

    def test_the_operator_rows_are_not_a_gateway_claim_for_others(self):
        # a non-gateway MEMBER keeps the table, account promotion included
        st = state(owner=policy.OWNER_ACCOUNT, preset="standard")
        member = policy.Principal(
            "home", "h", policy.MEMBER, policy.OPERATOR, True, True)
        assert not policy.decide_action(
            policy.ACTIONS["motion"], member, st).allowed


class TestTheRealOwnerIsNeverClamped:
    """KAN-9580: the clamp is for Operators only. Both forms of the Owner
    reach the same rows as any ADMIN principal, under every preset and owner
    type."""

    OWNERS = (policy.OWNER_ACCOUNT, policy.OWNER_ORGANISATION,
              policy.OWNER_NONE)

    @pytest.mark.parametrize("who", [
        _claims(may_edit=True),
        _claims(muon_role="owner", may_edit=True),
        _claims(muon_role="owner"),
    ], ids=["legacy-owner", "new-owner", "new-owner-no-legacy-claim"])
    def test_the_owner_holds_admin_and_is_not_clamped(self, who):
        assert who.level == policy.ADMIN and not who.clamped_operator

    @pytest.mark.parametrize("owner", OWNERS)
    @pytest.mark.parametrize("preset", ["relaxed", "standard", "strict"])
    @pytest.mark.parametrize("who", [
        _claims(may_edit=True),
        _claims(muon_role="owner", may_edit=True),
    ], ids=["legacy-owner", "new-owner"])
    def test_the_owner_is_allowed_every_row_an_admin_is(
        self, who, owner, preset
    ):
        admin = policy.Principal(
            "gateway", "a", policy.ADMIN, policy.OPERATOR, True, True, True)
        st = state(owner=owner, preset=preset)
        for name, action in policy.ACTIONS.items():
            if action.panel_only:
                continue
            assert (policy.decide_action(action, who, st).allowed
                    == policy.decide_action(action, admin, st).allowed), name
        for name in ADMIN_ROWS + ("print", "files", "motion", "heat"):
            action = policy.ACTIONS[name]
            if policy.required_level(action, st) <= policy.ADMIN:
                assert policy.decide_action(action, who, st).allowed, name


def _plain(level: int, home: bool = True) -> policy.Principal:
    """What the base (#108) makes of a role-operator gateway principal: the
    level as sent, no clamp."""
    return policy.Principal(
        "gateway", "acct:sam", level, policy.OPERATOR, home, True, False)


ALL_OWNERS = (policy.OWNER_ACCOUNT, policy.OWNER_ORGANISATION,
              policy.OWNER_NONE, policy.OWNER_UNKNOWN)
ALL_PRESETS = ("relaxed", "standard", "strict")
ALL_ENTRIES = ("open", "protected")


class TestOnlyALoweredOperatorIsClamped:
    """muon-link also sends role operator at MEMBER and guest levels. The
    clamp must not touch them: they decide exactly as at base on every row."""

    @pytest.mark.parametrize("level", ["member", "signed_in_guest",
                                       "signed_out_guest"])
    @pytest.mark.parametrize("form", [None, "operator"])
    @pytest.mark.parametrize("home", [True, False])
    def test_a_member_or_guest_operator_is_unchanged_on_every_row(
        self, level, form, home
    ):
        who = _claims(level=level, muon_role=form, home=home)
        assert not who.clamped_operator
        base = _plain(policy.PRINCIPAL_LEVELS[level], home)
        for owner in ALL_OWNERS:
            for preset in ALL_PRESETS:
                for entry in ALL_ENTRIES:
                    st = state(owner=owner, preset=preset, entry=entry)
                    for name, action in policy.ACTIONS.items():
                        got = policy.decide_action(action, who, st)
                        want = policy.decide_action(action, base, st)
                        assert (got.allowed, got.required) == (
                            want.allowed, want.required), (
                            name, level, owner, preset, entry)

    def test_only_an_admin_level_operator_is_flagged(self):
        assert _claims().clamped_operator
        assert _claims(muon_role="operator").clamped_operator
        assert not _claims(muon_role="owner").clamped_operator
        assert not _claims(may_edit=True).clamped_operator


class TestTheClampNeverEasesWhatTheOwnerHas:
    @pytest.mark.parametrize("preset", ALL_PRESETS)
    @pytest.mark.parametrize("entry", ALL_ENTRIES)
    def test_with_the_owner_unknown_the_operator_is_never_above_the_owner(
        self, preset, entry
    ):
        st = state(owner=policy.OWNER_UNKNOWN, preset=preset, entry=entry)
        owner = _claims(muon_role="owner", may_edit=True)
        operator = _claims()
        for name, action in policy.ACTIONS.items():
            if policy.decide_action(action, operator, st).allowed:
                assert policy.decide_action(action, owner, st).allowed, name

    @pytest.mark.parametrize("owner", [policy.OWNER_ACCOUNT,
                                       policy.OWNER_ORGANISATION])
    def test_a_member_override_keeps_the_operator_a_row(self, owner):
        st = state(owner=owner, overrides={"motion": policy.MEMBER})
        for row in ("motion", "heat"):
            assert policy.decide_action(
                policy.ACTIONS[row], _claims(), st).allowed, row

    @pytest.mark.parametrize("owner", [policy.OWNER_ACCOUNT,
                                       policy.OWNER_ORGANISATION])
    def test_an_admin_override_still_refuses_the_operator(self, owner):
        st = state(owner=owner, overrides={"motion": policy.ADMIN})
        for row in ("motion", "heat"):
            assert not policy.decide_action(
                policy.ACTIONS[row], _claims(), st).allowed, row
        assert policy.decide_action(
            policy.ACTIONS["motion"], _claims(muon_role="owner"), st).allowed

    @pytest.mark.parametrize("entry", ALL_ENTRIES)
    @pytest.mark.parametrize("preset", ALL_PRESETS)
    @pytest.mark.parametrize("owner", [policy.OWNER_ACCOUNT,
                                       policy.OWNER_ORGANISATION,
                                       policy.OWNER_NONE])
    def test_the_operator_can_always_watch(self, owner, preset, entry):
        st = state(owner=owner, preset=preset, entry=entry)
        for row in ("read", "ui_settings"):
            assert policy.decide_action(
                policy.ACTIONS[row], _claims(), st).allowed, row


class TestTheFilamentRow:
    #: The exact lines MuonUI sends (screens/filament.ts, #234/#242).
    SETUP_FLOW = (
        "SAVE_VARIABLE VARIABLE=muon_material VALUE='\"PLA\"'\n"
        "SAVE_VARIABLE VARIABLE=muon_material_colour VALUE='\"2F63C6\"'\n"
        "FILAMENT_INSERT_FLOW")
    UNLOAD_THEN_INSERT = "UNLOAD_FILAMENT TEMP=215\nFILAMENT_INSERT_FLOW"
    MACROS = (
        "LOAD_FILAMENT", "UNLOAD_FILAMENT", "M600", "CUT_FILAMENT",
        "FILAMENT_INSERT_FLOW", "FILAMENT_INSERT_CANCEL",
        "FILAMENT_INSERT_FULL_PURGE", "FILAMENT_INSERT_FULL_PURGE_GATE",
        "FILAMENT_INSERT_GRAB_MORE", "FILAMENT_INSERT_LOAD_FAILED_PROMPT",
        "FILAMENT_INSERT_MODE_PROMPT", "FILAMENT_INSERT_QUICK_LOAD",
        "FILAMENT_INSERT_SENSORLESS_LOAD", "FILAMENT_INSERT_SENSORLESS_RESULT")

    def _ok(self, script, who, st):
        return all(policy.decide_action(a, who, st).allowed
                   for a in policy.gcode_actions(script))

    @pytest.mark.parametrize("macro", MACROS)
    def test_each_filament_macro_is_the_filament_row(self, macro):
        assert [a.name for a in policy.gcode_actions(macro)] == ["filament"]

    def test_m600_and_cut_filament_are_no_longer_console(self):
        for macro in ("M600", "CUT_FILAMENT"):
            assert [a.name for a in policy.gcode_actions(macro)] == [
                "filament"]

    def test_the_levels_per_preset(self):
        row = policy.ACTIONS["filament"]
        assert [policy.LEVEL_NAMES[row.level_for(p)] for p in ALL_PRESETS] == [
            "signed_out_guest", "admin", "admin"]

    def test_the_material_variables_are_filament_any_other_is_console(self):
        assert [a.name for a in policy.gcode_actions(
            "SAVE_VARIABLE VARIABLE=other VALUE=1")] == ["console"]
        assert [a.name for a in policy.gcode_actions(
            "SAVE_VARIABLE VARIABLE=muon_material VALUE=1 X=2")] == ["console"]

    @pytest.mark.parametrize("script", [SETUP_FLOW, UNLOAD_THEN_INSERT])
    @pytest.mark.parametrize("owner", [policy.OWNER_ACCOUNT,
                                       policy.OWNER_ORGANISATION,
                                       policy.OWNER_NONE])
    @pytest.mark.parametrize("preset", ALL_PRESETS)
    @pytest.mark.parametrize("entry", ALL_ENTRIES)
    def test_the_set_up_flow_is_the_operators_and_the_owners(
        self, script, owner, preset, entry
    ):
        st = state(owner=owner, preset=preset, entry=entry)
        assert self._ok(script, _claims(), st)
        assert self._ok(script, _claims(muon_role="operator"), st)
        owner_p = _claims(muon_role="owner", may_edit=True)
        legacy_owner = _claims(may_edit=True)
        if all(policy.required_level(a, st) <= policy.ADMIN
               for a in policy.gcode_actions(script)):
            assert self._ok(script, owner_p, st)
            assert self._ok(script, legacy_owner, st)

    @pytest.mark.parametrize("script", [SETUP_FLOW, UNLOAD_THEN_INSERT,
                                        "FILAMENT_INSERT_FLOW"])
    @pytest.mark.parametrize("owner", [policy.OWNER_ACCOUNT,
                                       policy.OWNER_ORGANISATION])
    def test_a_member_is_refused_the_flow_under_the_default_preset(
        self, script, owner
    ):
        st = state(owner=owner, entry="protected")  # Standard by default
        assert policy.effective_preset(st) == "standard"
        member = _plain(policy.MEMBER)
        assert not self._ok(script, member, st)

    def test_a_filament_line_cannot_smuggle_a_console_command(self):
        # every line is classified and every action must be allowed
        script = "FILAMENT_INSERT_FLOW\nSET_KINEMATIC_POSITION Z=0"
        names = [a.name for a in policy.gcode_actions(script)]
        assert names == ["filament", "console"]
        st = state(owner=policy.OWNER_ORGANISATION)
        assert not self._ok(script, _claims(), st)
        assert not self._ok("M600\nFIRMWARE_RESTART_X\nCUT_FILAMENT",
                            _claims(), st)
        # ';' starts a comment in G-code, so what follows is not a command
        assert [a.name for a in policy.gcode_actions(
            "M600 ; SET_KINEMATIC_POSITION Z=0")] == ["filament"]


class TestKlipperLineSplitting:
    """Klipper splits a script on newline only. A line with a control or
    non-ASCII character is not read as filament (or anything else): it is the
    console's, so the first command word cannot hide a second."""

    SEP = ["\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029", "\x00"]

    @pytest.mark.parametrize("sep", SEP)
    def test_an_injected_line_is_console_for_a_guest_and_an_operator(self, sep):
        script = ("SAVE_VARIABLE VARIABLE=muon_material VALUE=" + sep
                  + "G4=x VARIABLE=evil VALUE=1")
        assert [a.name for a in policy.gcode_actions(script)] == ["console"]
        for who in (_claims(level="signed_out_guest", role="operator"),
                    _claims()):
            for owner in (policy.OWNER_ACCOUNT, policy.OWNER_ORGANISATION):
                st = state(owner=owner, entry="protected", preset="relaxed")
                assert not all(
                    policy.decide_action(a, who, st).allowed
                    for a in policy.gcode_actions(script))

    @pytest.mark.parametrize("sep", SEP)
    def test_a_filament_line_with_a_separator_is_console(self, sep):
        for script in ("M600" + sep + "SET_KINEMATIC_POSITION Z=0",
                       "G1 X1" + sep + "SET_KINEMATIC_POSITION Z=0"):
            assert [a.name for a in policy.gcode_actions(script)] == [
                "console"], repr(script)

    def test_a_trailing_cr_and_a_tab_are_fine(self):
        assert [a.name for a in policy.gcode_actions(
            "G28\r\nM600\r\n")] == ["motion", "filament"]
        assert [a.name for a in policy.gcode_actions("M600\t")] == ["filament"]

    def test_a_control_character_in_a_comment_is_only_a_comment(self):
        assert [a.name for a in policy.gcode_actions(
            "M600 ; caf\u00e9\x85")] == ["filament"]

    def test_non_ascii_before_the_comment_is_console(self):
        assert [a.name for a in policy.gcode_actions("M117 caf\u00e9")] == [
            "console"]

    @pytest.mark.parametrize("script", [
        "SAVE_VARIABLE VARIABLE=muon_material VALUE='\"PLA\"' VARIABLE=evil "
        "VALUE=1",
        "SAVE_VARIABLE VARIABLE=muon_material VARIABLE=evil VALUE='\"PLA\"'",
        "SAVE_VARIABLE VARIABLE=muon_material VALUE='\"PLA\"' VALUE='\"X\"'",
        "SAVE_VARIABLE variable=evil VALUE='\"PLA\"'",
        "SAVE_VARIABLE VARIABLE=muon_material VALUE='\"PLA\"' EXTRA=1",
        "SAVE_VARIABLE VARIABLE=muon_material VALUE='\"PLA PRO\"'",
        "SAVE_VARIABLE VARIABLE=muon_material VALUE='\"\"'",
        "SAVE_VARIABLE VARIABLE=muon_material VALUE=PLA",
        "SAVE_VARIABLE VARIABLE=muon_material_colour VALUE='\"12345\"'",
        "SAVE_VARIABLE VARIABLE=mesh_valid VALUE='\"PLA\"'",
        "SAVE_VARIABLE  VARIABLE=muon_material VALUE='\"PLA\"'",
    ])
    def test_save_variable_must_be_exactly_the_one_the_panel_sends(self, script):
        assert [a.name for a in policy.gcode_actions(script)] == ["console"]

    def test_the_forms_the_panel_sends_are_filament(self):
        for script in (
            "SAVE_VARIABLE VARIABLE=muon_material VALUE='\"PLA\"'",
            "SAVE_VARIABLE VARIABLE=muon_material_colour VALUE='\"2F63C6\"'",
            "SAVE_VARIABLE VARIABLE=muon_material_colour "
            "VALUE='\"#2F63C6\"'",
        ):
            assert [a.name for a in policy.gcode_actions(script)] == [
                "filament"], script


class TestMuonSetFilament:
    OK = [
        'MUON_SET_FILAMENT MATERIAL=PETG SOURCE=user',
        'MUON_SET_FILAMENT MATERIAL=PLA COLOUR="#E8A53B" SOURCE=user',
        'MUON_SET_FILAMENT MATERIAL=PLA COLOUR="#E8A53B" NAME="Prusament '
        'PLA (Galaxy)" SOURCE=user',
        "MUON_CLEAR_FILAMENT",
        "LOAD_FILAMENT_PROMPT",
    ]
    BAD = [
        'MUON_SET_FILAMENT MATERIAL=PLA SOURCE=user EVIL=1',
        'MUON_SET_FILAMENT MATERIAL=PLA MATERIAL=PETG SOURCE=user',
        'MUON_SET_FILAMENT MATERIAL=PLA SOURCE=spool',
        'MUON_SET_FILAMENT MATERIAL=PLA PRO SOURCE=user',
        'MUON_SET_FILAMENT MATERIAL=PLAPLAPLAPLAPLAPLA SOURCE=user',
        'MUON_SET_FILAMENT MATERIAL=PLA COLOUR="red" SOURCE=user',
        'MUON_SET_FILAMENT MATERIAL=PLA NAME="a" SOURCE="user" X="1',
        'MUON_SET_FILAMENT MATERIAL=PLA NAME="a\'b" SOURCE=user',
        'MUON_SET_FILAMENT MATERIAL=PLA NAME="x" NAME="y" SOURCE=user',
        'MUON_CLEAR_FILAMENT ALL=1',
        'MUON_SET_FILAMENT MATERIAL=PLA\rSET_KINEMATIC_POSITION Z=0',
    ]

    @pytest.mark.parametrize("script", OK)
    def test_what_the_panel_sends_is_filament(self, script):
        assert [a.name for a in policy.gcode_actions(script)] == ["filament"]

    @pytest.mark.parametrize("script", BAD)
    def test_anything_else_is_the_console(self, script):
        assert [a.name for a in policy.gcode_actions(script)] == ["console"]

    def test_the_operator_may_set_filament_a_member_may_not(self):
        st = state(owner=policy.OWNER_ACCOUNT)
        script = self.OK[1]
        assert all(policy.decide_action(a, _claims(), st).allowed
                   for a in policy.gcode_actions(script))
        assert not all(policy.decide_action(a, _plain(policy.MEMBER), st).allowed
                       for a in policy.gcode_actions(script))


class TestHomingGate:
    """HOMING_GATE (KAN-9647, Klipper #198): the motion row, but only in the
    exact forms the homing-blocked prompt's CONTINUE button sends."""
    NUMS = "PARK=1 STOW=1 X_OFFSET=-5.000 TOLERANCE=0.500 NOZZLE_CHECK=0"
    OK = [
        # M1 button: Z, optional AXES, then the numbers
        "HOMING_GATE Z=1 " + NUMS,
        "HOMING_GATE Z=0 AXES=XY " + NUMS,
        "HOMING_GATE Z=1 AXES=XYZ " + NUMS,
        "HOMING_GATE Z=0 AXES=O PARK=0 STOW=0 X_OFFSET=0.000 "
        "TOLERANCE=0.000 NOZZLE_CHECK=1",
        "HOMING_GATE Z=0 AXES=ZXO PARK=1 STOW=0 X_OFFSET=10.000 "
        "TOLERANCE=10.000 NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=-10 TOLERANCE=0 "
        "NOZZLE_CHECK=1",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=-0.000 TOLERANCE=0.000 "
        "NOZZLE_CHECK=0",
        # M1-B0 button: AXES (if any), PARK, STOW
        "HOMING_GATE AXES=XY PARK=1 STOW=1",
        "HOMING_GATE AXES=XYZO PARK=0 STOW=0",
        "HOMING_GATE PARK=1 STOW=1",
        # what G28 itself sends (no Z on the second call)
        "HOMING_GATE AXES=Y " + NUMS,
        "HOMING_GATE " + NUMS,
        # a comment and a line number are dropped as Klipper drops them
        "HOMING_GATE PARK=1 STOW=1 ; continue",
        "N12 HOMING_GATE PARK=1 STOW=1",
    ]
    BAD = [
        'HOMING_GATE CALLBACK="G28"',
        'HOMING_GATE PARK=1 STOW=1 CALLBACK="G28 X"',
        "HOMING_GATE PARK=1 STOW=1 CALLBACK=G28",
        "HOMING_GATE",
        "HOMING_GATE Z=1",
        "HOMING_GATE AXES=XY",
        "HOMING_GATE PARK=1",
        "HOMING_GATE PARK=1 STOW=1 EVIL=1",
        "HOMING_GATE PARK=1 STOW=1 Z=1",
        "HOMING_GATE PARK=1 STOW=1 AXES=X",
        "HOMING_GATE PARK=1 STOW=1 PARK=1",
        "HOMING_GATE Z=1 Z=1 PARK=1 STOW=1",
        "HOMING_GATE AXES=X AXES=Y PARK=1 STOW=1",
        "HOMING_GATE STOW=1 PARK=1",
        "HOMING_GATE PARK=1 STOW=1 X_OFFSET=1.000",
        "HOMING_GATE PARK=1 STOW=1 TOLERANCE=1.000 X_OFFSET=1.000 "
        "NOZZLE_CHECK=0",
        # quotes, comment and separator characters
        'HOMING_GATE PARK="1" STOW=1',
        "HOMING_GATE PARK='1' STOW=1",
        'HOMING_GATE PARK=1 STOW=1 "',
        "HOMING_GATE PARK=1 STOW=1 #",
        "HOMING_GATE PARK=1 STOW=1 # x",
        "HOMING_GATE PARK=1# STOW=1",
        "HOMING_GATE AXES=X# PARK=1 STOW=1",
        "HOMING_GATE PARK=1 STOW=1 {x}",
        "HOMING_GATE PARK=1 STOW=1 %",
        # axes
        "HOMING_GATE AXES= PARK=1 STOW=1",
        "HOMING_GATE AXES=XX PARK=1 STOW=1",
        "HOMING_GATE AXES=XYX PARK=1 STOW=1",
        "HOMING_GATE AXES=OO PARK=1 STOW=1",
        "HOMING_GATE AXES=OX PARK=1 STOW=1",
        "HOMING_GATE AXES=XYZOX PARK=1 STOW=1",
        "HOMING_GATE AXES=A PARK=1 STOW=1",
        "HOMING_GATE AXES=X,Y PARK=1 STOW=1",
        "HOMING_GATE AXES=xy PARK=1 STOW=1",
        "HOMING_GATE AXES=Xy PARK=1 STOW=1",
        'HOMING_GATE AXES="XY" PARK=1 STOW=1',
        # numbers out of range or in odd formats
        "HOMING_GATE PARK=2 STOW=1",
        "HOMING_GATE PARK=-1 STOW=1",
        "HOMING_GATE PARK=01 STOW=1",
        "HOMING_GATE PARK= STOW=1",
        "HOMING_GATE PARK=1.0 STOW=1",
        "HOMING_GATE Z=2 PARK=1 STOW=1",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=10.001 TOLERANCE=0 "
        "NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=-10.001 TOLERANCE=0 "
        "NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=11 TOLERANCE=0 NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=1000 TOLERANCE=0 "
        "NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=0 TOLERANCE=10.5 "
        "NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=0 TOLERANCE=-1 "
        "NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=0 TOLERANCE=0 NOZZLE_CHECK=2",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=1.2345 TOLERANCE=0 "
        "NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=+1 TOLERANCE=0 NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=1e1 TOLERANCE=0 NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=inf TOLERANCE=0 NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=nan TOLERANCE=0 NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=.5 TOLERANCE=0 NOZZLE_CHECK=0",
        "HOMING_GATE Z=1 PARK=1 STOW=1 X_OFFSET=5. TOLERANCE=0 NOZZLE_CHECK=0",
        # case
        "homing_gate PARK=1 STOW=1",
        "Homing_Gate PARK=1 STOW=1",
        "HOMING_GATE park=1 STOW=1",
        "HOMING_GATE PARK=1 stow=1",
        "HOMING_GATE z=1 PARK=1 STOW=1",
        # whitespace forms
        "HOMING_GATE  PARK=1 STOW=1",
        "HOMING_GATE PARK=1  STOW=1",
        "HOMING_GATE\tPARK=1 STOW=1",
        "HOMING_GATE PARK=1\tSTOW=1",
        "HOMING_GATE PARK = 1 STOW=1",
        "HOMING_GATE PARK=1 STOW=1 ,",
        "HOMING_GATE Z=1  AXES=X PARK=1 STOW=1",
        # a longer or different command word
        "HOMING_GATE2 PARK=1 STOW=1",
        "HOMING_GATE_X PARK=1 STOW=1",
        "XHOMING_GATE PARK=1 STOW=1",
        "HOMING_GATEPARK=1 STOW=1",
        # non-ASCII and control characters
        "HOMING_GATE PARK=1 STOW=1 caf\u00e9",
        "HOMING_GATE PARK=\uff11 STOW=1",
        "HOMING_GATE AXES=\u0425 PARK=1 STOW=1",
        "HOMING_GATE PARK=1 STOW=1\x00",
        "HOMING_GATE PARK=1 STOW=1\x0b",
        "HOMING_GATE PARK=1\rSTOW=1",
        "HOMING_GATE PARK=1 STOW=1\r\rG0 X1",
    ]

    @pytest.mark.parametrize("script", OK)
    def test_what_the_button_and_g28_send_is_motion(self, script):
        assert [a.name for a in policy.gcode_actions(script)] == ["motion"]

    @pytest.mark.parametrize("script", BAD)
    def test_anything_else_is_the_console(self, script):
        assert [a.name for a in policy.gcode_actions(script)] == ["console"]

    def test_a_trailing_cr_is_fine_as_for_every_line(self):
        assert [a.name for a in policy.gcode_actions(
            "HOMING_GATE PARK=1 STOW=1\r\n")] == ["motion"]

    @pytest.mark.parametrize("sep", [
        "\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029", "\x00"])
    def test_a_separator_makes_it_console(self, sep):
        for script in ("HOMING_GATE PARK=1 STOW=1" + sep + "G0 X1",
                       "G0 X1" + sep + "HOMING_GATE PARK=1 STOW=1"):
            assert "console" in [
                a.name for a in policy.gcode_actions(script)], repr(script)

    def test_a_script_with_a_console_line_is_refused_whole(self):
        st = state(owner=policy.OWNER_ORGANISATION)
        for script in (
            "HOMING_GATE PARK=1 STOW=1\nSET_KINEMATIC_POSITION Z=0",
            "SET_KINEMATIC_POSITION Z=0\nHOMING_GATE PARK=1 STOW=1",
            "HOMING_GATE PARK=1 STOW=1\nHOMING_GATE CALLBACK=G28",
            "HOMING_GATE PARK=1 STOW=1\nHOMING_GATE PARK=1 STOW=1\nM999",
        ):
            actions = policy.gcode_actions(script)
            assert "console" in [a.name for a in actions], script
            for who in (_plain(policy.MEMBER), _claims()):
                assert not all(
                    policy.decide_action(a, who, st).allowed
                    for a in actions), script

    def test_two_valid_lines_are_both_motion(self):
        script = "HOMING_GATE PARK=1 STOW=1\nHOMING_GATE AXES=XY PARK=0 STOW=0"
        assert [a.name for a in policy.gcode_actions(script)] == [
            "motion", "motion"]

    @pytest.mark.parametrize("preset", ALL_PRESETS)
    @pytest.mark.parametrize("owner", ALL_OWNERS)
    @pytest.mark.parametrize("script", OK[:3])
    def test_it_is_exactly_as_allowed_as_a_g28(self, preset, owner, script):
        st = state(owner=owner, preset=preset)
        for who in (_plain(policy.MEMBER), _plain(policy.SIGNED_OUT_GUEST),
                    _plain(policy.ADMIN), _claims()):
            assert all(policy.decide_action(a, who, st).allowed
                       for a in policy.gcode_actions(script)) == all(
                policy.decide_action(a, who, st).allowed
                for a in policy.gcode_actions("G28")), (preset, owner)

    def test_a_member_and_a_clamped_operator_may_continue_under_standard(self):
        st = state(owner=policy.OWNER_ORGANISATION, preset="standard")
        for script in self.OK:
            for who in (_plain(policy.MEMBER), _claims()):
                assert all(policy.decide_action(a, who, st).allowed
                           for a in policy.gcode_actions(script)), script

    def test_a_member_may_not_send_the_callback_form(self):
        st = state(owner=policy.OWNER_ORGANISATION, preset="standard")
        for script in ('HOMING_GATE CALLBACK="G28"',
                       'HOMING_GATE PARK=1 STOW=1 CALLBACK="G1 X1"'):
            assert not all(
                policy.decide_action(a, _plain(policy.MEMBER), st).allowed
                for a in policy.gcode_actions(script)), script


class TestTheFilamentRowFollowsMotionAndConsole:
    @pytest.mark.parametrize("overrides,level", [
        ({"motion": policy.ADMIN}, policy.ADMIN),
        ({"console": policy.ADMIN}, policy.ADMIN),
        ({"motion": policy.MEMBER, "console": policy.ADMIN}, policy.ADMIN),
        ({"motion": policy.MEMBER}, policy.MEMBER),
        ({"console": policy.MEMBER}, policy.MEMBER),
        ({"motion": policy.ADMIN, "filament": policy.MEMBER}, policy.MEMBER),
    ])
    def test_the_override_fallback(self, overrides, level):
        st = state(owner=policy.OWNER_ORGANISATION, preset="relaxed",
                   overrides=overrides)
        assert policy.required_level(policy.ACTIONS["filament"], st) == level

    def test_a_stricter_override_refuses_the_operator_too(self):
        st = state(owner=policy.OWNER_ORGANISATION,
                   overrides={"console": policy.ADMIN})
        assert not policy.decide_action(
            policy.ACTIONS["filament"], _claims(), st).allowed


class TestAPartlyOverriddenFilamentRowIsNotOpened:
    """An override on one source row must not read the other, unset, source
    as open: its preset default still counts."""

    @pytest.mark.parametrize("preset", ["standard", "strict"])
    @pytest.mark.parametrize("owner", [policy.OWNER_ORGANISATION,
                                       policy.OWNER_ACCOUNT])
    @pytest.mark.parametrize("level", [policy.MEMBER, policy.SIGNED_OUT_GUEST])
    @pytest.mark.parametrize("source", ["motion", "console"])
    def test_a_member_is_refused_filament(self, preset, owner, level, source):
        st = state(owner=owner, preset=preset, overrides={source: level})
        assert policy.required_level(
            policy.ACTIONS["filament"], st) == policy.ADMIN
        for script in ("M600", "CUT_FILAMENT", "FILAMENT_INSERT_FLOW"):
            assert not all(
                policy.decide_action(a, _plain(policy.MEMBER), st).allowed
                for a in policy.gcode_actions(script)), script

    def test_relaxed_follows_the_overridden_row(self):
        st = state(owner=policy.OWNER_ORGANISATION, preset="relaxed",
                   overrides={"motion": policy.MEMBER})
        assert policy.required_level(
            policy.ACTIONS["filament"], st) == policy.MEMBER

    def test_an_explicit_filament_override_still_wins(self):
        st = state(owner=policy.OWNER_ORGANISATION, preset="standard",
                   overrides={"motion": policy.MEMBER,
                              "filament": policy.MEMBER})
        assert policy.required_level(
            policy.ACTIONS["filament"], st) == policy.MEMBER


class TestTheOperatorKeepsFilamentUnderLooseOverrides:
    @pytest.mark.parametrize("preset", ["standard", "strict"])
    @pytest.mark.parametrize("owner", [policy.OWNER_ORGANISATION,
                                       policy.OWNER_ACCOUNT])
    @pytest.mark.parametrize("overrides", [
        {"motion": policy.SIGNED_OUT_GUEST}, {"motion": policy.MEMBER},
        {"console": policy.MEMBER},
    ])
    def test_kept_when_the_owner_loosens_a_source_row(
        self, preset, owner, overrides
    ):
        st = state(owner=owner, preset=preset, overrides=overrides)
        assert policy.decide_action(
            policy.ACTIONS["filament"], _claims(), st).allowed

    @pytest.mark.parametrize("preset", ["relaxed", "standard", "strict"])
    @pytest.mark.parametrize("overrides", [
        {"motion": policy.ADMIN}, {"console": policy.ADMIN},
        {"filament": policy.ADMIN},
    ])
    def test_refused_when_the_owner_sets_admin(self, preset, overrides):
        st = state(owner=policy.OWNER_ORGANISATION, preset=preset,
                   overrides=overrides)
        assert not policy.decide_action(
            policy.ACTIONS["filament"], _claims(), st).allowed

    def test_a_member_is_still_refused_with_a_loosened_source(self):
        st = state(owner=policy.OWNER_ORGANISATION, preset="standard",
                   overrides={"motion": policy.SIGNED_OUT_GUEST})
        assert not policy.decide_action(
            policy.ACTIONS["filament"], _plain(policy.MEMBER), st).allowed

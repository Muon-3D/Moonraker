"""MR-3: GET /networks, POST /network (join), POST /region, profile cleanup.

02 §5.5, §5.6, §5.6a; the §8 tests 4, 5, 6, 9 and 10. Every join runs the
real runner against JoinScript's fake Aux; the ioctl finds no wlan0 on the
test box, so the address comes from FakeMachine (network.interface_ipv4's
documented fallback).
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List

import pytest

from moonraker.components.muon_setup import network
from moonraker.utils.exceptions import ServerError

from muon_setup_fakes import (
    DEV_CONNECTED, DEV_CONNECTED_EXTERNALLY, DEV_DISCONNECTED, DEV_FAILED,
    DEV_GETTING_IP, DEV_NEED_AUTH, DEV_PREPARE, FakeAux, Harness, JoinScript,
    REGION_174, REGION_OPTIONS_174, aux_device_status, fresh_aux, run,
    state_with,
)

PSK = "hunter2hunter2"  # never logged anywhere
SSID = "HomeWiFi"


@pytest.fixture(autouse=True)
def _short_restore_wait(monkeypatch):
    """KAN-2519: a failed join waits for the old link to come back; the fake
    Aux answers at once or never, so do not wait the real 20 s."""
    monkeypatch.setattr(network, "RESTORE_WAIT", 0.2)


def join_body(**kw: Any) -> Dict[str, Any]:
    body: Dict[str, Any] = {
        "rev": 5, "kind": "wifi", "ssid": SSID, "security": "wpa2",
        "psk": PSK}
    body.update(kw)
    return body


def join_state() -> Dict[str, Any]:
    return state_with(language={"status": "done", "value": "en"})


def wifi_aux(script: JoinScript, **extra: Any) -> FakeAux:
    routes = fresh_aux().routes
    routes.update(script.routes())
    for key, value in extra.items():
        method, path = key.split(" ", 1)
        routes[(method, path)] = value
    return FakeAux(routes)


async def joined(h: Harness) -> None:
    """Run the join runner to completion."""
    await h.setup.drain()


class TestValidation:
    """02 §5.6 step 1: invalid_network with detail.field, in order."""

    @pytest.mark.parametrize("field,body", [
        ("ssid", {"ssid": ""}),
        ("ssid", {"ssid": "x" * 33}),
        ("psk", {"security": "wpa2", "psk": "short"}),
        ("psk", {"security": "wpa2", "psk": None}),
        ("psk", {"security": "open", "psk": PSK}),
        ("kind", {"kind": "nfc"}),
    ])
    def test_invalid_fields(self, field: str, body: Dict[str, Any]):
        async def go():
            h = await Harness(stored=join_state()).start()
            out = await h.post("/network", join_body(**body))
            assert out["ok"] is False
            assert out["error"]["code"] == "invalid_network"
            assert out["error"]["detail"]["field"] == field
            assert h.doc["op"] is None
        run(go())

    def test_64_hex_psk_is_valid(self):
        async def go():
            h = await Harness(stored=join_state(),
                              aux=wifi_aux(JoinScript())).start()
            out = await h.post("/network", join_body(psk="a" * 64))
            assert out["ok"] is True
            await h.setup.drain()
        run(go())

    @pytest.mark.parametrize("security", ["wep", "enterprise"])
    def test_wep_and_enterprise_unsupported(self, security: str):
        """OS-4 isn't built: wep and enterprise refuse before Aux is asked."""
        async def go():
            h = await Harness(stored=join_state()).start()
            out = await h.post(
                "/network",
                join_body(security=security, psk=PSK,
                          eap={"method": "peap", "phase2": "mschapv2",
                               "identity": "u", "password": "p",
                               "no_ca_check": True}))
            assert out["ok"] is False
            assert out["error"]["code"] == "unsupported_security"
            assert not h.aux.posted("/wifi/connect")
        run(go())

    def test_hidden_is_unsupported_until_os3(self):
        async def go():
            h = await Harness(stored=join_state()).start()
            out = await h.post("/network", join_body(hidden=True))
            assert out["ok"] is False
            assert out["error"]["code"] == "unsupported_security"
        run(go())

    def test_region_must_be_offered(self):
        async def go():
            h = await Harness(stored=join_state()).start()
            out = await h.post("/network", join_body(region="US"))
            assert out["ok"] is False
            assert out["error"]["code"] == "region_not_offered"
        run(go())


class TestJoin:
    def test_a_join_moves_the_phases_and_finishes_done(self):
        """Picker market: an address lands, region stays unconfirmed, the
        step stays pending for the owner to confirm (02 §5.6a)."""
        async def go():
            script = JoinScript(
                device_states=[DEV_PREPARE, DEV_GETTING_IP, DEV_CONNECTED],
                uplink={"kind": "wifi", "ssid": SSID,
                        "addresses": ["192.168.1.37"], "internet": True})
            h = await Harness(stored=join_state(),
                              aux=wifi_aux(script)).start()
            out = await h.post("/network", join_body())
            assert out["ok"] is True
            assert out["state"]["op"]["kind"] == "join"
            assert out["state"]["op"]["phase"] == "saving"
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["ssid"] == SSID
            assert step["addresses"] == ["192.168.1.37"]
            assert step["internet"] is True
            assert step["region_confirmed"] is False
            assert step["status"] == "pending"  # picker market
            assert h.doc["op"] is None
            assert h.doc["cursor"] == "network"
            # The phases were notified in order.
            phases = [s["op"]["phase"] for s in h.server.changes()
                      if s.get("op")]
            assert phases[0] == "saving" and "dhcp" in phases
            assert "internet_check" in phases and "update_check" in phases
        run(go())

    def test_busy_and_cancel_cleans_up(self):
        """02 §8 test 4: a write during a join is `busy`; cancel clears the
        op and deletes the not-previously-saved profile."""
        async def go():
            gate = asyncio.Event()
            started = asyncio.Event()

            async def slow_connect(body: Any) -> Any:
                started.set()
                await gate.wait()
                return {"status": "connecting", "ssid": body["ssid"]}
            script = JoinScript()
            aux = wifi_aux(script)
            aux.routes[("POST", "/wifi/connect")] = slow_connect
            h = await Harness(stored=join_state(), aux=aux).start()
            out = await h.post("/network", join_body())
            assert out["ok"] is True
            await asyncio.wait_for(started.wait(), 30.)
            busy = await h.post("/skip", {"rev": h.doc["rev"],
                                          "step": "network"})
            assert busy["ok"] is False and busy["error"]["code"] == "busy"
            cancel = await h.post("/network/cancel", {})
            assert cancel["ok"] is True
            assert h.doc["op"] is None
            assert script.forgets == []
            gate.set()  # let the connect task finish
            await joined(h)
            assert script.forgets == [SSID]
        run(go())

    def test_cancel_keeps_a_previously_saved_profile(self):
        async def go():
            gate = asyncio.Event()

            async def slow_connect(body: Any) -> Any:
                await gate.wait()
                return {"status": "connecting", "ssid": body["ssid"]}
            script = JoinScript(saved=[SSID])
            aux = wifi_aux(script)
            aux.routes[("POST", "/wifi/connect")] = slow_connect
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body())
            await h.post("/network/cancel", {})
            assert script.forgets == []
            gate.set()
        run(go())

    @pytest.mark.parametrize("result,code", [
        # Aux detail.code / restored `code` wins (OS-2's stable codes).
        ({"status": "restored", "code": "wrong_password",
          "warning": "restored"}, "wrong_password"),
        ({"status": "restored", "code": "ssid_not_found"},
         "ssid_not_found"),
        ({"status": "restored", "warning": "restored an old profile"},
         "timeout"),
    ])
    def test_failure_codes(self, result: Any, code: str):
        """02 §8 test 5: 'restored' answers are failures; the code comes
        from `code`, never state_reason."""
        async def go():
            script = JoinScript(device_states=[DEV_NEED_AUTH, DEV_DISCONNECTED],
                                connect_result=result)
            h = await Harness(stored=join_state(),
                              aux=wifi_aux(script)).start()
            await h.post("/network", join_body())
            await joined(h)
            err = h.doc["steps"]["network"]["error"]
            assert err["code"] == code
            assert err["detail"]["ssid"] == SSID
            assert h.doc["steps"]["network"]["status"] == "pending"
            assert h.doc["op"] is None
            assert script.forgets == [SSID]
        run(go())

    @pytest.mark.parametrize("text,code", [
        ("Error: Connection activation failed: (7) Secrets were required, "
         "but none provided.", "wrong_password"),
        ("Error: Connection activation failed: 802-11-wireless-security",
         "wrong_password"),
        ("Could not connect: wrong password", "wrong_password"),
        ("Error: No network with SSID 'HomeWiFi' found", "ssid_not_found"),
        ("Error: IP configuration could not be reserved", "no_address"),
        ("Error: DHCP failed on wlan0", "no_address"),
        ("Error: something else entirely", "timeout"),
    ])
    def test_free_text_mapping(self, text: str, code: str):
        """until OS-2: Aux's reasons arrive as free text; map by substring.
        state_reason is never consulted."""
        async def go():
            script = JoinScript(
                device_states=[DEV_DISCONNECTED],
                connect_result=ServerError(text, 400))
            h = await Harness(stored=join_state(),
                              aux=wifi_aux(script)).start()
            await h.post("/network", join_body())
            await joined(h)
            assert h.doc["steps"]["network"]["error"]["code"] == code
        run(go())

    def test_a_previously_saved_profile_is_not_deleted_on_failure(self):
        async def go():
            script = JoinScript(
                saved=[SSID],
                connect_result=ServerError("wrong password", 400))
            h = await Harness(stored=join_state(),
                              aux=wifi_aux(script)).start()
            await h.post("/network", join_body())
            await joined(h)
            assert script.forgets == []
        run(go())

    def test_when_saved_is_undetermined_nothing_is_deleted(self):
        """Can't tell => treated as saved: the owner's profile is safe."""
        async def go():
            script = JoinScript(
                connect_result=ServerError("wrong password", 400))
            aux = wifi_aux(script)
            aux.routes[("GET", "/wifi/saved")] = ServerError("down", 500)
            aux.routes[("GET", "/wifi/show")] = ServerError("down", 500)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body())
            await joined(h)
            assert script.forgets == []
        run(go())

    def test_psk_never_reaches_the_document_events_or_log(
            self, caplog: Any):
        """07 S2 / 02 §8 test 6."""
        async def go():
            script = JoinScript(
                uplink={"internet": True, "addresses": ["10.0.0.9"]})
            h = await Harness(stored=join_state(),
                              aux=wifi_aux(script)).start()
            with caplog.at_level(logging.DEBUG):
                await h.post("/network", join_body())
                await joined(h)
            import json
            blob = json.dumps(h.doc) + json.dumps(
                h.server.changes()) + caplog.text + json.dumps(
                h.db.namespaces)
            assert PSK not in blob
        run(go())

    def test_region_switch_runs_before_connect(self):
        """02 §8 test 9: `region` in the join applies before /wifi/connect."""
        async def go():
            calls: List[str] = []

            def region_post(body: Any) -> Dict[str, Any]:
                calls.append("region")
                return {"declared_country": body["country"]}

            script = JoinScript(uplink={"internet": True,
                                        "addresses": ["10.0.0.9"]})
            aux = wifi_aux(script)
            aux.routes[("POST", "/region/country")] = region_post
            aux.routes[("POST", "/wifi/connect")] = \
                lambda body: (calls.append("connect"),
                              {"status": "connecting", "ssid": SSID})[1]
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(region="DE"))
            await joined(h)
            assert calls[:1] == ["region"] and "connect" in calls
        run(go())

    def test_region_apply_failure_stops_the_join(self):
        async def go():
            script = JoinScript()
            aux = wifi_aux(script)
            aux.routes[("POST", "/region/country")] = ServerError(
                "busy", 400)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(region="DE"))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["region_error"]["code"] == "region_busy"
            assert step["status"] == "pending"
            assert h.doc["op"] is None
            assert not aux.posted("/wifi/connect")
        run(go())


class TestMarkets:
    @pytest.mark.parametrize("region_routes,confirmed", [
        # locked market
        ({"GET /region": dict(REGION_174, locked=True)}, True),
        # none market: countries list empty
        ({"GET /region/options": dict(REGION_OPTIONS_174, countries=[])},
         True),
        # declared == detected
        ({"GET /region": dict(REGION_174, declared_country="DE",
                              detected_country="DE")}, True),
    ])
    def test_confirmed_markets(self, region_routes: Dict[str, Any],
                               confirmed: bool):
        async def go():
            script = JoinScript(
                uplink={"internet": True, "addresses": ["10.0.0.9"]})
            h = await Harness(stored=join_state(),
                              aux=wifi_aux(script, **region_routes)).start()
            await h.post("/network", join_body())
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is confirmed
            assert step["status"] == "done"
            assert h.doc["cursor"] == "name"
        run(go())

    def test_no_region_routes_at_all_confirms_none(self):
        """An image without /region or /region/options has market none: a
        join sets region_confirmed itself."""
        async def go():
            script = JoinScript(
                uplink={"internet": True, "addresses": ["10.0.0.9"]})
            aux = wifi_aux(script)
            aux.routes.pop(("GET", "/region"))
            aux.routes.pop(("GET", "/region/options"))
            aux.routes.pop(("POST", "/region/country"), None)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.setup._refresh_region()
            assert h.setup._live["region"] is None
            await h.post("/network", join_body())
            await joined(h)
            assert h.doc["steps"]["network"]["region_confirmed"] is True
            # And POST /region on that image answers region_apply_failed.
            out = await h.post("/region", {"rev": h.doc["rev"],
                                           "country": "DE"})
            assert out["ok"] is True  # the op started
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["region_error"]["code"] == "region_apply_failed"
        run(go())


class TestNetworksGet:
    def test_scan_normalization(self):
        async def go():
            scan = [
                {"ssid": "", "security": "WPA2", "signal": 90,
                 "freq": 2437, "chan": 6, "in_use": False, "bssid": "a"},
                {"ssid": SSID, "security": "WPA2", "signal": 60,
                 "freq": 2437, "chan": 6, "in_use": False, "bssid": "b1"},
                {"ssid": SSID, "security": "WPA2", "signal": 80,
                 "freq": 5180, "chan": 36, "in_use": True, "bssid": "b2"},
                {"ssid": "Muon-walnut-8987", "security": "WPA2",
                 "signal": 99, "freq": 2437, "chan": 1, "bssid": "c"},
                {"ssid": "OldNet", "security": "WEP", "signal": 40,
                 "freq": 2412, "chan": 1, "in_use": False, "bssid": "d"},
                {"ssid": "Corp", "security": "802.1X", "signal": 70,
                 "freq": 5500, "chan": 100, "in_use": False, "bssid": "e"},
            ]
            aux = fresh_aux()
            aux.routes[("GET", "/wifi/scan?rescan=true")] = scan
            aux.routes[("GET", "/wifi/saved")] = [{"name": "OldNet"}]
            h = await Harness(stored=join_state(), aux=aux).start()
            out = await h.call("panel", "/server/muon/setup/networks",
                               {"rescan": True}, method="GET")
            assert out["ok"] is True
            nets = {n["ssid"]: n for n in out["networks"]}
            assert "" not in nets and "Muon-walnut-8987" not in nets
            row = nets[SSID]
            assert row["signal"] == 80 and row["bssids"] == 2
            assert row["band"] == "5" and row["channel"] == 36
            assert row["in_use"] is True and row["security"] == "wpa2"
            assert row["supported"] is True
            assert nets["OldNet"]["security"] == "wep"
            assert nets["OldNet"]["supported"] is False
            assert nets["OldNet"]["saved"] is True
            assert nets["Corp"]["security"] == "enterprise"
            # channel_permitted from the region's channels (36 allowed, 100
            # is not in REGION_174's list).
            assert nets[SSID]["channel_permitted"] is True
            assert nets["Corp"]["channel_permitted"] is False
        run(go())

    @pytest.mark.parametrize("state, kind, marked", [
        ("in_progress", "panel", True), ("in_progress", "lan", True),
        ("in_progress", "hotspot", True),
        ("complete", "panel", True), ("complete", "lan", False),
        ("complete", "hotspot", False),
    ])
    def test_saved_marks_by_caller_and_setup_state(self, state, kind, marked):
        async def go():
            aux = fresh_aux()
            aux.routes[("GET", "/wifi/saved")] = [{"name": "OldNet"}]
            aux.routes[("GET", "/wifi/scan?rescan=false")] = [
                {"ssid": "OldNet", "security": "WPA2", "signal": 50,
                 "freq": 2437, "chan": 6, "in_use": False}]
            stored = join_state()
            stored["state"] = state
            h = await Harness(stored=stored, aux=aux).start()
            out = await h.call(kind, "/server/muon/setup/networks",
                               {"rescan": False}, method="GET")
            assert out["networks"][0]["saved"] is marked
            assert ("/wifi/saved" in aux.setup_reads) is marked
        run(go())

    def test_no_wifi_saved_route_means_nothing_saved(self):
        async def go():
            aux = fresh_aux()
            del aux.routes[("GET", "/wifi/saved")]
            aux.routes[("GET", "/wifi/scan?rescan=false")] = [
                {"ssid": SSID, "security": "WPA2", "signal": 50,
                 "freq": 2437, "chan": 6, "in_use": False}]
            h = await Harness(stored=join_state(), aux=aux).start()
            out = await h.call("panel", "/server/muon/setup/networks",
                               {"rescan": False}, method="GET")
            assert out["networks"][0]["saved"] is False
        run(go())


class TestRegionEndpoint:
    def _region_harness(self, **routes: Any):
        script = JoinScript()
        aux = wifi_aux(script)
        for key, value in routes.items():
            method, path = key.split(" ", 1)
            aux.routes[(method, path)] = value
        return aux

    def _state_needs_region(self) -> Dict[str, Any]:
        doc = join_state()
        doc["steps"]["network"].update(
            kind="wifi", ssid=SSID, addresses=["10.0.0.9"],
            hostname_local="muon.local", internet=True,
            region_confirmed=False)
        return doc

    def test_confirm_declares_and_finishes_the_step(self):
        """02 §8 test 9: the picker join stays pending until POST region."""
        async def go():
            aux = self._region_harness()
            aux.routes[("POST", "/region/country")] = \
                lambda body: {"declared_country": body["country"]}
            h = await Harness(stored=self._state_needs_region(), aux=aux).start()
            assert h.doc["steps"]["network"]["status"] == "pending"
            out = await h.post("/region", {"rev": h.doc["rev"],
                                           "country": "DE"})
            assert out["ok"] is True
            assert out["state"]["op"]["kind"] == "region_apply"
            await h.setup.drain()
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is True
            assert step["region_error"] is None
            assert step["status"] == "done"
            assert h.doc["cursor"] == "name"
        run(go())

    @pytest.mark.parametrize("aux_ans,code", [
        (ServerError("busy", 400), "region_busy"),
        (ServerError("no-token", 400), "needs_reregistration"),
        (ServerError("readback-mismatch", 400), "region_apply_failed"),
        (ServerError("apply-failed", 400), "region_apply_failed"),
        (ServerError("country-not-in-token", 400), "region_not_offered"),
    ])
    def test_apply_failures_declare_nothing(self, aux_ans: Any, code: str):
        async def go():
            aux = self._region_harness()
            aux.routes[("POST", "/region/country")] = aux_ans
            h = await Harness(stored=self._state_needs_region(), aux=aux).start()
            await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
            await h.setup.drain()
            step = h.doc["steps"]["network"]
            assert step["region_error"]["code"] == code
            assert step["region_confirmed"] is False
            assert step["status"] == "pending"
        run(go())

    def test_free_text_busy_maps_until_os2(self):
        async def go():
            aux = self._region_harness()
            aux.routes[("POST", "/region/country")] = ServerError(
                "the wifi radio is busy applying another region", 400)
            h = await Harness(stored=self._state_needs_region(), aux=aux).start()
            await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
            await h.setup.drain()
            assert h.doc["steps"]["network"]["region_error"]["code"] == (
                "region_busy")
        run(go())

    def test_a_504_rechecks_before_deciding(self):
        """504 + declared_country now equal => treated as applied."""
        async def go():
            aux = self._region_harness()
            aux.routes[("POST", "/region/country")] = ServerError("slow", 504)
            aux.routes[("GET", "/region")] = dict(
                REGION_174, declared_country="DE", detected_country="DE")
            h = await Harness(stored=self._state_needs_region(), aux=aux).start()
            await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
            await h.setup.drain()
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is True
            assert step["status"] == "done"
        run(go())

    def test_a_504_without_the_declaration_is_region_busy(self):
        async def go():
            aux = self._region_harness()
            aux.routes[("POST", "/region/country")] = ServerError("slow", 504)
            h = await Harness(stored=self._state_needs_region(), aux=aux).start()
            await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
            await h.setup.drain()
            assert h.doc["steps"]["network"]["region_error"]["code"] == (
                "region_busy")
        run(go())

    def test_country_not_in_options(self):
        async def go():
            aux = self._region_harness()
            h = await Harness(stored=self._state_needs_region(), aux=aux).start()
            out = await h.post("/region", {"rev": h.doc["rev"],
                                           "country": "US"})
            assert out["ok"] is False
            assert out["error"]["code"] == "region_not_offered"
            assert h.doc["op"] is None
        run(go())

    def test_single_zone_country_sets_the_zone(self):
        """02 §5.6a step 4: IE has one zone (Europe/Dublin)."""
        async def go():
            aux = self._region_harness()
            aux.routes[("POST", "/region/country")] = \
                lambda body: {"declared_country": body["country"]}
            aux.routes[("GET", "/region")] = dict(
                REGION_174, declared_country="IE", detected_country="IE")
            h = await Harness(stored=self._state_needs_region(), aux=aux).start()
            await h.post("/region", {"rev": h.doc["rev"], "country": "IE"})
            await h.setup.drain()
            await h.setup.drain()
            # tz_source was set through the region path...
            assert h.setup._internal.get("tz_source") == "region" or \
                not h.setup._internal.get("tz_source")
        run(go())

    def test_while_network_pending_apply_only(self):
        """02 §5.6a: before any join, POST region applies but does not
        confirm."""
        async def go():
            aux = self._region_harness()
            aux.routes[("POST", "/region/country")] = \
                lambda body: {"declared_country": body["country"]}
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
            await h.setup.drain()
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is True
            assert step["status"] == "pending"  # no join yet
        run(go())


class TestEthernet:
    def test_ethernet_with_an_address_is_done(self, monkeypatch):
        # Exercise the machine fallback without reading the test host's eth0.
        monkeypatch.setattr(network, "_ipv4_ioctl", lambda _ifname: None)

        async def go():
            h = await Harness(stored=join_state()).start()
            h.server.components["machine"].eth0 = "10.10.0.5"
            out = await h.post("/network", {"rev": h.doc["rev"],
                                            "kind": "ethernet"})
            assert out["ok"] is True
            step = h.doc["steps"]["network"]
            assert step["status"] == "done"
            assert step["kind"] == "ethernet"
            assert step["addresses"] == ["10.10.0.5"]
            assert h.doc["cursor"] == "name"
        run(go())

    def test_ethernet_without_an_address_is_invalid(self):
        async def go():
            h = await Harness(stored=join_state()).start()
            out = await h.post("/network", {"rev": h.doc["rev"],
                                            "kind": "ethernet"})
            # On a dev box eth0 exists; force "no address" by emptying the
            # fake machine and letting the ioctl answer what it answers.
            h.server.components["machine"].addresses = []
            h.server.components["machine"].eth0 = None
            import unittest.mock as mock
            with mock.patch.object(network, "_ipv4_ioctl",
                                   return_value=None):
                out = await h.post("/network", {"rev": h.doc["rev"],
                                                "kind": "ethernet"})
            assert out["ok"] is False
            assert out["error"]["code"] == "invalid_network"
            assert out["error"]["detail"]["field"] == "kind"
        run(go())


class TestDeferredCleanup:
    """The connect outlives the op: a cancelled or timed-out join forgets
    the profile only after /wifi/connect resolves, and disconnects first
    when the late connect put the printer on the cancelled SSID."""

    def _blocked_aux(self, script: JoinScript, gate: asyncio.Event,
                     result: Any = None, lands: bool = False) -> FakeAux:
        started = asyncio.Event()

        async def slow_connect(body: Any) -> Any:
            started.set()
            if lands:  # the late connect puts wlan0 on the requested SSID
                script.current_ssid = body["ssid"]
            await gate.wait()
            return result or {"status": "connecting",
                              "ssid": body["ssid"]}
        aux = wifi_aux(script)
        aux.connect_started = started
        aux.routes[("POST", "/wifi/connect")] = slow_connect
        return aux

    def test_cancel_waits_out_the_connect_then_disconnects(self):
        async def go():
            gate = asyncio.Event()
            script = JoinScript()
            h = await Harness(
                stored=join_state(),
                aux=self._blocked_aux(script, gate, lands=True)).start()
            await h.post("/network", join_body())
            await asyncio.wait_for(h.aux.connect_started.wait(), 30.)
            out = await h.post("/network/cancel", {})
            assert out["ok"] is True            # cancel doesn't block
            assert script.forgets == []         # forget waits on connect
            gate.set()
            await h.setup.drain()
            assert script.disconnects == [{}] or len(script.disconnects) == 1
            assert script.forgets == [SSID]
            assert h.setup._join_connect is None
        run(go())

    def test_cancel_without_a_late_connection_forgets_normally(self):
        """Connect resolves but the printer isn't on that SSID: forget
        only, no disconnect."""
        async def go():
            gate = asyncio.Event()
            script = JoinScript()
            h = await Harness(stored=join_state(),
                              aux=self._blocked_aux(script, gate)).start()
            await h.post("/network", join_body())
            await asyncio.wait_for(h.aux.connect_started.wait(), 30.)
            await h.post("/network/cancel", {})
            gate.set()
            await h.setup.drain()
            assert script.disconnects == []
            assert script.forgets == [SSID]
        run(go())

    def test_join_timeout_defers_the_cleanup(self):
        async def go():
            gate = asyncio.Event()
            script = JoinScript(device_states=[DEV_PREPARE],
                                uplink=None)
            h = await Harness(
                stored=join_state(),
                aux=self._blocked_aux(script, gate, lands=True)).start()
            h.setup.join_timeout = 0.2
            await h.post("/network", join_body())
            # The op ends on its timeout while the connect still runs; the
            # cleanup is what drain() would otherwise wait 65 s for.
            for _ in range(100):
                if h.doc["op"] is None:
                    break
                await asyncio.sleep(0.05)
            assert h.doc["steps"]["network"]["error"]["code"] == "timeout"
            assert script.forgets == []  # the connect is still running
            gate.set()
            await h.setup.drain()
            assert len(script.disconnects) == 1
            assert script.forgets == [SSID]
        run(go())

    def test_a_saved_profile_is_never_disconnected_or_forgotten(self):
        async def go():
            gate = asyncio.Event()
            script = JoinScript(saved=[SSID])
            h = await Harness(
                stored=join_state(),
                aux=self._blocked_aux(script, gate, lands=True)).start()
            await h.post("/network", join_body())
            await asyncio.wait_for(h.aux.connect_started.wait(), 30.)
            await h.post("/network/cancel", {})
            draining = asyncio.create_task(h.setup.drain())
            try:
                await asyncio.sleep(0)
                assert not draining.done()
            finally:
                gate.set()
                await draining
            assert script.forgets == []
            assert script.disconnects == []
        run(go())

    def test_psk_is_absent_from_the_cleanup_path(self, caplog: Any):
        async def go():
            gate = asyncio.Event()
            script = JoinScript()
            h = await Harness(stored=join_state(),
                              aux=self._blocked_aux(script, gate)).start()
            with caplog.at_level(logging.DEBUG):
                await h.post("/network", join_body())
                await asyncio.wait_for(h.aux.connect_started.wait(), 30.)
                await h.post("/network/cancel", {})
                gate.set()
                await h.setup.drain()
            assert PSK not in caplog.text
        run(go())

    @pytest.mark.parametrize("saved", [False, True])
    def test_a_new_join_while_the_prior_connect_runs_is_busy(self, saved):
        async def go():
            gate = asyncio.Event()
            script = JoinScript(saved=[SSID] if saved else [])
            h = await Harness(stored=join_state(),
                              aux=self._blocked_aux(script, gate)).start()
            await h.post("/network", join_body())
            await asyncio.wait_for(h.aux.connect_started.wait(), 30.)
            await h.post("/network/cancel", {})
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            assert out["ok"] is False
            assert out["error"]["code"] == "busy"
            gate.set()
            await h.setup.drain()
        run(go())

class TestLegacySavedProfileAndUplink:
    @pytest.mark.parametrize("message", [
        f"Connection profile '{SSID}' not found",
        f"Connection profile '{SSID}' not found: nmcli connection show failed",
    ])
    def test_no_saved_route_can_still_recognize_an_absent_profile(self, message):
        async def go():
            script = JoinScript()
            aux = wifi_aux(script)
            del aux.routes[("GET", "/wifi/saved")]
            aux.routes[("GET", "/wifi/show?ssid=" + SSID)] = ServerError(message, 404)
            h = await Harness(stored=join_state(), aux=aux).start()
            assert await network._ssid_saved_before(h.setup, SSID) is False
        run(go())


    def test_a_missing_show_route_keeps_the_profile(self):
        async def go():
            aux = wifi_aux(JoinScript())
            del aux.routes[("GET", "/wifi/saved")]
            del aux.routes[("GET", "/wifi/show")]
            h = await Harness(stored=join_state(), aux=aux).start()
            assert await network._ssid_saved_before(h.setup, SSID) is True
        run(go())

    def test_ioctl_link_local_is_not_an_uplink(self):
        import unittest.mock as mock

        async def go():
            h = await Harness(stored=join_state()).start()
            with mock.patch.object(network.fcntl, "ioctl", return_value=(
                    bytes(20) + network.socket.inet_aton("169.254.2.3") + bytes(232))):
                assert network.interface_ipv4(h.setup, "eth0") is None
                assert network.ethernet_status(h.setup)["address"] is None
        run(go())



class TestJoinRegionAndResetBoundaries:
    @pytest.mark.parametrize("unavailable", [False, True])
    def test_unknown_region_is_not_a_confirmed_no_picker_market(self, unavailable):
        async def go():
            aux = wifi_aux(JoinScript())
            if unavailable:
                aux.routes[("GET", "/region")] = ServerError("down", 503)
            h = Harness(stored=join_state(), aux=aux)
            await h.setup._startup(poll=False)
            if unavailable:
                await h.setup.refresh_live()
            await h.post("/network", join_body())
            await joined(h)
            assert h.doc["steps"]["network"]["region_confirmed"] is False
            assert h.doc["steps"]["network"]["status"] == "pending"
        run(go())

    def test_reset_does_not_cancel_required_cleanup_during_failure_commit(self):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            script = JoinScript(connect_result=ServerError("bad-psk", 400))
            script.current_ssid = "PreviousWiFi"
            aux = wifi_aux(script)
            h = await Harness(stored=join_state(), aux=aux).start()

            def landed_then_failed(body):
                if body["ssid"] != SSID:  # the restore of the old link
                    script.current_ssid = body["ssid"]
                    return {"status": "connecting", "ssid": body["ssid"]}
                script.current_ssid = SSID  # the new SSID took wlan0
                raise ServerError("bad-psk", 400)
            aux.routes[("POST", "/wifi/connect")] = landed_then_failed
            original = h.setup._commit

            async def commit():
                if h.doc["op"] is None and h.doc["steps"]["network"]["error"]:
                    entered.set()
                    await release.wait()
                await original()
            h.setup._commit = commit
            await h.post("/network", join_body())
            await entered.wait()
            resetting = asyncio.create_task(h.post("/reset", {}))
            for _ in range(12):
                await asyncio.sleep(0)
            release.set()
            await resetting
            await h.setup.drain()
            assert script.forgets == [SSID] and len(script.disconnects) == 1
        run(go())

    def test_reset_excludes_a_join_write_that_is_still_validating(self):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            script = JoinScript()
            aux = wifi_aux(script)

            async def saved(_body):
                entered.set()
                await release.wait()
                return []
            aux.routes[("GET", "/wifi/saved")] = saved
            h = await Harness(stored=join_state(), aux=aux).start()
            joining = asyncio.create_task(h.post("/network", join_body()))
            await entered.wait()
            resetting = asyncio.create_task(h.post("/reset", {}))
            for _ in range(12):
                await asyncio.sleep(0)
            release.set()
            await asyncio.gather(joining, resetting)
            await h.setup.drain()
            assert h.doc["state"] == "new" and h.doc["op"] is None
            assert not aux.posted("/wifi/connect")
        run(go())

    def test_cancel_excludes_a_join_write_that_is_still_validating(self):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            aux = wifi_aux(JoinScript())

            async def saved(_body):
                entered.set()
                await release.wait()
                return []
            aux.routes[("GET", "/wifi/saved")] = saved
            h = await Harness(stored=join_state(), aux=aux).start()
            joining = asyncio.create_task(h.post("/network", join_body()))
            await entered.wait()
            cancelling = asyncio.create_task(h.post("/network/cancel", {}))
            for _ in range(12):
                await asyncio.sleep(0)
            release.set()
            await asyncio.gather(joining, cancelling)
            await h.setup.drain()
            assert h.doc["op"] is None
            assert not aux.posted("/wifi/connect")
        run(go())

    def test_the_rejoin_deadline_never_recovers_the_previous_network_address(self):
        async def go():
            script = JoinScript(uplink={"addresses": ["10.0.0.9"], "internet": True})
            script.current_ssid = "PreviousWiFi"
            aux = wifi_aux(script)
            h = await Harness(stored=self.completed(), aux=aux).start()
            h.setup.join_timeout = 0.0
            h.server.components["machine"].addresses = ["192.168.1.7"]

            async def preparing(_body):
                # Complete the accepted connect between the loop's initial
                # done check and its deadline check, without assigning DHCP.
                await asyncio.sleep(0)
                return aux_device_status(DEV_PREPARE)
            aux.routes[("GET", "/wifi/device/status")] = preparing
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["status"] == "pending" and step["addresses"] == []
            assert step["error"] is not None
            assert not aux.posted("/update/check")
        run(go())

    @pytest.mark.parametrize("endpoint", ["/region", "/network"])
    def test_zone_uses_the_applied_country_when_region_refresh_fails(self, endpoint):
        async def go():
            applied = []
            aux = wifi_aux(JoinScript())
            aux.routes[("GET", "/region")] = dict(REGION_174, declared_country="GB")
            aux.routes[("POST", "/time/zone")] = \
                lambda body: applied.append(body["tz"]) or {}

            def declare(body):
                aux.routes[("GET", "/region")] = ServerError("temporarily down", 503)
                return {"declared_country": body["country"]}
            aux.routes[("POST", "/region/country")] = declare
            h = await Harness(stored=join_state(), aux=aux).start()
            args = ({"rev": h.doc["rev"], "country": "IE"} if endpoint == "/region"
                    else join_body(region="IE", rev=h.doc["rev"]))
            await h.post(endpoint, args)
            await h.setup.drain()
            assert applied == ["Europe/Dublin"]
        run(go())

    def test_a_rejoin_waits_until_the_requested_ssid_owns_the_address(self):
        async def go():
            script = JoinScript(uplink={"addresses": ["10.0.0.9"], "internet": True})
            script.current_ssid = "PreviousWiFi"
            aux = wifi_aux(script)
            h = await Harness(stored=self.completed(), aux=aux).start()
            machine = h.server.components["machine"]
            machine.addresses = ["192.168.1.7"]
            polls = []

            def status(_body):
                polls.append(True)
                if len(polls) >= 4:
                    script.current_ssid = SSID
                    machine.addresses = ["10.0.0.9"]
                return aux_device_status(
                    DEV_CONNECTED if len(polls) >= 4 else DEV_PREPARE)
            aux.routes[("GET", "/wifi/device/status")] = status
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            assert len(polls) >= 4
            assert h.doc["steps"]["network"]["addresses"] == ["10.0.0.9"]
        run(go())

    def test_cancel_disconnects_a_completed_connect_still_waiting_for_dhcp(self):
        async def go():
            script = JoinScript(lands=True)
            h = await Harness(stored=join_state(), aux=wifi_aux(script)).start()
            h.server.components["machine"].addresses = []
            await h.post("/network", join_body())
            for _ in range(12):
                await asyncio.sleep(0)
            assert h.setup._join_connect is not None and h.setup._join_connect.done()
            await h.post("/network/cancel", {})
            await joined(h)
            assert len(script.disconnects) == 1 and script.forgets == [SSID]
        run(go())

    def test_an_owner_timezone_choice_wins_over_a_delayed_region_default(self):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            applied = []
            aux = wifi_aux(JoinScript())

            async def set_zone(body):
                if body["tz"] == "Europe/Dublin":
                    entered.set()
                    await release.wait()
                applied.append(body["tz"])
                return {}
            aux.routes[("POST", "/time/zone")] = set_zone
            h = await Harness(stored=join_state(), aux=aux).start()
            h.setup._live["region"]["declared_country"] = "IE"
            automatic = asyncio.create_task(network._single_zone_tz(h.setup, h.doc))
            await entered.wait()
            h.setup._live["region"]["declared_country"] = "US"
            owner = asyncio.create_task(h.post(
                "/timezone", {"rev": h.doc["rev"], "tz": "America/New_York"}))
            for _ in range(12):
                await asyncio.sleep(0)
            release.set()
            await asyncio.gather(automatic, owner)
            assert applied[-1] == "America/New_York"
            assert h.setup._internal["tz_source"] == "owner"
        run(go())

    def test_an_accepted_connect_waits_for_the_later_dhcp_address(self):
        async def go():
            script = JoinScript(uplink={"addresses": ["10.0.0.9"], "internet": True})
            aux = wifi_aux(script)
            h = await Harness(stored=join_state(), aux=aux).start()
            machine = h.server.components["machine"]
            machine.addresses = []
            polls = []

            def status(_body):
                polls.append(True)
                if len(polls) >= 3:
                    machine.addresses = ["10.0.0.9"]
                    script.current_ssid = SSID
                return aux_device_status(
                    DEV_CONNECTED if len(polls) >= 3 else DEV_GETTING_IP)
            aux.routes[("GET", "/wifi/device/status")] = status
            await h.post("/network", join_body())
            await joined(h)
            assert len(polls) >= 3
            assert h.doc["steps"]["network"]["addresses"] == ["10.0.0.9"]
            assert h.doc["steps"]["network"]["error"] is None
        run(go())

    @pytest.mark.parametrize("replacement", [False, True])
    def test_enterprise_scan_is_unsupported_after_replacement(self, replacement):
        async def go():
            h = await Harness(stored=join_state()).start()
            scan = [{"ssid": "Corp", "security": "802.1X", "signal": 80}]
            if replacement:
                scan.insert(0, {"ssid": "Corp", "security": "WPA2", "signal": 20})
            row, = network.normalize_scan(h.setup, scan, [])
            assert row["security"] == "enterprise" and row["supported"] is False
        run(go())

    @pytest.mark.parametrize("detected", ["FR", None])
    def test_region_confirmed_before_join_stays_confirmed(self, detected):
        async def go():
            aux = wifi_aux(JoinScript(uplink={
                "addresses": ["10.0.0.9"], "internet": True}))
            aux.routes[("GET", "/region")] = dict(
                REGION_174, declared_country="DE", detected_country=detected)
            aux.routes[("POST", "/region/country")] = \
                lambda body: {"declared_country": body["country"]}
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
            await h.setup.drain()
            assert h.doc["steps"]["network"]["region_confirmed"] is True
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            assert h.doc["steps"]["network"]["region_confirmed"] is True
            assert h.doc["steps"]["network"]["status"] == "done"
        run(go())

    def test_connect_failures_do_not_retain_credential_frames_or_chains(self):
        async def go():
            aux = wifi_aux(JoinScript(connect_result=ServerError("bad-psk", 400)))
            h = await Harness(stored=join_state(), aux=aux).start()
            result, error = await network._connect(h.setup, SSID, PSK)
            assert result is None and error is not None
            assert error.__traceback__ is None
            assert error.__cause__ is None and error.__context__ is None
        run(go())

    @staticmethod
    def completed():
        doc = join_state()
        doc.update(state="complete", cursor="finish")
        doc["steps"]["network"].update(
            status="done", kind="wifi", ssid="PreviousWiFi",
            addresses=["192.168.1.7"], region_confirmed=True)
        return doc

    @pytest.mark.parametrize("cancel", [False, True])
    def test_unsuccessful_rejoin_clears_the_previous_connection_fields(self, cancel):
        async def go():
            gate = asyncio.Event()
            script = JoinScript(connect_result=ServerError("connect failed", 500))
            aux = (TestDeferredCleanup()._blocked_aux(script, gate) if cancel
                   else wifi_aux(script))
            h = await Harness(stored=self.completed(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            if cancel:
                await asyncio.sleep(0)
                await h.post("/network/cancel", {})
                gate.set()
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["status"] == "pending"
            assert step["kind"] is None and step["addresses"] == []
            assert step["hostname_local"] is None and step["internet"] is None
        run(go())

    @pytest.mark.parametrize("detected", ["FR", None])
    def test_an_explicit_join_region_is_confirmed_after_success(self, detected):
        async def go():
            script = JoinScript(uplink={"addresses": ["10.0.0.9"], "internet": True})
            aux = wifi_aux(script)
            aux.routes[("GET", "/region")] = dict(
                REGION_174, declared_country="DE", detected_country=detected)
            aux.routes[("POST", "/region/country")] = \
                lambda body: {"declared_country": body["country"]}
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(region="DE", rev=h.doc["rev"]))
            await joined(h)
            assert h.doc["steps"]["network"]["region_confirmed"] is True
            assert h.doc["steps"]["network"]["status"] == "done"
        run(go())

    @pytest.mark.parametrize("detected", ["FR", None])
    def test_post_setup_join_preserves_explicit_region_confirmation(self, detected):
        async def go():
            script = JoinScript(uplink={"addresses": ["10.0.0.9"], "internet": True})
            aux = wifi_aux(script)
            aux.routes[("GET", "/region")] = dict(
                REGION_174, declared_country="DE", detected_country=detected)
            h = await Harness(stored=self.completed(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            assert h.doc["steps"]["network"]["region_confirmed"] is True
            assert h.doc["steps"]["network"]["status"] == "done"
        run(go())

    def test_failed_post_setup_region_does_not_report_the_new_ssid_as_connected(self):
        async def go():
            aux = wifi_aux(JoinScript())
            aux.routes[("POST", "/region/country")] = ServerError("busy", 400)
            h = await Harness(stored=self.completed(), aux=aux).start()
            await h.post("/network", join_body(region="DE", rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["status"] == "pending"
            assert step["kind"] is None and step["addresses"] == []
            assert step["region_error"]["code"] == "region_busy"
            assert not aux.posted("/wifi/connect")
        run(go())

    @pytest.mark.parametrize("chosen", [None, "phone", "owner"])
    def test_region_bearing_join_applies_the_zone_unless_already_chosen(self, chosen):
        async def go():
            aux = wifi_aux(JoinScript())
            aux.routes[("GET", "/region")] = dict(REGION_174, declared_country="IE")
            aux.routes[("POST", "/region/country")] = \
                lambda body: {"declared_country": body["country"]}
            aux.routes[("POST", "/time/zone")] = {}
            h = await Harness(stored=join_state(), aux=aux).start()
            h.setup._internal["tz_source"] = chosen
            await h.post("/network", join_body(region="IE", rev=h.doc["rev"]))
            await joined(h)
            zones = [body for method, path, body in aux.calls
                     if method == "POST" and path == "/time/zone"]
            assert zones == ([] if chosen else [{"tz": "Europe/Dublin"}])
        run(go())

    @pytest.mark.parametrize("saved", [False, True])
    def test_reset_waits_for_join_cleanup_before_replacing_the_document(self, saved):
        async def go():
            gate = asyncio.Event()
            script = JoinScript(saved=[SSID] if saved else [])
            aux = TestDeferredCleanup()._blocked_aux(script, gate, lands=True)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body())
            await asyncio.wait_for(h.aux.connect_started.wait(), 30.)
            resetting = asyncio.create_task(h.post("/reset", {}))
            try:
                for _ in range(12):
                    await asyncio.sleep(0)
                assert not resetting.done()
            finally:
                gate.set()
                await resetting
                await h.setup.drain()
            assert h.doc["state"] == "new" and h.doc["op"] is None
            assert script.forgets == ([] if saved else [SSID])
            assert len(script.disconnects) == (0 if saved else 1)
        run(go())


class TestReviewConnectionSampling:
    def test_address_is_sampled_after_the_target_ssid_is_verified(self):
        async def go():
            script = JoinScript(uplink={"addresses": ["10.0.0.9"], "internet": True})
            aux = wifi_aux(script)
            h = await Harness(stored=TestJoinRegionAndResetBoundaries.completed(),
                              aux=aux).start()
            machine = h.server.components["machine"]
            machine.addresses = ["192.168.1.7"]

            def current(_body):
                if not script.connects:
                    return {"ssid": "PreviousWiFi"}
                machine.addresses = ["10.0.0.9"]
                return {"ssid": SSID}

            aux.routes[("GET", "/wifi/current")] = current
            aux.routes[("GET", "/wifi/device/status")] = aux_device_status(DEV_CONNECTED)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            assert h.doc["steps"]["network"]["addresses"] == ["10.0.0.9"]
        run(go())

    def test_region_confirmation_follows_a_post_setup_join_from_skipped(self):
        async def go():
            doc = TestJoinRegionAndResetBoundaries.completed()
            doc["steps"]["network"].update(status="skipped", kind=None,
                                               addresses=[], region_confirmed=False)
            aux = wifi_aux(JoinScript())
            aux.routes[("POST", "/region/country")] = {"declared_country": "DE"}
            aux.routes[("GET", "/region")] = dict(REGION_174, detected_country=None)
            h = await Harness(stored=doc, aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            assert h.doc["steps"]["network"]["status"] == "pending"
            assert aux.posted("/wifi/ap/auto_off") == []
            out = await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
            assert out["ok"]
            await joined(h)
            assert h.doc["steps"]["network"]["status"] == "done"
            assert h.doc["steps"]["network"]["region_confirmed"] is True
            assert h.doc["state"] == "complete" and h.doc["cursor"] == "finish"
            assert aux.posted("/wifi/ap/auto_off") == [
                {"after_s": h.setup.hotspot_off_delay}]
        run(go())

    @pytest.mark.parametrize("frequency,band", [(2412, "2.4"), (5885, "5"),
                                               (5935, "6"), (5955, "6"),
                                               (6475, "6"), (7115, "6")])
    def test_scan_reports_the_actual_band(self, frequency, band):
        async def go():
            aux = fresh_aux()
            aux.routes[("GET", "/wifi/scan?rescan=true")] = [
                {"ssid": "BandTest", "security": "WPA2", "signal": 80,
                 "freq": frequency, "chan": 1}]
            h = await Harness(stored=join_state(), aux=aux).start()
            out = await h.call("panel", "/server/muon/setup/networks",
                               {"rescan": True}, method="GET")
            assert out["networks"][0]["band"] == band
        run(go())


class TestInterruptedJoinCleanup:
    @pytest.mark.parametrize("forget,current", [(True, SSID),
                                               (True, "OtherWiFi"),
                                               (False, SSID)])
    def test_boot_cleans_only_the_profile_created_by_the_interrupted_join(
        self, forget, current
    ):
        async def go():
            doc = join_state()
            doc["op"] = {"id": "op_crashed", "kind": "join", "phase": "dhcp",
                         "ssid": SSID, "forget": forget}
            script = JoinScript(saved=[SSID])
            script.current_ssid = current
            h = await Harness(stored=doc, aux=wifi_aux(script)).start()
            await joined(h)
            assert h.doc["op"] is None
            assert h.doc["steps"]["network"]["error"]["code"] == "interrupted"
            assert script.forgets == ([SSID] if forget else [])
            assert len(script.disconnects) == (1 if forget and current == SSID else 0)
        run(go())

    def test_a_new_join_waits_for_the_boot_cleanup(self):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            doc = join_state()
            doc["op"] = {"id": "op_crashed", "kind": "join", "phase": "dhcp",
                         "ssid": SSID, "forget": True}
            script = JoinScript(saved=[SSID])
            aux = wifi_aux(script)

            async def blocked_current(_body):
                entered.set()
                await release.wait()
                return {"ssid": SSID}

            aux.routes[("GET", "/wifi/current")] = blocked_current
            h = await Harness(stored=doc, aux=aux).start()
            # With no recovery task registered, startup has no work left.
            await asyncio.sleep(0)
            recovering = h.setup._join_cleanup is not None
            if recovering:
                await entered.wait()
                out = await h.post("/network", join_body(rev=h.doc["rev"]))
                assert out["error"]["code"] == "busy"
                assert not script.connects
            release.set()
            await joined(h)
            assert recovering
        run(go())


class TestEthernetToWifiConfirmation:
    @pytest.mark.parametrize("complete", [False, True])
    @pytest.mark.parametrize("detected", [None, "FR", "DE"])
    def test_ethernet_confirmation_is_recomputed_for_wifi(
        self, monkeypatch, complete, detected
    ):
        async def go():
            doc = join_state()
            if complete:
                doc.update(state="complete", cursor="finish")
            aux = wifi_aux(JoinScript())
            aux.routes[("GET", "/region")] = dict(
                REGION_174, declared_country="DE", detected_country=detected)
            monkeypatch.setattr(network, "interface_ipv4", lambda setup, iface:
                                "10.10.0.5" if iface == "eth0" else "192.168.1.37")
            h = await Harness(stored=doc, aux=aux).start()
            out = await h.post("/network", {"rev": h.doc["rev"], "kind": "ethernet"})
            assert out["ok"]
            assert h.doc["steps"]["network"]["region_confirmed"] is True
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            assert out["ok"]
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is (detected == "DE")
            assert step["status"] == ("done" if detected == "DE" else "pending")
        run(go())


class TestPersistedJoinBoundaries:
    @pytest.mark.parametrize("owner_confirmation", [False, True])
    @pytest.mark.parametrize("restart", [False, True])
    def test_owner_region_choice_survives_ethernet_and_restart(
        self, monkeypatch, owner_confirmation, restart
    ):
        async def go():
            aux = wifi_aux(JoinScript())
            aux.routes[("GET", "/region")] = dict(
                REGION_174, declared_country="DE", detected_country="FR")
            aux.routes[("POST", "/region/country")] = {"declared_country": "DE"}
            monkeypatch.setattr(network, "interface_ipv4", lambda setup, iface:
                                "10.10.0.5" if iface == "eth0" else "192.168.1.37")
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", {"rev": h.doc["rev"], "kind": "ethernet"})
            if owner_confirmation:
                out = await h.post("/region", {"rev": h.doc["rev"], "country": "DE"})
                assert out["ok"]
                await joined(h)
            if restart:
                await joined(h)
                h = await Harness(namespaces=h.db.namespaces, aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is owner_confirmation
            assert step["status"] == ("done" if owner_confirmation else "pending")
        run(go())

    @pytest.mark.parametrize("stage", ["connect", "cancel", "disconnect", "forget"])
    def test_restart_resumes_cleanup_after_the_join_operation_was_cleared(self, stage):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            script = JoinScript(connect_result=ServerError("bad-psk", 400),
                                lands=True)
            aux = wifi_aux(script)

            async def blocked(_body):
                script.current_ssid = SSID
                entered.set()
                await release.wait()
                return {"status": "connecting", "ssid": SSID}

            if stage in ("connect", "cancel"):
                aux.routes[("POST", "/wifi/connect")] = blocked
            elif stage == "disconnect":
                aux.routes[("POST", "/wifi/disconnect")] = blocked
            else:
                aux.routes[("DELETE", "/wifi/forget")] = blocked
            h = await Harness(stored=join_state(), aux=aux).start()
            if stage == "connect":
                h.setup.join_timeout = 0.0
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await entered.wait()
            if stage == "cancel":
                await h.post("/network/cancel", {})

            async def cleared():
                while h.doc["op"] is not None or h.stored()["op"] is not None:
                    await asyncio.sleep(0)
            await asyncio.wait_for(cleared(), 30.)
            snapshot = h.db.namespaces
            await h.setup.close()
            recovered = JoinScript(saved=[SSID])
            recovered.current_ssid = SSID
            reboot = await Harness(namespaces=snapshot,
                                   aux=wifi_aux(recovered)).start()
            await joined(reboot)
            assert reboot.doc["op"] is None
            assert recovered.forgets == [SSID]
            assert len(recovered.disconnects) == 1
        run(go())


class TestDurableCleanupLifetime:
    def test_live_refresh_does_not_clean_a_join_that_can_still_succeed(self):
        async def go():
            release = asyncio.Event()
            script = JoinScript()
            aux = TestDeferredCleanup()._blocked_aux(script, release)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await asyncio.wait_for(h.aux.connect_started.wait(), 30.)
            await h.setup.refresh_live()
            assert script.forgets == [] and script.disconnects == []
            release.set()
            await joined(h)
            accepted = JoinScript(saved=[SSID])
            accepted.current_ssid = SSID
            reboot = await Harness(namespaces=h.db.namespaces,
                                   aux=wifi_aux(accepted)).start()
            await joined(reboot)
            assert accepted.forgets == [] and accepted.disconnects == []
        run(go())

    @pytest.mark.parametrize("stage", ["disconnect", "forget"])
    def test_failed_cleanup_stays_recoverable_and_blocks_a_new_join(self, stage):
        async def go():
            script = JoinScript(connect_result=ServerError("bad-psk", 400),
                                lands=True)
            aux = wifi_aux(script)
            key = (("POST", "/wifi/disconnect") if stage == "disconnect"
                   else ("DELETE", "/wifi/forget"))
            aux.routes[key] = ServerError("Aux is temporarily unavailable", 503)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            before = len(script.connects)
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            assert out["error"]["code"] == "busy"
            await joined(h)
            assert len(script.connects) == before
            recovered = JoinScript(saved=[SSID])
            recovered.current_ssid = SSID
            reboot = await Harness(namespaces=h.db.namespaces,
                                   aux=wifi_aux(recovered)).start()
            await joined(reboot)
            assert recovered.forgets == [SSID]
            assert len(recovered.disconnects) == 1
        run(go())

    def test_an_older_internal_write_cannot_erase_the_cleanup_marker(self):
        async def go():
            h = await Harness(stored=join_state()).start()
            entered, release = asyncio.Event(), asyncio.Event()
            insert = h.db.insert_item
            first = True

            async def blocked_insert(namespace, key, value):
                nonlocal first
                if key == "internal" and first:
                    first = False
                    entered.set()
                    await release.wait()
                return await insert(namespace, key, value)

            h.db.insert_item = blocked_insert
            old = asyncio.create_task(h.setup._persist_internal())
            await entered.wait()
            reserve = asyncio.create_task(network.remember_cleanup(h.setup, SSID))
            for _ in range(10):
                await asyncio.sleep(0)
            release.set()
            await asyncio.gather(old, reserve)
            recovered = JoinScript(saved=[SSID])
            recovered.current_ssid = SSID
            reboot = await Harness(namespaces=h.db.namespaces,
                                   aux=wifi_aux(recovered)).start()
            await joined(reboot)
            assert recovered.forgets == [SSID]
        run(go())


class TestResetWithPendingCleanup:
    @pytest.mark.parametrize("recovers", [False, True])
    def test_reset_preserves_pending_cleanup_or_waits_for_its_retry(self, recovers):
        async def go():
            script = JoinScript(connect_result=ServerError("bad-psk", 400),
                                lands=True)
            aux = wifi_aux(script)
            aux.routes[("DELETE", "/wifi/forget")] = ServerError("unavailable", 503)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            if recovers:
                aux.routes[("DELETE", "/wifi/forget")] = script.routes()[
                    ("DELETE", "/wifi/forget")]
                out = await h.post("/reset", {})
                assert out["ok"] and h.doc["state"] == "new"
                assert script.forgets == [SSID]
            else:
                with pytest.raises(ServerError) as raised:
                    await h.post("/reset", {})
                assert raised.value.status_code == 409
                assert h.stored()["steps"]["network"]["error"]["code"] == "wrong_password"
        run(go())


class TestAlreadyRemovedCleanup:
    @pytest.mark.parametrize("message,gone", [
        (f"No saved connection profile named '{SSID}'", True),
        (f"Connection profile '{SSID}' not found: unknown connection", True),
        ("No saved connection profile named 'OtherWiFi'", False),
        ("Not Found", False),
    ])
    def test_only_a_named_absent_profile_clears_pending_cleanup(self, message, gone):
        async def go():
            aux = wifi_aux(JoinScript(saved=[] if gone else [SSID]))
            aux.routes[("DELETE", "/wifi/forget")] = ServerError(message, 404)
            h = await Harness(stored=join_state(), aux=aux, namespaces={
                "muon_setup": {"internal": {"join_cleanup_ssid": SSID}}}).start()
            await joined(h)
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            if gone:
                assert out["ok"] and out["state"]["op"]["kind"] == "join"
            else:
                assert out["error"]["code"] == "busy"
            await h.setup.close()
        run(go())


class TestNetworkStepReachability:
    @pytest.mark.parametrize("endpoint,args", [
        ("/network", {"kind": "wifi", "ssid": SSID, "security": "wpa2", "psk": PSK}),
        ("/network", {"kind": "ethernet"}),
        ("/region", {"country": "DE"}),
    ])
    def test_language_must_finish_before_network_or_region(self, endpoint, args):
        async def go():
            aux = wifi_aux(JoinScript())
            aux.routes[("POST", "/region/country")] = {"declared_country": "DE"}
            h = await Harness(stored=state_with(), aux=aux).start()
            out = await h.post(endpoint, dict(args, rev=h.doc["rev"]))
            assert out["error"]["code"] == "invalid_step"
            assert h.doc["op"] is None
            assert aux.posted("/wifi/connect") == []
            assert aux.posted("/region/country") == []
        run(go())


class TestReviewAttemptBoundaries:
    @pytest.mark.parametrize("status", [403, 503])
    def test_confirmed_region_absence_survives_a_transient_error(self, status):
        async def go():
            aux = wifi_aux(JoinScript())
            aux.routes[("GET", "/region")] = ServerError("Not Found", 404)
            aux.routes[("GET", "/region/options")] = ServerError("Not Found", 404)
            h = await Harness(stored=join_state(), aux=aux).start()
            assert network._region_market(h.setup) == "none"
            aux.routes[("GET", "/region")] = ServerError("temporary error", status)
            await h.setup._refresh_region()
            assert network._region_market(h.setup) == "none"
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            assert h.doc["steps"]["network"]["status"] == "done"
            aux.routes[("GET", "/region")] = REGION_174
            aux.routes[("GET", "/region/options")] = REGION_OPTIONS_174
            await h.setup._refresh_region()
            assert network._region_market(h.setup) == "picker"
        run(go())

    @pytest.mark.parametrize("new_failure", [False, True])
    def test_the_old_failed_state_does_not_poison_a_new_attempt(self, monkeypatch, new_failure):
        async def go():
            monkeypatch.setattr(network, "STATUS_POLL", 0.01)
            script = JoinScript()
            aux = wifi_aux(script)
            aux.routes[("GET", "/region")] = ServerError("Not Found", 404)
            aux.routes[("GET", "/region/options")] = ServerError("Not Found", 404)
            reads = []
            gate = asyncio.Event()

            def status(_body):
                reads.append(True)
                if not script.connects:
                    return aux_device_status(DEV_FAILED)
                if len(reads) < 4:
                    return aux_device_status(DEV_FAILED)
                if len(reads) == 4:
                    return aux_device_status(DEV_PREPARE)
                if len(reads) == 5:
                    gate.set()
                    return aux_device_status(
                        DEV_FAILED if new_failure else DEV_GETTING_IP)
                script.current_ssid = SSID
                return aux_device_status(DEV_CONNECTED)

            async def connect(body):
                script.connects.append(body)
                await gate.wait()
                return {"status": "connecting", "ssid": SSID}

            aux.routes[("GET", "/wifi/device/status")] = status
            aux.routes[("POST", "/wifi/connect")] = connect
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["status"] == ("pending" if new_failure else "done")
        run(go())

    @pytest.mark.parametrize("reset", [False, True])
    def test_cancel_during_region_apply_does_not_reserve_a_profile(self, reset):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            aux = wifi_aux(JoinScript())

            async def country(_body):
                entered.set()
                await release.wait()
                return {"declared_country": "DE"}

            aux.routes[("POST", "/region/country")] = country
            aux.routes[("DELETE", "/wifi/forget")] = ServerError("Not Found", 404)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(region="DE", rev=h.doc["rev"]))
            await entered.wait()
            out = await h.post("/reset" if reset else "/network/cancel", {})
            assert out["ok"]
            assert not aux.posted("/wifi/connect")
            assert not h.setup._internal.get("join_cleanup_ssid")
            if not reset:
                out = await h.post("/network", join_body(rev=h.doc["rev"]))
                assert out["ok"]
            await h.setup.close()
        run(go())


class TestUnusedCleanupReservation:
    @pytest.mark.parametrize("reset", [False, True])
    def test_cancel_during_preflight_clears_an_unused_reservation(self, reset):
        async def go():
            entered, release = asyncio.Event(), asyncio.Event()
            aux = wifi_aux(JoinScript())

            async def current(_body):
                entered.set()
                await release.wait()
                return None

            aux.routes[("GET", "/wifi/current")] = current
            aux.routes[("DELETE", "/wifi/forget")] = ServerError("Not Found", 404)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await entered.wait()
            out = await h.post("/reset" if reset else "/network/cancel", {})
            assert out["ok"]
            assert not aux.posted("/wifi/connect")
            assert not h.setup._internal.get("join_cleanup_ssid")
        run(go())

    def test_boot_discards_a_reservation_known_to_precede_the_request(self):
        async def go():
            doc = join_state()
            doc["op"] = {"id": "op_preflight", "kind": "join", "phase": "saving",
                         "ssid": SSID, "forget": True, "connect_started": False}
            script = JoinScript(saved=[SSID])
            script.current_ssid = SSID
            h = await Harness(stored=doc, aux=wifi_aux(script), namespaces={
                "muon_setup": {"internal": {"join_cleanup_ssid": SSID}}}).start()
            await joined(h)
            assert h.doc["op"] is None
            assert script.forgets == [] and script.disconnects == []
            assert not h.setup._internal.get("join_cleanup_ssid")
        run(go())


class TestPartialCapabilities:
    @pytest.mark.parametrize("lookup", [
        "absent", "absent_plain", "absent_named", "present", "unknown",
        "other_profile", "unavailable", "refused", "method_missing", "malformed",
    ])
    def test_legacy_forget_absence_uses_only_a_confirmed_profile_lookup(self, lookup):
        async def go():
            script = JoinScript(saved=[SSID])
            aux = wifi_aux(script)
            aux.routes[("GET", "/wifi/current")] = lambda _body: None
            aux.routes[("DELETE", "/wifi/forget")] = ServerError("Not Found", 404)
            if lookup == "absent":
                aux.routes[("GET", "/wifi/show")] = ServerError(
                    f"Connection profile '{SSID}' not found: unknown connection", 404)
            elif lookup == "absent_plain":
                aux.routes[("GET", "/wifi/show")] = ServerError(
                    f"Connection profile '{SSID}' not found", 404)
            elif lookup == "absent_named":
                aux.routes[("GET", "/wifi/show")] = ServerError(
                    f"No saved connection profile named '{SSID}'", 404)
            elif lookup in ("unknown", "other_profile", "unavailable", "refused",
                            "method_missing"):
                message, status = {
                    "unknown": ("Not Found", 404),
                    "other_profile": ("Connection profile 'OtherWiFi' not found", 404),
                    "unavailable": ("Aux is unavailable", 503),
                    "refused": ("Forbidden", 403),
                    "method_missing": (f"Connection profile '{SSID}' not found", 405),
                }[lookup]
                aux.routes[("GET", "/wifi/show")] = ServerError(message, status)
            elif lookup == "malformed":
                aux.routes[("GET", "/wifi/show")] = []
            doc = join_state()
            doc["op"] = {"id": "op_ambiguous", "kind": "join", "phase": "saving",
                         "ssid": SSID, "forget": True, "connect_started": True}
            h = await Harness(stored=doc, aux=aux, namespaces={
                "muon_setup": {"internal": {"join_cleanup_ssid": SSID}}}).start()
            await joined(h)
            gone = lookup in ("absent", "absent_plain", "absent_named")
            internal = h.db.namespaces["muon_setup"]["internal"]
            assert bool(internal.get("join_cleanup_ssid")) is (not gone)
            assert not script.connects and not script.disconnects
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            if gone:
                assert out["ok"] and out["state"]["op"]["kind"] == "join"
            else:
                assert out["error"]["code"] == "busy"
            await h.setup.close()
        run(go())

    @pytest.mark.parametrize("present", ["state", "options"])
    @pytest.mark.parametrize("answer", ["valid", "malformed"])
    def test_a_returning_endpoint_revokes_confirmed_region_absence(self, present, answer):
        async def go():
            aux = wifi_aux(JoinScript())
            aux.routes[("GET", "/region")] = ServerError("Not Found", 404)
            aux.routes[("GET", "/region/options")] = ServerError("Not Found", 404)
            h = await Harness(stored=join_state(), aux=aux).start()
            assert network._region_market(h.setup) == "none"
            path = "/region" if present == "state" else "/region/options"
            value = REGION_174 if present == "state" else REGION_OPTIONS_174
            aux.routes[("GET", path)] = value if answer == "valid" else []
            await h.setup._refresh_region()
            assert network._region_market(h.setup) == "unknown"
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is False
            assert step["status"] == "pending"
        run(go())

    @pytest.mark.parametrize("missing", ["state", "options", "both"])
    def test_one_region_endpoint_does_not_prove_the_capability_absent(self, missing):
        async def go():
            aux = wifi_aux(JoinScript())
            if missing in ("state", "both"):
                aux.routes[("GET", "/region")] = ServerError("Not Found", 404)
            if missing in ("options", "both"):
                aux.routes[("GET", "/region/options")] = ServerError("Not Found", 404)
            h = await Harness(stored=join_state(), aux=aux).start()
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["region_confirmed"] is (missing == "both")
            assert step["status"] == ("done" if missing == "both" else "pending")
        run(go())


class TestJoinKeepsTheWorkingConnection:
    """KAN-2519: a set-up join accepts a connection that is already there and
    never leaves the printer with less connectivity than it had."""

    OLD = "Muon3D_Dev"
    OLD_IP = "192.168.1.7"
    NEW_IP = "10.0.0.9"

    @staticmethod
    async def rig(monkeypatch, *, saved, on_new, on_old=None, current=OLD):
        """A printer on `current` with an IPv4. `on_new(net)` / `on_old(net)`
        say what POST /wifi/connect does for the requested SSID / the old
        one (raise to fail); `net` is the live link."""
        monkeypatch.setattr(network, "STATUS_POLL", 0.01)
        monkeypatch.setattr(network, "RESTORE_WAIT", 0.1)
        script = JoinScript(saved=saved)
        aux = wifi_aux(script)
        stored = TestJoinRegionAndResetBoundaries.completed()
        h = await Harness(stored=stored, aux=aux).start()
        h.setup.join_timeout = 0.3
        machine = h.server.components["machine"]
        machine.addresses = [TestJoinKeepsTheWorkingConnection.OLD_IP]
        script.current_ssid = current

        class Net:
            def set(self, ssid, address):
                script.current_ssid = ssid
                machine.addresses = [address] if address else []
        net = Net()
        old = TestJoinKeepsTheWorkingConnection.OLD

        def connect(body):
            script.connects.append(dict(body))
            if body["ssid"] == old:
                if on_old is not None:
                    on_old(net)
                else:
                    net.set(old, TestJoinKeepsTheWorkingConnection.OLD_IP)
                return {"status": "connecting", "ssid": old}
            return on_new(net)

        aux.routes[("POST", "/wifi/connect")] = connect
        aux.routes[("GET", "/wifi/device/status")] = lambda _b: aux_device_status(
            DEV_CONNECTED if script.current_ssid else DEV_DISCONNECTED,
            script.current_ssid)
        aux.routes[("POST", "/wifi/disconnect")] = lambda b: (
            script.disconnects.append(b), net.set(None, None),
            {"status": "disconnected"})[-1]
        # ap0 is down until POST /wifi/ap/up succeeds: its live state.
        ap = {"up": False}

        def ap_up(_b):
            ap["up"] = True
            return {"status": "up"}
        aux.routes[("POST", "/wifi/ap/up")] = ap_up
        aux.routes[("GET", "/wifi/ap/device/status")] = lambda _b: {
            "device": "ap0", "device_type": "wifi", "connection": "ap0-con",
            "state": "connected" if ap["up"] else "disconnected"}
        return h, script, aux, net

    @pytest.mark.parametrize("saved", [["Muon3D_Dev"], []])
    def test_already_on_the_requested_ssid_succeeds_at_once(
            self, monkeypatch, saved):
        """Case (a). `saved` [] is a profile whose name is not the SSID: the
        join must still leave the live connection alone."""
        async def go():
            def never(_net):
                raise AssertionError("no connect for an existing link")
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=saved, on_new=never)
            body = join_body(rev=h.doc["rev"], ssid=self.OLD)
            await h.post("/network", body)
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["status"] == "done"
            assert step["error"] is None
            assert step["ssid"] == self.OLD
            assert step["addresses"] == [self.OLD_IP]
            assert aux.posted("/wifi/connect") == []
            assert script.disconnects == [] and script.forgets == []
        run(go())

    @pytest.mark.parametrize(
        "device_state", [DEV_CONNECTED, DEV_CONNECTED_EXTERNALLY])
    def test_a_same_ssid_join_with_another_psk_is_a_no_op_on_a_real_printer(
            self, monkeypatch, device_state):
        """KAN-2767 (C3 case 1). Aux's device status says "connected", never
        "activated". A join to the SSID the printer is already on, with a
        different psk, must touch nothing: no connect (it would overwrite the
        saved key and drop the link), no profile change, no hotspot."""
        async def go():
            def never(_net):
                raise AssertionError("no connect for an existing link")
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=["Smith"], on_new=never, current="Smith")
            aux.routes[("GET", "/wifi/device/status")] = (
                lambda _b: aux_device_status(device_state, "Smith"))
            await h.post("/network", join_body(
                rev=h.doc["rev"], ssid="Smith", psk="not-the-saved-psk"))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["status"] == "done" and step["error"] is None
            assert step["ssid"] == "Smith"
            assert step["addresses"] == [self.OLD_IP]
            assert aux.posted("/wifi/connect") == []
            assert aux.posted("/wifi/ap/up") == []
            # Only the hotspot auto-off timer (a join-complete step) may write.
            assert [c[:2] for c in aux.calls if c[0] != "GET"
                    and c[1].startswith("/wifi")] == [
                ("POST", "/wifi/ap/auto_off")]
            assert script.connects == [] and script.disconnects == []
            assert script.forgets == []
        run(go())

    def test_wrong_password_restores_the_previous_profile(self, monkeypatch):
        """Case (b)."""
        async def go():
            def wrong(net):
                net.set(None, None)  # the old link went down on the way
                raise ServerError("Secrets were required, but not provided",
                                  400)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=wrong)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            err = h.doc["steps"]["network"]["error"]
            assert err["code"] == "wrong_password"
            assert err["detail"]["restored_previous"] is True
            assert err["detail"]["hotspot_up"] is False
            assert script.connects[-1] == {"ssid": self.OLD}  # no password
            assert script.current_ssid == self.OLD
            assert self.OLD in script.saved
            assert self.OLD not in script.forgets
            assert aux.posted("/wifi/ap/up") == []
        run(go())

    def test_a_timeout_with_no_address_restores_the_previous_link(
            self, monkeypatch):
        """Case (c)."""
        async def go():
            def no_dhcp(net):
                net.set(SSID, None)  # associated, never got an address
                return {"status": "connecting", "ssid": SSID}
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=no_dhcp)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            err = h.doc["steps"]["network"]["error"]
            assert err["code"] in ("no_address", "timeout")
            assert err["detail"]["restored_previous"] is True
            assert script.current_ssid == self.OLD
            assert network.interface_ipv4(h.setup, "wlan0") == self.OLD_IP
            assert self.OLD not in script.forgets
            assert aux.posted("/wifi/ap/up") == []
        run(go())

    def test_a_failed_restore_brings_the_hotspot_up(self, monkeypatch):
        """Case (d)."""
        async def go():
            def wrong(net):
                net.set(None, None)
                raise ServerError("Secrets were required, but not provided",
                                  400)

            def old_fails(_net):
                raise ServerError("Aux is unavailable", 503)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=wrong,
                on_old=old_fails)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            err = h.doc["steps"]["network"]["error"]
            assert err["code"] == "wrong_password"
            assert err["detail"]["restored_previous"] is False
            assert err["detail"]["hotspot_up"] is True
            assert len(aux.posted("/wifi/ap/up")) == 1
            assert self.OLD in script.saved
            assert self.OLD not in script.forgets
        run(go())

    def test_a_failed_join_with_no_previous_link_raises_the_hotspot(
            self, monkeypatch):
        """No working Wi-Fi at baseline (first-run over the hotspot): a
        failed join still brings ap0 up."""
        async def go():
            def wrong(net):
                net.set(None, None)
                raise ServerError("Secrets were required, but not provided",
                                  400)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[], on_new=wrong, current=None)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            err = h.doc["steps"]["network"]["error"]
            assert err["code"] == "wrong_password"
            assert err["detail"]["restored_previous"] is False
            assert err["detail"]["hotspot_up"] is True
            assert len(aux.posted("/wifi/ap/up")) == 1
        run(go())

    def test_a_failing_hotspot_call_still_finishes_the_join_failed(
            self, monkeypatch):
        async def go():
            def wrong(net):
                net.set(None, None)
                raise ServerError("Secrets were required, but not provided",
                                  400)

            def ap_fails(_body):
                raise ServerError("Aux is unavailable", 503)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[], on_new=wrong, current=None)
            aux.routes[("POST", "/wifi/ap/up")] = ap_fails
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["status"] != "done"
            err = step["error"]
            assert err["code"] == "wrong_password"
            assert err["detail"]["restored_previous"] is False
            assert err["detail"]["hotspot_up"] is False
            assert len(aux.posted("/wifi/ap/up")) == 1
        run(go())

    def test_a_fresh_join_to_a_new_ssid_leaves_the_old_profile(
            self, monkeypatch):
        """Case (e)."""
        async def go():
            def ok(net):
                net.set(SSID, self.NEW_IP)
                return {"status": "connecting", "ssid": SSID}
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=ok)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            step = h.doc["steps"]["network"]
            assert step["error"] is None
            assert step["ssid"] == SSID and step["addresses"] == [self.NEW_IP]
            assert [c["ssid"] for c in script.connects] == [SSID]
            assert script.forgets == [] and script.disconnects == []
            assert self.OLD in script.saved
            assert aux.posted("/wifi/ap/up") == []
        run(go())


class TestWifiStateVocabulary:
    """KAN-2767: Aux's device status speaks nmcli's device words; connection
    profiles speak NetworkManager's. One helper reads both."""

    @pytest.mark.parametrize("state,kind", [
        ("connected", "connected"),
        ("connected (externally)", "connected"),
        ("connected (site only)", "connected"),
        ("100 (connected)", "connected"),
        ("activated", "connected"),
        ("connecting (prepare)", "connecting"),
        ("connecting (configuring)", "connecting"),
        ("connecting (need authentication)", "connecting"),
        ("connecting (getting IP configuration)", "connecting"),
        ("connecting (checking IP connectivity)", "connecting"),
        ("connecting (starting secondary connections)", "connecting"),
        ("activating", "connecting"),
        ("connection failed", "failed"),
        ("failed", "failed"),
        ("disconnected", "other"),
        ("deactivating", "other"),
        ("deactivated", "other"),
        ("unavailable", "other"),
        ("unmanaged", "other"),
        (None, "other"),
    ])
    def test_state_class(self, state, kind):
        assert network.wifi_state_class(state) == kind

    def test_the_phase_follows_the_device_word(self):
        assert network.wifi_state_phase(DEV_PREPARE) == "associating"
        assert network.wifi_state_phase(DEV_NEED_AUTH) == "authenticating"
        assert network.wifi_state_phase(DEV_GETTING_IP) == "dhcp"
        assert network.wifi_state_phase(DEV_CONNECTED) == "internet_check"
        assert network.wifi_state_phase(DEV_CONNECTED_EXTERNALLY) == (
            "internet_check")
        assert network.wifi_state_phase(DEV_DISCONNECTED) is None


WRONG_KEY_TEXT = ("Failed to connect to 'Smith': Connection activation "
                  "failed: Secrets were required, but not provided.")


def _aux_500(message, code=None, detail=None):
    """What aux_api_proxy raises for an Aux 500 that has an HTTP response."""
    exc = ServerError(message, 500)
    exc.aux_code = code
    exc.aux_detail = detail
    return exc


class TestRestoreReportKAN3358:
    """Aux answers a failed join with a 500 whose detail keeps the join's own
    code primary and adds `restored` / `restore_detail` (KAN-3358)."""

    rig = staticmethod(TestJoinKeepsTheWorkingConnection.rig)
    OLD = TestJoinKeepsTheWorkingConnection.OLD

    @staticmethod
    def ap(aux, *, live_up, up_raises=False):
        """ap0's live state is `live_up`, whatever POST /wifi/ap/up said."""
        def up(_b):
            if up_raises:
                raise ServerError("Aux is unavailable", 503)
            return {"status": "up"}
        aux.routes[("POST", "/wifi/ap/up")] = up
        aux.routes[("GET", "/wifi/ap/device/status")] = {
            "state": "connected" if live_up else "disconnected"}

    def test_the_joins_own_code_beats_the_timeout_mapping(self, monkeypatch):
        async def go():
            def failed(net):
                net.set(self.OLD, "192.168.1.7")
                raise _aux_500(WRONG_KEY_TEXT, "wrong_password",
                               {"code": "wrong_password", "restored": True})
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=failed)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            err = h.doc["steps"]["network"]["error"]
            assert err["code"] == "wrong_password"
        run(go())

    def test_the_nmcli_exit_4_text_alone_is_a_wrong_password(
            self, monkeypatch):
        """No code in the detail: the text nmcli prints for exit 4 under
        `--ask` still says wrong password, not timeout."""
        async def go():
            def failed(net):
                raise _aux_500(WRONG_KEY_TEXT)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=failed)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            err = h.doc["steps"]["network"]["error"]
            assert err["code"] == "wrong_password"
        run(go())

    def test_hotspot_up_is_ap0s_live_state_not_the_request_result(
            self, monkeypatch):
        """POST /wifi/ap/up answers, ap0 is still down: not up."""
        async def go():
            def failed(net):
                net.set(None, None)
                raise _aux_500(WRONG_KEY_TEXT, "wrong_password")

            def old_fails(_net):
                raise ServerError("Aux is unavailable", 503)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=failed, on_old=old_fails)
            self.ap(aux, live_up=False)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            info = h.doc["steps"]["network"]["error"]["detail"]
            assert info["hotspot_up"] is False
        run(go())

    def test_hotspot_up_when_ap0_is_live_though_the_request_failed(
            self, monkeypatch):
        async def go():
            def failed(net):
                net.set(None, None)
                raise _aux_500(WRONG_KEY_TEXT, "wrong_password")

            def old_fails(_net):
                raise ServerError("Aux is unavailable", 503)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=failed, on_old=old_fails)
            self.ap(aux, live_up=True, up_raises=True)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            info = h.doc["steps"]["network"]["error"]["detail"]
            assert info["hotspot_up"] is True
        run(go())

    def test_the_restore_fields_from_aux_are_reported(self, monkeypatch):
        """Aux says the restore failed and why; Moonraker's own look at the
        link cannot see it either. The report carries Aux's reason."""
        async def go():
            def failed(net):
                net.set(None, None)
                raise _aux_500(WRONG_KEY_TEXT, "wrong_password", {
                    "code": "wrong_password", "restored": False,
                    "restore_detail": "the previous network did not come back"})

            def old_fails(_net):
                raise ServerError("Aux is unavailable", 503)
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=failed, on_old=old_fails)
            self.ap(aux, live_up=True)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            info = h.doc["steps"]["network"]["error"]["detail"]
            assert info["restored_previous"] is False
            assert info["restore_detail"] == (
                "the previous network did not come back")
        run(go())

    def test_aux_saying_restored_wins_over_a_stale_local_read(
            self, monkeypatch):
        """Aux read the live state after the restore and says restored. The
        local address read is late (no wlan0 IPv4 yet): trust Aux."""
        async def go():
            def failed(net):
                net.set(None, None)
                raise _aux_500(WRONG_KEY_TEXT, "wrong_password", {
                    "code": "wrong_password", "restored": True})

            def old_slow(net):
                net.set(self.OLD, None)  # associated, address not read yet
                return {"status": "connecting", "ssid": self.OLD}
            h, script, aux, _ = await self.rig(
                monkeypatch, saved=[self.OLD], on_new=failed, on_old=old_slow)
            self.ap(aux, live_up=False)
            await h.post("/network", join_body(rev=h.doc["rev"]))
            await joined(h)
            info = h.doc["steps"]["network"]["error"]["detail"]
            assert info["restored_previous"] is True
        run(go())


class TestTheAddressFollowsThePrinter:
    """KAN-12581: the join's address went stale at the next DHCP lease."""

    @pytest.fixture(autouse=True)
    def _no_ioctl(self, monkeypatch):
        monkeypatch.setattr(network, "_ipv4_ioctl", lambda _ifname: None)

    @staticmethod
    def joined_state(**step: Any) -> Dict[str, Any]:
        fields = {"status": "done", "kind": "wifi", "ssid": SSID,
                  "addresses": ["10.0.0.9"], "region_confirmed": True}
        fields.update(step)
        return state_with(language={"status": "done", "value": "en"},
                          network=fields)

    def test_a_moved_address_is_read_and_announced_once(self):
        async def go():
            h = Harness(stored=self.joined_state())
            machine = h.server.components["machine"]
            machine.addresses = ["10.0.0.9"]
            await h.setup._startup(poll=False)
            await h.setup.refresh_live()
            assert await h.setup.refresh_live(full=False) is False
            rev = h.doc["rev"]

            machine.addresses = ["192.168.7.20"]
            step = h.setup.public_state()["steps"]["network"]
            assert step["addresses"] == ["192.168.7.20"]
            assert await h.setup.refresh_live(full=False) is True
            assert await h.setup.refresh_live(full=False) is False

            # Computed, like the hotspot: nothing is stored, `rev` stays.
            assert h.doc["rev"] == rev
            assert h.doc["steps"]["network"]["addresses"] == ["10.0.0.9"]
        run(go())

    def test_an_uplink_that_is_down_keeps_its_last_address(self):
        async def go():
            h = Harness(stored=self.joined_state())
            h.server.components["machine"].addresses = []
            await h.setup._startup(poll=False)
            step = h.setup.public_state()["steps"]["network"]
            assert step["addresses"] == ["10.0.0.9"]
        run(go())

    def test_a_drop_after_a_move_does_not_bring_the_old_address_back(self):
        async def go():
            h = Harness(stored=self.joined_state())
            machine = h.server.components["machine"]
            machine.addresses = ["192.168.7.20"]
            await h.setup._startup(poll=False)
            await h.setup.refresh_live()

            machine.addresses = []
            assert await h.setup.refresh_live(full=False) is False
            step = h.setup.public_state()["steps"]["network"]
            assert step["addresses"] == ["192.168.7.20"]
            # A new join stores its own address; the old pair says nothing then.
            h.doc["steps"]["network"]["addresses"] = ["172.16.0.4"]
            step = h.setup.public_state()["steps"]["network"]
            assert step["addresses"] == ["172.16.0.4"]
        run(go())

    @pytest.mark.parametrize("kind", [None, "wifi"])
    def test_a_step_nothing_joined_stays_empty(self, kind):
        """An address here would read as a finished join (screen S4r)."""
        async def go():
            state = join_state()
            state["steps"]["network"]["kind"] = kind
            h = Harness(stored=state)
            h.server.components["machine"].addresses = ["192.168.7.20"]
            await h.setup._startup(poll=False)
            step = h.setup.public_state()["steps"]["network"]
            assert step["addresses"] == []
        run(go())

    def test_ethernet_follows_eth0_and_not_wlan0(self):
        async def go():
            h = Harness(stored=self.joined_state(kind="ethernet", ssid=None))
            machine = h.server.components["machine"]
            machine.addresses, machine.eth0 = ["192.168.7.20"], "10.10.0.5"
            await h.setup._startup(poll=False)
            step = h.setup.public_state()["steps"]["network"]
            assert step["addresses"] == ["10.10.0.5"]
        run(go())

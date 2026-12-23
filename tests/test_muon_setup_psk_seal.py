"""KAN-12608: POST /server/muon/setup/network with a sealed Wi-Fi password.

The handler, the flag `require_sealed_psk`, the published key, rotation and
what the log and the stored state may hold. The opener itself is tested in
test_psk_seal.py.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict

import pytest

from moonraker.components.muon_setup import psk_seal
from moonraker.utils import redact
from moonraker.utils.exceptions import ServerError

from muon_setup_fakes import FakeAux, Harness, JoinScript, run
from test_muon_setup_network import (
    PSK, SSID, join_body, join_state, joined, wifi_aux)
from test_psk_seal import b64, seal


def sealed_body(h: Harness, secret: str = PSK, **kw: Any) -> Dict[str, Any]:
    """A join body whose password is sealed to the printer's published key."""
    body = join_body(rev=h.doc["rev"])
    body.pop("psk")
    envelope = seal(
        h.setup.psk_sealer, secret, ssid=kw.pop("seal_ssid", SSID),
        security=kw.pop("seal_security", "wpa2"),
        field=kw.pop("seal_field", "psk"))
    body["psk_sealed"] = envelope
    body.update(kw)
    return body


def ok_aux() -> FakeAux:
    return wifi_aux(JoinScript(uplink={"internet": True,
                                       "addresses": ["10.0.0.9"]}))


async def start(options: Dict[str, str] = None, aux: Any = None) -> Harness:
    return await Harness(stored=join_state(), aux=aux or ok_aux(),
                         options=options).start()


class TestPublished:
    def test_the_state_carries_the_public_key(self):
        async def go():
            h = await start()
            state = await h.get()
            seal_cap = state["capabilities"]["psk_seal"]
            assert seal_cap["v"] == 1
            assert seal_cap["suite"] == psk_seal.SUITE
            assert seal_cap["pub"] == h.setup.psk_sealer.public()["pub"]
            assert seal_cap["kid"] == h.setup.psk_sealer.public()["kid"]
            assert h.setup.psk_sealer._sk.hex() not in json.dumps(state)
        run(go())

    def test_a_printer_that_cannot_seal_does_not_advertise_it(
            self, monkeypatch: Any):
        monkeypatch.setattr(psk_seal, "_SODIUM", False)

        async def go():
            h = await start()
            assert "psk_seal" not in (await h.get())["capabilities"]
        run(go())

    def test_the_key_is_not_in_the_stored_document_or_internal_state(self):
        async def go():
            h = await start()
            await h.post("/network", sealed_body(h))
            await joined(h)
            blob = json.dumps(h.db.namespaces)
            assert h.setup.psk_sealer._sk.hex() not in blob
            assert b64(h.setup.psk_sealer._sk) not in blob
        run(go())


class TestSealedJoin:
    def test_a_sealed_password_joins_and_reaches_aux_as_plain_password(self):
        async def go():
            aux = ok_aux()
            h = await start(aux=aux)
            out = await h.post("/network", sealed_body(h))
            assert out["ok"] is True
            await joined(h)
            assert [b["password"] for b in aux.posted("/wifi/connect")] \
                == [PSK]
            assert h.doc["steps"]["network"]["addresses"] != []
        run(go())

    def test_a_sealed_64_hex_psk_joins(self):
        async def go():
            aux = ok_aux()
            h = await start(aux=aux)
            body = sealed_body(h)
            body["psk_sealed"] = seal(h.setup.psk_sealer, "cd" * 32, raw=True)
            assert (await h.post("/network", body))["ok"] is True
            await joined(h)
            assert aux.posted("/wifi/connect")[0]["password"] == "cd" * 32
        run(go())

    def test_neither_the_secret_nor_the_envelope_reach_the_document_events_or_log(
            self, caplog: Any):
        async def go():
            h = await start()
            body = sealed_body(h)
            with caplog.at_level(logging.DEBUG):
                await h.post("/network", body)
                await joined(h)
            blob = (json.dumps(h.doc) + json.dumps(h.server.changes())
                    + caplog.text + json.dumps(h.db.namespaces))
            assert PSK not in blob
            assert body["psk_sealed"]["ct"] not in blob
            assert body["psk_sealed"]["enc"] not in blob
        run(go())

    def test_a_refused_sealed_secret_leaves_no_trace_either(
            self, caplog: Any):
        async def go():
            h = await start()
            body = sealed_body(h, seal_ssid="OtherNet")
            with caplog.at_level(logging.DEBUG):
                out = await h.post("/network", body)
            assert out["error"]["code"] == "invalid_network"
            assert out["error"]["detail"] == {"field": "psk"}
            assert PSK not in json.dumps(out) + caplog.text
            assert body["psk_sealed"]["ct"] not in json.dumps(out)
        run(go())

    @pytest.mark.parametrize("change", [
        {"seal_ssid": "OtherNet"}, {"seal_security": "wpa3"},
        {"seal_field": "password"},
    ])
    def test_a_secret_sealed_for_another_request_is_refused(
            self, change: Dict[str, Any]):
        async def go():
            aux = ok_aux()
            h = await start(aux=aux)
            out = await h.post("/network", sealed_body(h, **change))
            assert out["ok"] is False
            assert out["error"]["code"] == "invalid_network"
            assert not aux.posted("/wifi/connect")
            assert h.doc["op"] is None
        run(go())

    def test_an_old_key_gets_key_rotated(self):
        async def go():
            h = await start()
            body = sealed_body(h)
            h.setup.rotate_seal()
            out = await h.post("/network", body)
            assert out["ok"] is False
            assert out["error"]["code"] == "key_rotated"
            # The client reads the state again and seals to the new key.
            fresh = (await h.get())["capabilities"]["psk_seal"]
            assert fresh["kid"] != body["psk_sealed"]["kid"]
            again = await h.post("/network", sealed_body(h))
            assert again["ok"] is True
            await joined(h)
        run(go())

    def test_a_replayed_envelope_is_refused(self):
        async def go():
            aux = ok_aux()
            h = await start(aux=aux)
            body = sealed_body(h)
            assert (await h.post("/network", body))["ok"] is True
            await joined(h)
            replay = dict(body, rev=h.doc["rev"])
            out = await h.post("/network", replay)
            assert out["ok"] is False
            assert out["error"]["code"] == "invalid_network"
            assert len(aux.posted("/wifi/connect")) == 1
        run(go())

    def test_a_refused_write_does_not_use_up_the_envelope(self):
        """`stale_rev` and `busy` happen before the handler or leave nothing
        committed: an honest retry with the same bytes still works."""
        async def go():
            h = await start()
            body = sealed_body(h)
            stale = await h.post("/network", dict(body, rev=1))
            assert stale["error"]["code"] == "stale_rev"
            assert h.setup.psk_sealer._seen == set()
            assert (await h.post("/network", body))["ok"] is True
            await joined(h)
            assert len(h.setup.psk_sealer._seen) == 1
        run(go())

    def test_a_handler_error_after_opening_does_not_use_up_the_envelope(self):
        async def go():
            h = await start()
            body = sealed_body(h, region="ZZ")
            out = await h.post("/network", body)
            assert out["error"]["code"] == "region_not_offered"
            assert h.setup.psk_sealer._seen == set()
        run(go())

    def test_psk_and_psk_sealed_together_are_invalid(self):
        async def go():
            h = await start()
            out = await h.post("/network", sealed_body(h, psk=PSK))
            assert out["error"]["code"] == "invalid_network"
            assert out["error"]["detail"]["field"] == "psk"
        run(go())

    def test_a_sealed_password_for_an_open_network_is_invalid(self):
        async def go():
            h = await start()
            out = await h.post("/network", sealed_body(h, security="open"))
            assert out["error"]["code"] == "invalid_network"
        run(go())

    @pytest.mark.parametrize("secret", ["short", "x" * 7])
    def test_a_sealed_secret_still_has_to_be_a_valid_psk(self, secret: str):
        async def go():
            h = await start()
            out = await h.post("/network", sealed_body(h, secret))
            assert out["error"]["code"] == "invalid_network"
            assert out["error"]["detail"]["field"] == "psk"
        run(go())

    def test_a_sealed_join_after_set_up_completes_works(self):
        async def go():
            doc = join_state()
            doc.update(state="complete", cursor="finish")
            doc["steps"]["network"].update(
                status="done", kind="wifi", ssid="PreviousWiFi",
                addresses=["192.168.1.7"], region_confirmed=True)
            h = await Harness(stored=doc, aux=ok_aux()).start()
            assert (await h.post("/network", sealed_body(h), kind="lan"))[
                "ok"] is True
            await joined(h)
        run(go())

    def test_when_the_printer_cannot_seal_a_sealed_body_is_invalid(
            self, monkeypatch: Any):
        async def go():
            h = await start()
            body = sealed_body(h)
            monkeypatch.setattr(psk_seal, "_SODIUM", False)
            h.setup.psk_sealer.enabled = False
            h.setup.psk_sealer.rotate()
            out = await h.post("/network", body)
            assert out["error"]["code"] == "invalid_network"
        run(go())


class TestTheFlag:
    def test_off_by_default_so_old_clients_keep_working(self):
        async def go():
            aux = ok_aux()
            h = await start(aux=aux)
            assert h.setup.require_sealed_psk is False
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            assert out["ok"] is True
            await joined(h)
            assert aux.posted("/wifi/connect")[0]["password"] == PSK
        run(go())

    def test_plaintext_accepted_is_counted_never_shown(self, caplog: Any):
        async def go():
            h = await start()
            with caplog.at_level(logging.INFO):
                await h.post("/network", join_body(rev=h.doc["rev"]))
                await joined(h)
            assert h.setup.psk_plaintext_accepted == 1
            assert "psk_plaintext_accepted=1" in caplog.text
            assert PSK not in caplog.text
        run(go())

    def test_a_sealed_join_is_not_counted_as_plaintext(self):
        async def go():
            h = await start()
            await h.post("/network", sealed_body(h))
            await joined(h)
            assert h.setup.psk_plaintext_accepted == 0
        run(go())

    def test_on_refuses_plaintext(self):
        async def go():
            aux = ok_aux()
            h = await start({"require_sealed_psk": "True"}, aux)
            assert h.setup.require_sealed_psk is True
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            assert out["ok"] is False
            assert out["error"]["code"] == "sealed_required"
            assert out["error"]["detail"] == {"field": "psk"}
            assert PSK not in json.dumps(out)
            assert not aux.posted("/wifi/connect")
            assert h.doc["op"] is None
        run(go())

    def test_on_refuses_plaintext_whatever_it_looks_like(self):
        async def go():
            h = await start({"require_sealed_psk": "true"})
            out = await h.post("/network", join_body(
                rev=h.doc["rev"], psk="short"))
            assert out["error"]["code"] == "sealed_required"
        run(go())

    def test_on_still_accepts_sealed(self):
        async def go():
            aux = ok_aux()
            h = await start({"require_sealed_psk": "True"}, aux)
            assert (await h.post("/network", sealed_body(h)))["ok"] is True
            await joined(h)
            assert aux.posted("/wifi/connect")[0]["password"] == PSK
        run(go())

    def test_on_does_not_touch_open_networks(self):
        async def go():
            h = await start({"require_sealed_psk": "True"})
            body = join_body(rev=h.doc["rev"], security="open")
            body.pop("psk")
            assert (await h.post("/network", body))["ok"] is True
            await joined(h)
        run(go())

    def test_on_without_sodium_keeps_plaintext_working(self, monkeypatch: Any):
        """The page must still work when sealing is unavailable."""
        monkeypatch.setattr(psk_seal, "_SODIUM", False)

        async def go():
            h = await start({"require_sealed_psk": "True"})
            assert "psk_seal" not in (await h.get())["capabilities"]
            out = await h.post("/network", join_body(rev=h.doc["rev"]))
            assert out["ok"] is True
            await joined(h)
        run(go())


class TestRotation:
    def test_the_key_is_stable_across_a_wrong_password_retry(self):
        async def go():
            script = JoinScript(connect_result=ServerError("wrong password", 500))
            h = await start(aux=wifi_aux(script))
            kid = h.setup.psk_sealer.public()["kid"]
            await h.post("/network", sealed_body(h))
            await joined(h)
            assert h.setup.psk_sealer.public()["kid"] == kid
        run(go())

    def test_finishing_set_up_rotates_and_announces_the_new_key(self):
        async def go():
            h = await start()
            kid = h.setup.psk_sealer.public()["kid"]
            before = len(h.server.changes())
            out = await h.post("/finish", {"rev": h.doc["rev"]})
            assert out["ok"] is True
            await h.setup.drain()
            now = h.setup.psk_sealer.public()["kid"]
            assert now != kid
            last = h.server.changes()[-1]
            assert len(h.server.changes()) > before
            assert last["capabilities"]["psk_seal"]["kid"] == now
        run(go())

    def test_reset_rotates(self):
        async def go():
            h = await start()
            kid = h.setup.psk_sealer.public()["kid"]
            out = await h.post("/reset", {})
            assert out["ok"] is True
            assert h.setup.psk_sealer.public()["kid"] != kid
        run(go())

    def test_a_full_replay_set_rotates_and_announces(self, monkeypatch: Any):
        monkeypatch.setattr(psk_seal, "REPLAY_CAP", 1)

        async def go():
            h = await start()
            kid = h.setup.psk_sealer.public()["kid"]
            await h.post("/network", sealed_body(h))
            await joined(h)
            now = h.setup.psk_sealer.public()["kid"]
            assert now != kid
            assert h.server.changes()[-1]["capabilities"]["psk_seal"][
                "kid"] == now
        run(go())


class TestRedaction:
    def test_sealed_fields_are_redacted_in_request_logs(self):
        body = {"psk_sealed": {"v": 1, "kid": "k", "enc": "e", "ct": "c"},
                "password_sealed": {"ct": "c"}, "identity": "alice",
                "nested": {"enc": "e", "ct": "c"}}
        out = redact.redact(body)
        assert out["psk_sealed"] == redact.REDACTED
        assert out["password_sealed"] == redact.REDACTED
        assert out["identity"] == redact.REDACTED
        assert out["nested"] == {"enc": redact.REDACTED,
                                 "ct": redact.REDACTED}
        text = redact.redact_json_text(json.dumps(body))
        assert json.loads(text)["psk_sealed"] == redact.REDACTED

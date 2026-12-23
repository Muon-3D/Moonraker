"""Names and secrets never reach moonraker.log (utils/redact.py).

MuonOS#353 adds `signer_name` to POST /server/aux/dev_mode: who signed the
developer-mode waiver. Moonraker logs request arguments at debug level when
it runs verbose, in three places, and each is driven here with a real value:
the Aux API proxy (also in test_aux_api_proxy.py), the HTTP handler and
JSON-RPC. The sensitive names are written out, not imported, so dropping one
from the module fails a test.
"""
from __future__ import annotations

import json
import logging
from typing import Any

import pytest

from moonraker.common import JsonRPC, TransportType
from moonraker.components import application
from moonraker.utils import redact

NAME = "Ada Lovelace"
PSK = "setup-psk-98765"
SECRETS = {
    "signer_name": NAME,
    "password": "correct horse",
    "key": "hotspot-key-123",
    "reentry_token": "tok-456",
    "psk": PSK,
    "driver_token": "00112233445566778899aabbccddeeff",
    "live": "Jack's wal",
}


class TestTheHelper:
    def test_the_fields(self):
        assert redact.SENSITIVE_FIELDS == {
            "signer_name", "password", "key", "psk", "reentry_token",
            "driver_token", "live",
            "psk_sealed", "password_sealed", "enc", "ct", "identity"}

    def test_every_field_at_any_depth_and_case(self):
        value = {
            "waiver": {"Signer_Name": NAME, "version": 3},
            "networks": [{"ssid": "home", "PASSWORD": "correct horse"}],
            "key": "hotspot-key-123",
            "reentry_token": "tok-456",
            "keep": "visible",
        }
        out = redact.redact(value)
        assert NAME not in json.dumps(out)
        for secret in SECRETS.values():
            assert secret not in json.dumps(out)
        assert out["keep"] == "visible"
        assert out["waiver"]["version"] == 3
        assert out["networks"][0]["ssid"] == "home"
        # the input is not changed
        assert value["waiver"]["Signer_Name"] == NAME

    def test_a_field_that_only_contains_a_sensitive_word_is_kept(self):
        out = redact.redact({"key_count": 2, "keyboard": "us"})
        assert out == {"key_count": 2, "keyboard": "us"}

    def test_a_proxy_body_given_as_a_json_string(self):
        out = redact.redact({"path": "/x", "body": json.dumps({"key": "k1"})})
        assert "k1" not in json.dumps(out)
        assert out["path"] == "/x"

    def test_a_json_body(self):
        body = json.dumps({"enable": True, "signer_name": NAME})
        out = redact.redact_json_text(body)
        assert out is not None and NAME not in out
        assert json.loads(out)["enable"] is True

    def test_a_body_that_is_not_json_is_not_logged(self):
        assert redact.redact_json_text(f"signer_name={NAME}") == redact.REDACTED
        assert redact.redact_json_text("") == ""
        assert redact.redact_json_text(None) is None

    def test_a_query_string(self):
        url = "http://127.0.0.1:8000/wifi/connect?ssid=home&password=correct+horse"
        out = redact.redact_url(url)
        assert "correct" not in out
        assert "ssid=home" in out
        assert out.startswith("http://127.0.0.1:8000/wifi/connect?")


class _Server:
    def is_verbose_enabled(self) -> bool:
        return True


class TestTheHttpHandler:
    class _Handler:
        server = _Server()

        class api_defintion:   # sic, as in application.py
            endpoint = "/server/aux/dev_mode"

    def test_request_args_are_redacted(self, caplog):
        caplog.set_level(logging.DEBUG)
        application.DynamicRequestHandler._log_debug(
            self._Handler(), "HTTP Request::POST /server/aux/dev_mode",
            dict(SECRETS, enable=True),
        )
        assert "HTTP Request::POST /server/aux/dev_mode" in caplog.text
        for secret in SECRETS.values():
            assert secret not in caplog.text
        assert "'enable': True" in caplog.text

    def test_a_response_is_redacted_too(self, caplog):
        caplog.set_level(logging.DEBUG)
        application.DynamicRequestHandler._log_debug(
            self._Handler(), "HTTP Response::POST /server/aux/dev_mode",
            {"result": {"waiver": {"signer_name": NAME}}},
        )
        assert NAME not in caplog.text

    @pytest.mark.parametrize("hint", ["int", "float", "json"])
    def test_query_conversion_errors_do_not_log_credentials(self, caplog, hint):
        caplog.set_level(logging.DEBUG)
        credential = "test-only-reentry-credential"
        result = application.DynamicRequestHandler._convert_type(
            self._Handler(), credential, hint
        )
        assert result == credential
        assert credential not in caplog.text
        assert hint in caplog.text


class TestJsonRpc:
    @pytest.mark.parametrize("method", [
        "server.aux.post_dev_mode", "server.aux.proxy",
    ])
    def test_params_are_redacted(self, caplog, method: str):
        caplog.set_level(logging.DEBUG)
        rpc = JsonRPC(_Server())   # type: ignore[arg-type]
        rpc._log_request(
            {"jsonrpc": "2.0", "method": method, "id": 1,
             "params": dict(SECRETS, body={"signer_name": NAME})},
            TransportType.WEBSOCKET,
        )
        assert method in caplog.text
        for secret in SECRETS.values():
            assert secret not in caplog.text

    def test_a_result_is_redacted(self, caplog: Any):
        caplog.set_level(logging.DEBUG)
        rpc = JsonRPC(_Server())   # type: ignore[arg-type]
        rpc._log_response(
            {"jsonrpc": "2.0", "id": 1,
             "result": {"waiver": {"signer_name": NAME}}},
            TransportType.WEBSOCKET,
        )
        assert "Response::" in caplog.text
        assert NAME not in caplog.text


# KAN-1577 / KAN-9410: query values in the request log are masked. The names
# are written out, not imported, so dropping one fails a test.
QUERY_SECRETS = {
    "password": "dummy-pass-1",
    "PSK": "dummy-psk-2",
    "Passphrase": "dummy-phrase-3",
    "secret": "dummy-secret-4",
    "Token": "dummy-token-5",
    "KEY": "dummy-key-6",
    "text": "dummy-typed-7",
    "api_key": "dummy-apikey-8",
    "access_token": "dummy-access-9",
    "keyboard_text": "dummy-kbtext-10",
}


class _Req:
    method = "GET"
    remote_ip = "client"

    def __init__(self, uri: str, elapsed: float = 0.001) -> None:
        self.uri = uri
        self._elapsed = elapsed

    def request_time(self) -> float:
        return self._elapsed


class _AccessHandler:
    current_user = None

    def __init__(self, uri: str, status: int) -> None:
        self.request = _Req(uri)
        self._status = status

    def get_status(self) -> int:
        return self._status

    def _request_summary(self) -> str:   # tornado's own, unredacted
        raise AssertionError("the access log must not use tornado's summary")


def _uri() -> str:
    query = "&".join(f"{k}={v}" for k, v in QUERY_SECRETS.items())
    return f"/server/muon/setup/network?ssid=home&{query}&layer=2"


class TestTheAccessLog:
    def _router(self, verbose: bool):
        router = application.PrimaryRouter.__new__(application.PrimaryRouter)
        router.verbose_logging = verbose
        return router

    @pytest.mark.parametrize("status", [400, 403, 404, 500])
    def test_error_statuses(self, caplog, status):
        caplog.set_level(logging.DEBUG)
        self._router(False).log_request(_AccessHandler(_uri(), status))
        assert f"{status} GET /server/muon/setup/network" in caplog.text
        for secret in QUERY_SECRETS.values():
            assert secret not in caplog.text
        for name in QUERY_SECRETS:
            assert f"{name}=" in caplog.text
        assert "ssid=home" in caplog.text and "layer=2" in caplog.text

    def test_success_status_when_verbose(self, caplog):
        caplog.set_level(logging.DEBUG)
        self._router(True).log_request(_AccessHandler(_uri(), 200))
        assert "200 GET /server/muon/setup/network" in caplog.text
        for secret in QUERY_SECRETS.values():
            assert secret not in caplog.text

    def test_success_status_is_not_logged_when_quiet(self, caplog):
        caplog.set_level(logging.DEBUG)
        self._router(False).log_request(_AccessHandler(_uri(), 200))
        assert caplog.text == ""


class _TornadoRequest:
    method = "GET"
    remote_ip = "client"
    uri = _uri()


class TestTornadoOwnLogging:
    """tornado logs the request summary itself on HTTP errors, uncaught
    exceptions and websocket upgrades."""

    def _handler(self, cls):
        handler = cls.__new__(cls)
        handler.request = _TornadoRequest()
        return handler

    @pytest.mark.parametrize("cls_name", [
        "AuthorizedRequestHandler", "AuthorizedFileHandler", "WelcomeHandler"])
    def test_summary(self, cls_name):
        summary = self._handler(getattr(application, cls_name))._request_summary()
        assert "ssid=home" in summary
        for secret in QUERY_SECRETS.values():
            assert secret not in summary

    def test_websocket_summary(self):
        from moonraker.components import websockets
        for cls in (websockets.WebSocket, websockets.BridgeSocket):
            summary = self._handler(cls)._request_summary()
            for secret in QUERY_SECRETS.values():
                assert secret not in summary

    def test_http_error_and_uncaught_exception(self, caplog):
        import tornado.web
        caplog.set_level(logging.DEBUG)
        handler = self._handler(application.AuthorizedRequestHandler)
        err = tornado.web.HTTPError(400, "Invalid request")
        handler.log_exception(type(err), err, None)
        boom = RuntimeError("boom")
        handler.log_exception(type(boom), boom, None)
        assert "Invalid request" in caplog.text
        assert "Uncaught exception" in caplog.text
        for secret in QUERY_SECRETS.values():
            assert secret not in caplog.text


class TestQueryNames:
    def test_the_fields(self):
        assert {"password", "psk", "passphrase", "secret", "token", "key",
                "text"} <= redact.QUERY_FIELDS

    def test_suffix_names_but_not_lookalikes(self):
        assert redact.is_sensitive_query_name("API_KEY")
        assert redact.is_sensitive_query_name("access_token")
        assert not redact.is_sensitive_query_name("keyboard")
        assert not redact.is_sensitive_query_name("key_count")
        assert not redact.is_sensitive_query_name("context")

    def test_a_uri_without_a_query_is_unchanged(self):
        assert redact.redact_uri("/printer/info") == "/printer/info"


@pytest.mark.parametrize("name", [
    "apikey", "apiKey", "APIKey", "accessToken", "accesstoken",
    "refreshToken", "X-Api-Key", "newPassword"])
def test_other_spellings_are_masked(name):
    out = redact.redact_uri(f"/server/info?{name}=dummy-value-1")
    assert "dummy-value-1" not in out and f"{name}=" in out


def test_the_database_entry_name_stays_readable():
    uri = "/server/database/item?namespace=muon&key=friendly_name&token=dummy-2"
    out = redact.redact_uri(uri)
    assert "key=friendly_name" in out and "dummy-2" not in out
    # `key` is still masked everywhere else.
    assert "dummy-3" not in redact.redact_uri("/server/aux/wifi/ap?key=dummy-3")


def test_a_refused_login_token_is_not_logged(caplog):
    from moonraker.components.authorization import Authorization

    class _Request:
        headers = {"Authorization": "Bearer dummy-refused-token"}

    with pytest.raises(Exception):
        Authorization.__new__(Authorization)._check_json_web_token(_Request())
    assert "JWT Decode Error" in caplog.text
    assert "dummy-refused-token" not in caplog.text

# MUON -- keep secrets and names out of moonraker.log.
#
# Moonraker logs request arguments and bodies at debug level when it runs
# verbose: the HTTP handler (components/application.py), JSON-RPC
# (common.py) and the Aux API proxy (components/aux_api_proxy.py). A field
# that names a person or carries a credential must never reach that log:
#
#   * signer_name -- who signed the developer-mode waiver (MuonOS#353, POST
#     /server/aux/dev_mode). A person's name, kept on the device only.
#   * password, key -- the Wi-Fi password and the hotspot key.
#   * psk -- the Wi-Fi PSK that POST /server/muon/setup/network carries
#     (07 S2), which the field list above does not cover.
#   * reentry_token -- the token that lets a phone back into setup.
#   * driver_token -- says which device sets the printer up (KAN-13115).
#   * live -- what somebody setting it up is typing (KAN-13115).
#   * psk_sealed, password_sealed, enc, ct -- KAN-12608: a sealed secret.
#     Ciphertext is not the secret, but a log has no use for it, and a
#     replayed envelope should not be in a file.
#   * identity -- the enterprise Wi-Fi user name.
#
# Matched by field name, case-insensitively, at any depth.

from __future__ import annotations

import json
import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_FIELDS = frozenset(
    ("signer_name", "password", "key", "psk", "reentry_token", "driver_token",
     "live", "psk_sealed", "password_sealed", "enc", "ct", "identity"))
REDACTED = "<redacted>"

# Query-string parameters (HTTP access log, Aux API proxy URL, KAN-9410). A
# URL is logged whole, so this list is wider than the body fields above: a
# name is sensitive when it is one of these, or ends in "_" plus one of
# these (api_key, access_token, keyboard_text). Any case; camelCase and "-"
# count as "_" (accessToken, X-Api-Key).
QUERY_FIELDS = SENSITIVE_FIELDS | frozenset((
    "password", "psk", "passphrase", "secret", "token", "key", "text",
    "apikey", "accesstoken", "refreshtoken", "authtoken"))
# Here `key` is only the name of a database entry, which support needs.
PLAIN_KEY_PATH = "/server/database/item"


def is_sensitive(name: Any) -> bool:
    return isinstance(name, str) and name.lower() in SENSITIVE_FIELDS


def is_sensitive_query_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    lowered = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    lowered = lowered.replace("-", "_").lower()
    return lowered in QUERY_FIELDS or any(
        lowered.endswith("_" + field) for field in QUERY_FIELDS)


def redact(value: Any) -> Any:
    """A copy with every sensitive field's value replaced, at any depth."""
    if isinstance(value, dict):
        # The account link's phase (muon_link, muon_setup).
        secret = ("code", "url") if "phase" in value else ()
        return {key: REDACTED if key in secret and item
                else _redact_field(key, item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(redact(item) for item in value)
    return value


def _redact_field(key: Any, item: Any) -> Any:
    if is_sensitive(key):
        return REDACTED
    if key == "body" and isinstance(item, str):
        # /server/aux/proxy forwards its `body` argument as a JSON string
        return redact_json_text(item)
    return redact(item)


def redact_json_text(text: Optional[str]) -> Optional[str]:
    """A JSON body, redacted. A body that is not JSON could hold anything, so
    it is replaced whole rather than logged."""
    if not text:
        return text
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        return REDACTED
    return json.dumps(redact(parsed))


def redact_url(url: str) -> str:
    """A URL with the values of sensitive query parameters replaced."""
    parts = urlsplit(url)
    if not parts.query:
        return url
    plain = "key" if parts.path.rstrip("/").endswith(PLAIN_KEY_PATH) else None
    query = [
        (name, REDACTED
         if name != plain and is_sensitive_query_name(name) else value)
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit(parts._replace(query=urlencode(query, safe="<>")))


def redact_uri(uri: str) -> str:
    """A request URI (path and query) with sensitive query values replaced.
    A query that cannot be parsed is dropped whole."""
    try:
        return redact_url(uri)
    except ValueError:
        return uri.split("?", 1)[0] + "?" + REDACTED


class RedactedRequestLog:
    """Mixin for tornado handlers (listed before the tornado base class).
    tornado logs the request summary, query string included, on HTTP errors
    and uncaught exceptions, on websocket upgrades too. Mask it there as well.
    """

    def _request_summary(self) -> str:
        request = self.request  # type: ignore[attr-defined]
        return (f"{request.method} {redact_uri(request.uri)} "
                f"({request.remote_ip})")

    def log_exception(self, typ: Any, value: Any, tb: Any) -> None:
        # tornado's default also logs repr(request): full URI and headers
        from tornado.web import HTTPError
        if isinstance(value, HTTPError):
            super().log_exception(typ, value, tb)  # type: ignore[misc]
            return
        from tornado.log import app_log
        app_log.error("Uncaught exception %s", self._request_summary(),
                      exc_info=(typ, value, tb))

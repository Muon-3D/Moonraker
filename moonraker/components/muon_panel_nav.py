# MUON, KAN-4812: the panel's live state, and remote navigation of the panel.
# Loaded by components/muon_panel.py, not a component of its own. The contract
# is in docs/muon_panel.md.
#
#   POST server.muon.panel.publish          the panel: {state}
#   GET  server.muon.panel.state            Viewer and up
#   POST server.muon.panel.navigate         Operator and up: {screen, params?,
#                                           if_seq?}
#   POST server.muon.panel.navigate_result  the panel: {req_id, ok, status?,
#                                           reason?, seq?}
#   POST server.muon.panel.keyboard_text    control access, or set-up not
#                                           complete: {k, text} (KAN-9320)
#   POST server.muon.panel.keyboard_submit  the same: {k}
#   POST server.muon.panel.keyboard_result  the panel: {req_id, ok, error?,
#                                           length?}
#
# WHO THE PANEL IS
#
# Exactly one connection: a local one (a peer at 127.0.0.1 or ::1, or the unix
# socket) that identified itself as client_name "muon-panel", of any client
# type. The latest one to identify wins. A navigation is sent to it directly
# as the JSON-RPC notification `muon_panel_navigate`, never through Klippy's
# remote methods, which a G-code macro could call: that method is reserved
# and nobody may register it (components/extensions.py), and the name is
# refused to every non-local client at identify (components/websockets.py).
# publish and navigate_result are accepted from that connection and from no
# other, which this module checks on every call; muon_access_policy refuses
# them to every remote principal, the owner included, before it gets here.
# Not an HTTP request either: a plain POST has no connection to check.
from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import unicodedata
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from .. import muon_access_policy as policy
from .. import muon_floor
from ..common import BaseRemoteConnection, RequestType
from ..utils.exceptions import BodyError

if TYPE_CHECKING:
    from ..common import WebRequest
    from ..server import Server

PREFIX = "/server/muon/panel"
PANEL_NAME = "muon-panel"
NAVIGATE_METHOD = "muon_panel_navigate"
KEYBOARD_METHOD = "muon_panel_keyboard"
NOTIFICATION = "muon_panel_state"
#: How long a navigation waits for the panel's answer.
NAV_TIMEOUT = 2.0
#: Navigations waiting for the panel at once.
MAX_PENDING = 8
#: The most notify_muon_panel_state sends: 10 a second.
NOTIFY_INTERVAL = 0.1
MAX_STATE_BYTES = 64 * 1024
MAX_PARAMS_BYTES = 16 * 1024
MAX_ROUTES = 256
MAX_NAME = 128
#: What a published seq may be: a JSON number a browser reads exactly.
MAX_SEQ = 2 ** 53 - 1
#: One caller's navigations: waiting at once, and started per second.
CALLER_PENDING = 2
CALLER_RATE = 2
CALLER_WINDOW = 1.0
#: KAN-9320: the keyboard verbs. k is 22 base64url characters (128 bits); a
#: little room either way. The text is the whole field, at most the open
#: keyboard's own max_len, and never more than this many characters.
KEYBOARD_K = re.compile(r"[A-Za-z0-9_-]{16,64}\Z")
MAX_TEXT = 1024
#: A phone types about 6 times a second; one caller's keyboard calls waiting
#: at once, and started per second.
KEYBOARD_PENDING = 4
KEYBOARD_RATE = 12
#: The slug the panel may refuse a keyboard call with, and its status.
KEYBOARD_ERROR = re.compile(r"[a-z0-9_]{1,64}\Z")
KEYBOARD_STATUS = {
    "keyboard_closed": 409, "too_long": 400, "invalid_text": 400,
}
#: KAN-9320: a keyboard field only the Owner may type into or submit: the
#: Wi-Fi SSID ("network") and the Wi-Fi password or any secret ("secret").
OWNER_ONLY_FIELDS = ("network", "secret")
FIELDS = ("network", "secret", "text")
#: Fail closed when the panel publishes no `field`: a password keyboard, or a
#: label or title that looks like Wi-Fi, is treated as owner-only.
WIFI_LOOKING = re.compile(
    r"wi-?fi|ssid|network|password|passphrase|secret|key|pin",
    re.IGNORECASE)
#: Set by muon-link only (hygiene::CALLER_ROLE_HEADER), on its own connection.
CALLER_ROLE_HEADER = "X-Muon-Caller-Role"
CALLER_ROLES = ("owner", "operator", "viewer", "support", "setup")
#: What a panel may say when it refuses a navigation.
# 403: the panel refused an owner-only screen itself (it enforces owner-only
# too, including sub-pages opened by params), KAN-4949.
PASSTHROUGH = (400, 403, 409, 423)
KEYBOARD_STATUS["owner_only"] = 403


def refusal(status: int, reason: str, **fields: Any) -> BodyError:
    """An error whose answer is {reason, ...}."""
    return BodyError(reason, status, {"reason": reason, **fields})


def _size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":")))


def _plain_int(value: Any) -> Optional[int]:
    """An int, or a string of digits (a query string), else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _count(value: Any, high: int = MAX_TEXT) -> Optional[int]:
    """A plain (non-bool) int from 0 to high, else None."""
    if isinstance(value, int) and not isinstance(value, bool):
        if 0 <= value <= high:
            return value
    return None


def _label(value: Any) -> Optional[str]:
    if isinstance(value, str) and len(value) <= 256:
        return value
    return None


def _key(value: Any) -> Optional[str]:
    if isinstance(value, str) and KEYBOARD_K.match(value):
        return value
    return None


def _name(value: Any) -> Optional[str]:
    if isinstance(value, str) and 0 < len(value) <= MAX_NAME:
        return value
    return None


#: Screens that are the owner's whatever the panel publishes (KAN-4949), so
#: a stale or wrong panel cannot open them. Compared with route_key.
SERVER_OWNER_ONLY = frozenset((
    "protection", "devices", "permissions", "permvalue", "link", "linkcode",
    "hotspot", "hotspotqr",
))
#: The owner's too while Moonraker's own protection level is not Open.
LOCKED_OWNER_ONLY = frozenset(("devmode",))


def protection_is_open() -> bool:
    """Is Moonraker's own protection level Open? Anything else, or a level
    that cannot be read, is not."""
    try:
        return muon_floor.protection_level() == muon_floor.LEVEL_OPEN
    except Exception:
        return False


def route_key(screen: str) -> str:
    """A screen id as owner-only routes are compared: lower case, without
    leading or trailing slashes or spaces."""
    return screen.strip().strip("/").strip().lower()


class PanelNav:
    def __init__(self, server: Server) -> None:
        self.server = server
        self._panel: Optional[BaseRemoteConnection] = None
        #: What the panel last published, validated; None until it does.
        self._state: Optional[Dict[str, Any]] = None
        self._last_seq = 0
        #: req_id -> (answer, the connection it was sent to)
        self._pending: Dict[
            str, Tuple[asyncio.Future, BaseRemoteConnection]] = {}
        #: KAN-9320: req_id -> (answer, the connection it was sent to), the
        #: same bookkeeping for keyboard calls
        self._kb_pending: Dict[
            str, Tuple[asyncio.Future, BaseRemoteConnection]] = {}
        #: req_id -> whose navigation it is
        self._callers: Dict[str, str] = {}
        #: caller -> when its recent navigations started
        self._starts: Dict[str, List[float]] = {}
        self._last_sent = float("-inf")
        self._dirty = False
        self._timer: Optional[asyncio.TimerHandle] = None
        for name, verb, handler in (
            ("publish", RequestType.POST, self._publish),
            ("state", RequestType.GET, self._get_state),
            ("navigate", RequestType.POST, self._navigate),
            ("navigate_result", RequestType.POST, self._navigate_result),
            ("keyboard_text", RequestType.POST, self._keyboard_text),
            ("keyboard_submit", RequestType.POST, self._keyboard_submit),
            ("keyboard_result", RequestType.POST, self._keyboard_result),
        ):
            server.register_endpoint(f"{PREFIX}/{name}", verb, handler)
        policy.register_notification_filter(NOTIFICATION, self._visible)
        server.register_event_handler(
            "websockets:client_identified", self._on_identified)
        server.register_event_handler(
            "websockets:client_removed", self._on_removed)

    # -- who is the panel ---------------------------------------------------

    @staticmethod
    def _is_local(conn: BaseRemoteConnection) -> bool:
        # The same address the floor trusts: a loopback peer, which the
        # gateway's sentinel is not, and the unix socket's 127.0.0.1.
        return muon_floor.local_address(
            getattr(conn, "authentication_ip", None))

    def _qualifies(self, conn: BaseRemoteConnection) -> bool:
        return (
            not conn.is_closed
            and conn.identified
            and conn.client_data.get("name") == PANEL_NAME
            and self._is_local(conn)
        )

    def _is_panel(self, conn: Optional[BaseRemoteConnection]) -> bool:
        return (
            conn is not None and conn is self._panel and self._qualifies(conn)
        )

    def _require_panel(self, web_request: WebRequest) -> BaseRemoteConnection:
        conn = web_request.get_client_connection()
        if conn is None or not self._is_panel(conn):
            raise refusal(403, "not_panel")
        return conn

    def _on_identified(self, conn: BaseRemoteConnection) -> None:
        if conn.client_data.get("name") != PANEL_NAME:
            return
        if not self._is_local(conn):
            logging.warning(
                "muon_panel: a non-local connection identified as the panel "
                "and is ignored")
            return
        if self._panel is not None and self._panel is not conn:
            self._drop_panel()
        self._panel = conn
        self._state = None
        self._changed()

    def _on_removed(self, conn: BaseRemoteConnection) -> None:
        if conn is self._panel:
            self._drop_panel()
            self._changed()

    def _drop_panel(self) -> None:
        self._panel = None
        self._state = None
        for fut, _ in (
            list(self._pending.values()) + list(self._kb_pending.values())
        ):
            if not fut.done():
                fut.set_exception(refusal(503, "panel_offline"))

    # -- the state ----------------------------------------------------------

    def view(self) -> Dict[str, Any]:
        if self._panel is None:
            return {"connected": False}
        if self._state is None:
            return {"connected": True}
        return {"connected": True, **self._state}

    def _changed(self) -> None:
        """Tell the other clients, at most NOTIFY_INTERVAL apart: while one
        is waiting its turn, a newer state replaces what it will send."""
        self._dirty = True
        if self._timer is not None:
            return
        loop = self.server.get_event_loop()
        wait = self._last_sent + NOTIFY_INTERVAL - loop.get_loop_time()
        if wait <= 0:
            self._flush()
        else:
            self._timer = loop.delay_callback(wait, self._flush)

    def _flush(self) -> None:
        self._timer = None
        if not self._dirty:
            return
        self._dirty = False
        self._last_sent = self.server.get_event_loop().get_loop_time()
        mask = [self._panel.uid] if self._panel is not None else []
        wsm: Any = self.server.lookup_component("websockets")
        wsm.notify_clients(NOTIFICATION, [self.view()], mask)

    def _visible(self, data: Any, connection: Any) -> Any:
        """Who is sent the state: whoever may read it by GET."""
        current = policy.state()
        if current is None:
            return data
        principal = policy.resolve_principal(
            connection, connection.ip_addr, connection.user_info,
            current.entry, current.home)
        if principal is None or not policy.decide_action(
                policy.READ, principal, current).allowed:
            return None
        return data

    @staticmethod
    def _checked(raw: Any) -> Dict[str, Any]:
        """The published state as the panel may say it, or a 400."""
        if not isinstance(raw, dict):
            raise refusal(400, "bad_state")
        if _size(raw) > MAX_STATE_BYTES:
            raise refusal(400, "state_too_large")
        seq = _plain_int(raw.get("seq", 0))
        if seq is not None and not 0 <= seq <= MAX_SEQ:
            raise refusal(400, "bad_seq")
        screen = _name(raw.get("screen"))
        params = raw.get("params")
        busy = raw.get("busy", False)
        routes = raw.get("owner_only_routes", [])
        updated_at = raw.get("updated_at")
        keyboard = PanelNav._checked_keyboard(raw.get("keyboard"))
        if (
            seq is None or screen is None
            or not isinstance(params, (dict, type(None)))
            or not isinstance(busy, bool)
            or not isinstance(routes, list) or len(routes) > MAX_ROUTES
            or any(_name(route) is None for route in routes)
            or isinstance(updated_at, bool)
            or not isinstance(updated_at, (int, float, str, type(None)))
        ):
            raise refusal(400, "bad_state")
        return {
            "seq": seq,
            "screen": screen,
            "params": params or {},
            "modal": raw.get("modal"),
            "busy": busy,
            "updated_at": updated_at,
            "owner_only_routes": list(routes),
            # KAN-9320: which keyboard is open, never what is typed
            "keyboard": keyboard,
        }

    @staticmethod
    def _checked_keyboard(raw: Any) -> Optional[Dict[str, Any]]:
        """null or {k, kind, label, title, min_len, max_len, length}: only
        those fields, so a panel cannot publish its typed value here."""
        if raw is None:
            return None
        if not isinstance(raw, dict):
            raise refusal(400, "bad_state")
        k = _key(raw.get("k"))
        kind = raw.get("kind")
        label = _label(raw.get("label", ""))
        title = _label(raw.get("title", ""))
        min_len = _count(raw.get("min_len", 0))
        max_len = _count(raw.get("max_len", MAX_TEXT))
        length = _count(raw.get("length", 0))
        if (
            k is None or kind not in ("text", "password")
            or label is None or title is None
            or min_len is None or max_len is None or length is None
        ):
            raise refusal(400, "bad_state")
        field = raw.get("field")
        # Only these keys are copied, so a typed value in the raw state never
        # reaches the published state or any client (the redaction, KAN-9320).
        # A missing or unknown field stays None: fail closed in _owner_only.
        published = {"k": k, "kind": kind,
                     "field": field if field in FIELDS else None,
                     "label": label, "title": title,
                     "min_len": min_len, "max_len": max_len, "length": length}
        if PanelNav._owner_only(published):
            if published["field"] is None:
                # No field published but it looks like Wi-Fi: fail closed,
                # and keep saying so after the text is blanked below.
                published["field"] = "secret"
            # A label or title can carry the SSID (a panel without the
            # blank-it change publishes it there): no remote consumer reads
            # text from an owner-only field.
            published["label"] = ""
            published["title"] = ""
        return published

    async def _publish(self, web_request: WebRequest) -> Dict[str, Any]:
        self._require_panel(web_request)
        state = self._checked(web_request.get("state"))
        # Moonraker's own count, so a client can compare it for if_seq
        # whatever the panel numbers.
        if state["seq"] <= self._last_seq:
            if self._last_seq >= MAX_SEQ:
                raise refusal(400, "bad_seq")
            state["seq"] = self._last_seq + 1
        self._last_seq = state["seq"]
        self._state = state
        self._changed()
        return {"seq": state["seq"]}

    async def _get_state(self, web_request: WebRequest) -> Dict[str, Any]:
        return self.view()

    # -- navigating -----------------------------------------------------

    def _caller(
        self, web_request: WebRequest
    ) -> Optional[policy.Principal]:
        """Who is asking, by muon_access's own reading of the request. None
        is nobody it admits, which is neither the owner nor an Operator."""
        access: Any = self.server.lookup_component("muon_access", None)
        state = (
            access.access_state() if access is not None
            else policy.AccessState())
        return policy.resolve_principal(
            web_request.transport, web_request.get_ip_address(),
            web_request.get_current_user(), state.entry, state.home)

    @staticmethod
    def _caller_key(
        web_request: WebRequest, principal: Optional[policy.Principal]
    ) -> Optional[str]:
        """Whose navigations are counted together: the muon access
        principal. None for the panel and local callers, who are exempt."""
        if principal is None:
            return f"ip:{web_request.get_ip_address()}"
        if principal.level >= policy.PANEL:
            return None
        return f"{principal.kind}:{principal.name}"

    def _check_caller(
        self, caller: Optional[str], pending: int = CALLER_PENDING,
        rate: int = CALLER_RATE
    ) -> None:
        """429 rate_limited past `pending` waiting or `rate` started in the
        last CALLER_WINDOW; counts this one when it passes."""
        if caller is None:
            return
        now = self.server.get_event_loop().get_loop_time()
        recent = [t for t in self._starts.get(caller, [])
                  if now - t < CALLER_WINDOW]
        waiting = sum(1 for who in self._callers.values() if who == caller)
        if waiting >= pending or len(recent) >= rate:
            self._starts[caller] = recent
            raise refusal(429, "rate_limited")
        self._starts[caller] = recent + [now]
        if len(self._starts) > 256:
            self._starts = {k: v for k, v in self._starts.items() if v and
                            now - v[-1] < CALLER_WINDOW}

    async def _navigate(self, web_request: WebRequest) -> Dict[str, Any]:
        screen = _name(web_request.get("screen"))
        params = web_request.get("params", None)
        if_seq = web_request.get("if_seq", None)
        if screen is None:
            raise refusal(400, "bad_screen")
        if params is None:
            params = {}
        if not isinstance(params, dict) or _size(params) > MAX_PARAMS_BYTES:
            raise refusal(400, "bad_params")
        if if_seq is not None:
            if_seq = _plain_int(if_seq)
            if if_seq is None:
                raise refusal(400, "bad_if_seq")
        panel, state = self._panel, self._state
        # Until the panel has published, which screens are the owner's is not
        # known, so there is nothing safe to forward.
        if panel is None or state is None or not self._qualifies(panel):
            raise refusal(503, "panel_offline")
        principal = self._caller(web_request)
        owner = principal is not None and principal.level >= policy.ADMIN
        owner_only = {route_key(r) for r in state["owner_only_routes"]}
        owner_only |= SERVER_OWNER_ONLY
        if not protection_is_open():
            owner_only |= LOCKED_OWNER_ONLY
        if route_key(screen) in owner_only and not owner:
            raise refusal(403, "owner_only")
        if if_seq is not None and if_seq != state["seq"]:
            raise refusal(409, "stale_seq", seq=state["seq"])
        caller = self._caller_key(web_request, principal)
        self._check_caller(caller)
        if len(self._pending) >= MAX_PENDING:
            raise refusal(429, "too_many_navigations")
        req_id = secrets.token_hex(8)
        fut: asyncio.Future = self.server.get_event_loop().create_future()
        self._pending[req_id] = (fut, panel)
        if caller is not None:
            self._callers[req_id] = caller
        try:
            panel.call_method(NAVIGATE_METHOD, {
                "req_id": req_id,
                "screen": screen,
                "params": params,
                "caller_role": principal.role if principal else policy.VIEWER,
                "caller_is_owner": owner,
                "caller_level": (
                    policy.LEVEL_NAMES[principal.level] if principal
                    else "none"),
            })
            try:
                answer = await asyncio.wait_for(fut, NAV_TIMEOUT)
            except asyncio.TimeoutError:
                raise refusal(504, "panel_timeout") from None
        finally:
            self._pending.pop(req_id, None)
            self._callers.pop(req_id, None)
        if answer["ok"]:
            # Moonraker's own count, whatever the panel says it reached
            return {"seq": (self._state or state)["seq"]}
        raise refusal(answer["status"], answer["reason"])

    async def _navigate_result(
        self, web_request: WebRequest
    ) -> Dict[str, Any]:
        conn = web_request.get_client_connection()
        if not self._is_panel(conn):
            logging.debug("muon_panel: navigate_result from a connection "
                          "that is not the panel, dropped")
            raise refusal(403, "not_panel")
        req_id = web_request.get("req_id", None)
        entry = self._pending.get(req_id) if isinstance(req_id, str) else None
        if entry is None or entry[1] is not conn:
            logging.debug("muon_panel: navigate_result for an unknown or "
                          "finished request, dropped")
            return {"accepted": False}
        ok = web_request.get("ok", False) is True
        status = _plain_int(web_request.get("status", None))
        reason = web_request.get("reason", None)
        fut = entry[0]
        if not fut.done():
            fut.set_result({
                "ok": ok,
                "status": status if status in PASSTHROUGH else 409,
                "reason": (
                    reason[:MAX_NAME] if isinstance(reason, str) and reason
                    else "refused"),
            })
        return {"accepted": True}

    # -- the keyboard (KAN-9320) ----------------------------------------

    def _may_type(self, web_request: WebRequest) -> None:
        """403 `forbidden` unless the caller may navigate (the `ui_settings`
        row under the printer's current openness, muon_access's own reading
        of the request) or first-run set-up is positively known to be under
        way (muon_setup said new or in_progress; an unknown state does not
        count), when anyone may type. The level table applies the same rule before the handler; it
        is checked again here, so the handler never relies on the table
        alone."""
        if muon_floor.setup_known_incomplete():
            return
        principal = self._caller(web_request)
        access: Any = self.server.lookup_component("muon_access", None)
        state = (
            access.access_state() if access is not None
            else policy.AccessState())
        if principal is None or not policy.decide_action(
                policy.ACTIONS["ui_settings"], principal, state).allowed:
            raise refusal(403, "forbidden")

    def _caller_role(self, web_request: WebRequest) -> str:
        """The caller's role for the keyboard: "owner" for a request from the
        device itself (the panel), muon-link's X-Muon-Caller-Role when, and
        only when, the request is muon-link's own (a gateway address AND a
        user muon_gateway authenticated, which cannot be had from anywhere
        else), else "none". Never read from the request body."""
        ip = web_request.get_ip_address()
        if muon_floor.local_address(ip):
            return "owner"
        user = web_request.get_current_user()
        if not (
            muon_floor._is_gateway_address(ip) and user is not None
            and getattr(user, "source", None) == muon_floor.GATEWAY_USER_SOURCE
        ):
            return "none"
        headers: Any = web_request.get_http_headers()
        if headers is None:
            return "none"
        if hasattr(headers, "get_list"):
            values = headers.get_list(CALLER_ROLE_HEADER)
        else:
            values = [v for n, v in dict(headers).items()
                      if n.lower() == CALLER_ROLE_HEADER.lower()]
        if len(values) != 1:
            return "none"
        role = str(values[0]).strip().lower()
        return role if role in CALLER_ROLES else "none"

    @staticmethod
    def _owner_only(keyboard: Dict[str, Any]) -> bool:
        field = keyboard.get("field")
        if field in OWNER_ONLY_FIELDS:
            return True
        if field == "text":
            return False
        return (
            keyboard["kind"] == "password"
            or bool(WIFI_LOOKING.search(keyboard["label"]))
            or bool(WIFI_LOOKING.search(keyboard["title"]))
        )

    def _guard_field(
        self, web_request: WebRequest, keyboard: Dict[str, Any]
    ) -> str:
        """403 owner_only on a network or secret field unless the caller is
        the Owner. Returns the role to forward to the panel."""
        role = self._caller_role(web_request)
        if role != "owner" and self._owner_only(keyboard):
            # AWAITING COS APPROVAL: a phone setting the printer up (role
            # "setup") may type Wi-Fi details, and only while muon_setup
            # positively says the printer is still being set up (no owner).
            # Unknown, migrating or complete is refused.
            if not (role == "setup" and muon_floor.setup_known_incomplete()):
                raise refusal(403, "owner_only")
        return role

    def _open_keyboard(self, k: Any) -> Tuple[
            BaseRemoteConnection, Dict[str, Any]]:
        """The panel and its open keyboard, when `k` is that keyboard's."""
        panel, state = self._panel, self._state
        if panel is None or not self._qualifies(panel):
            raise refusal(503, "panel_offline")
        keyboard = state.get("keyboard") if state is not None else None
        if keyboard is None or keyboard["k"] != k:
            raise refusal(409, "keyboard_closed")
        return panel, keyboard

    async def _keyboard_text(self, web_request: WebRequest) -> Dict[str, Any]:
        self._may_type(web_request)
        k = _key(web_request.get("k", None))
        text = web_request.get("text", None)
        if k is None or not isinstance(text, str):
            raise refusal(400, "bad_params")
        # Never log `text`, nor put it in an error: only its length.
        if len(text) > MAX_TEXT:
            raise refusal(400, "too_long")
        if any(unicodedata.category(c) in ("Cc", "Cs") for c in text):
            raise refusal(400, "invalid_text")
        panel, keyboard = self._open_keyboard(k)
        if len(text) > keyboard["max_len"]:
            raise refusal(400, "too_long")
        role = self._guard_field(web_request, keyboard)
        return await self._forward_keyboard(
            web_request, panel,
            {"k": k, "op": "text", "text": text, "role": role})

    async def _keyboard_submit(
        self, web_request: WebRequest
    ) -> Dict[str, Any]:
        self._may_type(web_request)
        k = _key(web_request.get("k", None))
        if k is None:
            raise refusal(400, "bad_params")
        panel, keyboard = self._open_keyboard(k)
        role = self._guard_field(web_request, keyboard)
        return await self._forward_keyboard(
            web_request, panel, {"k": k, "op": "submit", "role": role})

    async def _forward_keyboard(
        self, web_request: WebRequest, panel: BaseRemoteConnection,
        params: Dict[str, Any]
    ) -> Dict[str, Any]:
        principal = self._caller(web_request)
        caller = self._caller_key(web_request, principal)
        if caller is not None:
            caller = f"keyboard:{caller}"
        self._check_caller(caller, KEYBOARD_PENDING, KEYBOARD_RATE)
        if len(self._kb_pending) >= MAX_PENDING:
            raise refusal(429, "too_many_navigations")
        req_id = secrets.token_hex(8)
        fut: asyncio.Future = self.server.get_event_loop().create_future()
        self._kb_pending[req_id] = (fut, panel)
        if caller is not None:
            self._callers[req_id] = caller
        try:
            panel.call_method(KEYBOARD_METHOD, {"req_id": req_id, **params})
            try:
                answer = await asyncio.wait_for(fut, NAV_TIMEOUT)
            except asyncio.TimeoutError:
                raise refusal(504, "panel_timeout") from None
        finally:
            self._kb_pending.pop(req_id, None)
            self._callers.pop(req_id, None)
        if answer["ok"]:
            return {"ok": True, "length": answer["length"]}
        raise refusal(answer["status"], answer["error"])

    async def _keyboard_result(
        self, web_request: WebRequest
    ) -> Dict[str, Any]:
        conn = web_request.get_client_connection()
        if not self._is_panel(conn):
            logging.debug("muon_panel: keyboard_result from a connection "
                          "that is not the panel, dropped")
            raise refusal(403, "not_panel")
        req_id = web_request.get("req_id", None)
        entry = (
            self._kb_pending.get(req_id) if isinstance(req_id, str) else None)
        if entry is None or entry[1] is not conn:
            logging.debug("muon_panel: keyboard_result for an unknown or "
                          "finished request, dropped")
            return {"accepted": False}
        ok = web_request.get("ok", False) is True
        error = web_request.get("error", None)
        if not (isinstance(error, str) and KEYBOARD_ERROR.match(error)):
            error = "refused"
        fut = entry[0]
        if not fut.done():
            fut.set_result({
                "ok": ok,
                "error": error,
                "status": KEYBOARD_STATUS.get(error, 409),
                "length": _count(web_request.get("length", None)) or 0,
            })
        return {"accepted": True}

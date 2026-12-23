# MUON, KAN-203 -- who is calling muon_setup, and whether they may.
#
# Spec 02 §3 (specs/m1-first-run-setup in Muon-3D/OrcaSlicer) and 07 S5/S6.
# Classified once per request, from the address Moonraker already resolved
# (nginx's X-Real-IP, validated by utils/real_ip.py) and the user
# authorization.py stamped. The floor still applies on top: `reset` is in
# muon_floor.FLOOR_PREFIXES, so a network caller never reaches the handler.
#
# KAN-436 adds `bluetooth` (ADR 0032 D4 and D7, in Muon_Internal_Documentation
# 40-audits/decisions/0032-iroh-ble-on-the-m1.md): a phone on muon-link's
# Bluetooth transport. Its rights follow `state`, so every check here takes
# whether setup is complete (rights_of).

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from typing import (
    TYPE_CHECKING, AbstractSet, Any, Callable, Iterable, List, Mapping,
    Optional, Set
)
from urllib.parse import urlsplit

from ... import muon_access_policy, muon_floor
from ...common import TransportType
from ...utils.exceptions import ServerError

if TYPE_CHECKING:
    from ...common import WebRequest

PANEL = "panel"
HOTSPOT = "hotspot"
LAN = "lan"
REMOTE = "remote"
#: KAN-436, ADR 0032 D4: a phone on muon-link's Bluetooth transport.
BLUETOOTH = "bluetooth"
INTERNAL = "internal"
OTHER = "other"

#: muon-link's forwarded requests carry this address (GATE-2(b)).
GATEWAY_SENTINEL = muon_floor.GATEWAY_SENTINEL
#: ...and this one when the connection started on the Bluetooth transport
#: (ADR 0032 D4 rule 3). muon_gateway binds a token to it only when muon-link
#: asks for a Bluetooth one.
BLUETOOTH_SENTINEL = muon_floor.BLUETOOTH_SENTINEL
GATEWAY_USER_SOURCE = muon_floor.GATEWAY_USER_SOURCE
#: How muon_gateway names the device a token is for: by its own key.
GATEWAY_USER_PREFIX = "muon-link:"
#: The hotspot's subnet: NetworkManager's shared mode on ap0.
HOTSPOT_NET = ipaddress.ip_network("10.42.0.0/24")
HOTSPOT_ADDRESS = "10.42.0.1"

# What each kind of caller may do (02 §3). `internal` is another component in
# this process, so it is treated as the panel.
READ_STATE = frozenset({PANEL, HOTSPOT, LAN, REMOTE, INTERNAL})
READ = frozenset({PANEL, HOTSPOT, LAN, INTERNAL})
WRITE = frozenset({PANEL, HOTSPOT, LAN, INTERNAL})
PANEL_ONLY = frozenset({PANEL, INTERNAL})
#: 02 §3: `reset` is the one thing another component may not do.
RESET = frozenset({PANEL})

#: Which driver surface a write from each kind of caller claims (01 §3). A
#: Bluetooth caller's claim is always `bluetooth`, whatever kind it names
#: (ADR 0032 D7 "Caller class"): the panel's words come from the transport.
SURFACE_FOR_KIND = {PANEL: "panel", HOTSPOT: "phone", LAN: "web",
                    BLUETOOTH: "bluetooth"}

#: SEC-8 Level 1 (02 §3): who loses setup writes once setup is complete. The
#: panel and in-process calls keep them. A paired client arrives as `remote`,
#: which may not write setup at all.
PROTECTED_KINDS = frozenset({HOTSPOT, LAN})


def caller_kind(webreq: WebRequest) -> str:
    return _kind(
        webreq.get_subscribable(), webreq.get_current_user(),
        webreq.get_ip_address())


def connection_kind(connection: Any) -> str:
    """caller_kind() for a websocket (or other remote) connection, from the
    same three things: its transport type, its user and its address. Used to
    filter what each connection is sent (KAN-429)."""
    return _kind(
        connection, getattr(connection, "user_info", None),
        getattr(connection, "ip_addr", None))


def _kind(transport: Any, user: Any, ip: Any) -> str:
    if getattr(transport, "transport_type", None) == TransportType.INTERNAL:
        return INTERNAL
    if user is not None and getattr(user, "source", None) == GATEWAY_USER_SOURCE:
        # The user is muon_gateway's: its one-shot token came over the uid-0
        # socket and is bound to the address muon-link asked for, so a token
        # minted for Bluetooth arrives only with 192.0.2.2 and one minted for
        # a paired session only with 192.0.2.1 (Authorization's
        # _check_oneshot_token compares them). Both halves are needed.
        if _same_address(ip, BLUETOOTH_SENTINEL):
            return BLUETOOTH
        return REMOTE
    if ip is None:
        # MQTT and the like: no address, so nothing to trust.
        return OTHER
    if _same_address(ip, GATEWAY_SENTINEL):
        return REMOTE
    if _same_address(ip, BLUETOOTH_SENTINEL):
        # The Bluetooth address without the gateway's token is not the
        # gateway: muon-link never forwards it unauthenticated. Unlike
        # `remote`, it grants hotspot rights, so an address alone must never
        # reach them (ADR 0032 D4).
        return OTHER
    if muon_floor.local_address(ip):
        return PANEL
    if _in_network(ip, HOTSPOT_NET):
        return HOTSPOT
    if user is not None and muon_floor.NETWORK_ROLE in getattr(user, "groups", []):
        return LAN
    return OTHER


def rights_of(kind: str, complete: bool) -> str:
    """The kind whose rights a caller has (ADR 0032 D4 rule 4).

    `bluetooth` has the hotspot's rights while setup is not complete and the
    rights of `remote` after. Every other kind is its own. Pass
    `complete=True` whenever the state is not known yet: the narrower rights.
    """
    if kind == BLUETOOTH:
        return REMOTE if complete else HOTSPOT
    return kind


def require(kind: str, allowed: Iterable[str], complete: bool = True) -> None:
    """403 unless this caller's rights are among `allowed`. The message names
    the caller's own kind, `bluetooth` included."""
    if rights_of(kind, complete) not in allowed:
        raise ServerError(f"muon_setup: not allowed from {kind}", 403)


def refuse_if_protected(kind: str, state: str) -> None:
    """403 `protected` (08) for a LAN or hotspot write to a set-up printer the
    owner has protected (SEC-8 Level 1, 02 §3).

    Only after `complete`: during setup the phone and the web page are how the
    printer gets set up at all, and the owner can only protect it from the
    panel. Read the level on every call, since the panel can change it at any
    moment. The callers that keep a write -- claiming the driver and
    dismissing the card -- do not call this.
    """
    if (
        kind in PROTECTED_KINDS
        and state == "complete"
        and muon_floor.protection_level() == muon_floor.LEVEL_PROTECTED
    ):
        raise ServerError("muon_setup: protected", 403)


# --------------------------------------------------------------------------
# KAN-429, KAN-13115: who is shown the account link's code.
#
# 02 §5.9 mirrors muon-link's LinkPhase into `steps.remote.link`, `code` and
# `url` included. The code can be used by whoever has it, so it goes to the
# printer's own screen, and to the device that sets the printer up, in answers
# to requests that carry its token (Holder.view). Every other reader, and every
# notification to anybody but the screen, gets `remote.link` without them. The
# rest of it, `phase` and `expires_at` included, is unchanged.
# --------------------------------------------------------------------------

LINK_SECRETS = ("code", "url")
#: The notification muon_setup sends its state on (__init__.py).
CHANGED_NOTIFICATION = "muon_setup_changed"


def without_link_code(link: Any) -> Any:
    """A link phase without its code and url. Never changes `link`."""
    if not isinstance(link, dict) or not any(k in link for k in LINK_SECRETS):
        return link
    return {k: v for k, v in link.items() if k not in LINK_SECRETS}


def account_check(account: Any) -> Optional[str]:
    """A value a client compares with the same of its own account, to tell
    whether a waiting link is its own, without being told whose it is."""
    if not isinstance(account, str) or not account.strip():
        return None
    return hashlib.sha256(
        account.strip().lower().encode()).hexdigest()[:16]


def with_account_check(state: Any) -> Any:
    """`state` for the device that sets the printer up: an account link that
    waits for the press at the printer says whose it is, as a check value.
    Never changes `state`."""
    steps = state.get("steps") if isinstance(state, dict) else None
    remote = steps.get("remote") if isinstance(steps, dict) else None
    link = remote.get("link") if isinstance(remote, dict) else None
    if not isinstance(link, dict) or link.get("phase") != "offer":
        return state
    link = dict(link, account_check=account_check(link.get("account")))
    return dict(state, steps=dict(steps, remote=dict(  # type: ignore[arg-type]
        remote, link=link)))  # type: ignore[arg-type]


def without_link_secrets(state: Any) -> Any:
    """`state` with `steps.remote.link`'s code and url removed.

    Never changes `state` itself, which may be the one payload every
    connection is sent: it copies only the dicts on the path it changes,
    and returns `state` unchanged when there is nothing to remove.
    """
    if not isinstance(state, dict):
        return state
    steps = state.get("steps")
    remote = steps.get("remote") if isinstance(steps, dict) else None
    link = remote.get("link") if isinstance(remote, dict) else None
    if not isinstance(link, dict) or not any(k in link for k in LINK_SECRETS):
        return state
    out = dict(state)
    out_steps = dict(steps)  # type: ignore[arg-type]
    out_remote = dict(remote)  # type: ignore[arg-type]
    out_remote["link"] = without_link_code(link)
    out_steps["remote"] = out_remote
    out["steps"] = out_steps
    return out


def without_owner_account(state: Any) -> Any:
    """`state` for a caller without the contact details. Under steps.remote,
    the step and the mirrored link phase carry an empty `account` and a
    `linked` boolean taken from what is stored. Never changes `state`."""
    if not isinstance(state, dict):
        return state
    steps = state.get("steps")
    remote = steps.get("remote") if isinstance(steps, dict) else None
    if not isinstance(remote, dict):
        return state
    link = remote.get("link")
    linked = bool(remote.get("account")) or (
        isinstance(link, dict) and link.get("phase") == "linked")
    step = dict(remote, account="", linked=linked)
    if isinstance(link, dict):
        step["link"] = muon_access_policy.without_account(link)
    return dict(state, steps=dict(steps, remote=step))  # type: ignore[arg-type]


#: KAN-13115: `live` -- what the person setting up types and picks -- is for
#: the printer's own screen.
LIVE_READERS = PANEL_ONLY


class LiveState(dict):  # type: ignore[type-arg]
    """A state in which only `live` changed: nothing new for anybody but
    LIVE_READERS."""


def without_live(state: Any) -> Any:
    """`state` with `live` empty. Never changes `state`."""
    if not isinstance(state, dict) or state.get("live") is None:
        return state
    return dict(state, live=None)


def answer_for(
    result: Any, webreq: WebRequest,
    view: Callable[[Any], Any] = lambda state: state,
) -> Any:
    """A muon_setup answer, a state or an envelope around one, shaped for
    this caller. `view` is Holder.view for the device behind it."""
    if isinstance(result, dict):
        if isinstance(result.get("state"), dict):
            result = dict(result, state=view(result["state"]))
        elif "steps" in result:
            result = view(result)
    if muon_access_policy.caller_sees_owner_contact(
        webreq.get_subscribable(), webreq.get_ip_address(),
        webreq.get_current_user(),
    ):
        return result
    if isinstance(result, dict) and isinstance(result.get("state"), dict):
        return dict(result, state=without_owner_account(result["state"]))
    return without_owner_account(result)


def filter_changed_notification(
    data: Any, connection: Any,
    view: Callable[[Any], Any] = lambda state: state,
) -> Any:
    """muon_setup_changed as one connection may be sent it.

    Registered with muon_access_policy.register_notification_filter, which
    websockets.notify_clients runs for every connection. The payload is
    `[state]`. `view` is Holder.view for the device behind the connection; a
    connection carries no token, so the account link's code goes to the
    printer's own screen only.
    """
    if not isinstance(data, (list, tuple)) or not data:
        return data
    state = data[0]
    if not isinstance(state, dict):
        return data
    if isinstance(state, LiveState) and (
        connection_kind(connection) not in LIVE_READERS
    ):
        return None
    trimmed = view(state)
    if not muon_access_policy.caller_sees_owner_contact(
        connection, getattr(connection, "ip_addr", None),
        getattr(connection, "user_info", None),
    ):
        trimmed = without_owner_account(trimmed)
    if trimmed == state:
        return data
    return [trimmed, *data[1:]]


# --------------------------------------------------------------------------
# The code a Bluetooth phone shows (ADR 0032 D7 "State").
#
# The gateway sends the SEC-7 comparison value of the Bluetooth connection as
# `X-Muon-Ble-Code: F6QTDH`, and drops whatever header the client sent. It is
# six symbols of Crockford's base32 alphabet, upper case, no separator:
# muon_link_crypto's `Sas` (pairing.rs, SAS_SYMBOLS = 6) drawn from
# base32.rs's ALPHABET, "0123456789ABCDEFGHJKMNPQRSTVWXYZ" -- no I, L, O or U.
# The panel shows it as `F6Q TDH`; that grouping is the panel's, not ours.
# --------------------------------------------------------------------------

BLE_CODE_HEADER = "X-Muon-Ble-Code"
BLE_CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_BLE_CODE_RE = re.compile(r"[0-9A-HJKMNP-TV-Z]{6}")


def ble_code(webreq: WebRequest) -> Optional[str]:
    """The well-formed code this request carries, else None.

    Only a header from the gateway is read, so call it for a `bluetooth`
    caller only. A second copy of the header is malformed, not a choice.
    """
    headers = webreq.get_http_headers()
    if headers is None:
        return None
    get_list = getattr(headers, "get_list", None)
    if get_list is not None:
        values = get_list(BLE_CODE_HEADER)
        if len(values) != 1:
            return None
        value: Optional[str] = values[0]
    else:
        value = headers.get(BLE_CODE_HEADER)
    if not isinstance(value, str) or not _BLE_CODE_RE.fullmatch(value):
        return None
    return value


def _same_address(ip: Any, other: Any) -> bool:
    try:
        return ipaddress.ip_address(str(ip)) == other
    except ValueError:
        return False


def _in_network(ip: Any, net: Any) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    try:
        return ipaddress.ip_address(str(ip)) in net
    except ValueError:
        return False


# --------------------------------------------------------------------------
# HTTP write hygiene (02 §3, 07 S6): CSRF and DNS rebinding.
#
# At Level 0 a browser on the owner's LAN is trusted by address alone, so any
# web page that browser visits could otherwise post a setup write to the
# printer. Two things stop it:
#
#   * `Content-Type: application/json`. A cross-origin form cannot send it,
#     and a cross-origin fetch that sets it needs a CORS preflight Moonraker
#     does not grant.
#   * a Host (and Origin, when present) that names this printer. A rebinding
#     page is same-origin with itself, so the only thing it cannot control is
#     that its Host header is its own domain, not the printer's.
#
# The websocket gets the Host check too, which 02 §3 does not ask for. The
# spec leans on Moonraker's websocket origin check, but Tornado's default
# check_origin compares the Origin's host with the Host header, and under DNS
# rebinding both are the attacker's domain, so it passes. The upgrade
# request's Host is still the attacker's domain, though, and a browser that
# really is talking to the printer always names the printer there.
# --------------------------------------------------------------------------

_PORT_RE = re.compile(r":\d+$")


def bare_host(value: Optional[str]) -> Optional[str]:
    """Lower-cased host without port, brackets or IPv6 zone."""
    if not value:
        return None
    host = value.strip().lower()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = _PORT_RE.sub("", host)
    host = host.split("%", 1)[0]
    return host.rstrip(".") or None


def origin_host(origin: Optional[str]) -> Optional[str]:
    if not origin:
        return None
    try:
        parts = urlsplit(origin.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    return bare_host(parts.netloc.rsplit("@", 1)[-1])


def allowed_hosts(hostname: Optional[str], addresses: Iterable[str]) -> Set[str]:
    """The names a browser can legitimately use to reach this printer.

    02 §3 lists `localhost:100` for the panel. The MuonUI vhost forwards
    `Host $host`, which drops the port, so the panel's requests arrive as
    `localhost`; ports are ignored throughout, since a rebinding page controls
    the port as freely as the path. Only the name matters.
    """
    hosts = {HOTSPOT_ADDRESS, "muon3d.local", "localhost", "127.0.0.1", "::1"}
    if hostname:
        name = hostname.strip().lower()
        hosts.update({name, f"{name}.local"})
    for addr in addresses:
        host = bare_host(addr)
        if host:
            hosts.add(host)
    return hosts


def printer_hosts(server: Any) -> Set[str]:
    """allowed_hosts() for this printer: its hostname, and every address the
    machine component reports for its network interfaces."""
    addresses: List[str] = []
    machine = server.lookup_component("machine", None)
    if machine is not None:
        network = machine.get_system_info().get("network", {})
        for info in network.values():
            for addr in info.get("ip_addresses", []):
                if isinstance(addr.get("address"), str):
                    addresses.append(addr["address"])
    return allowed_hosts(socket.gethostname(), addresses)


def check_hygiene(
    webreq: WebRequest,
    hosts: Set[str],
    component: str = "muon_setup",
    extra_origins: AbstractSet[str] = frozenset(),
    host_exempt: bool = False,
) -> None:
    """Raise 415/403 for a write that fails 02 §3's rules.

    Only a request that arrived over HTTP (plain, or JSON-RPC over HTTP) or a
    websocket has headers to check. An internal call has none and is not a
    browser. `component` names the refusing component in the error, since
    muon_link applies the same rules to its writes. `extra_origins` are whole
    Origin values accepted besides the printer's own names, compared exactly;
    muon_setup passes none.

    `host_exempt` skips the Host allow-list and nothing else. muon_setup sets
    it for a `bluetooth` caller only (KAN-436): muon-link-client's HTTP
    encoder always writes `Host: printer` and refuses a caller-supplied Host
    (crates/muon-link-client/src/http.rs, RESERVED), and the gateway forwards
    it unchanged, so the app cannot name the printer there. The Host rule is
    against DNS rebinding from a browser, and a `bluetooth` request carries
    muon_gateway's one-shot token bound to 192.0.2.2, which no browser page
    can hold. Content-Type, and Origin when one is sent, are still checked.
    """
    headers: Optional[Mapping[str, str]] = webreq.get_http_headers()
    if headers is None:
        return
    transport = webreq.get_subscribable()
    is_websocket = (
        not webreq.is_plain_http()
        and getattr(transport, "transport_type", None) == TransportType.WEBSOCKET
    )
    if webreq.is_plain_http():
        ctype = (headers.get("Content-Type") or "").strip().lower()
        if not ctype.startswith("application/json"):
            raise ServerError(
                f"{component}: writes need Content-Type: application/json", 415
            )
    if not host_exempt:
        host = bare_host(headers.get("Host"))
        if host is None or host not in hosts:
            raise ServerError(f"{component}: Host is not this printer", 403)
    if is_websocket:
        return
    origin = headers.get("Origin")
    if origin is None or origin in extra_origins:
        return
    if origin_host(origin) not in hosts:
        raise ServerError(f"{component}: Origin is not this printer", 403)

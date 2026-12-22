# MUON, KAN-203 -- the network step: scan, join, region confirm (spec
# 01 §2.1, 02 §5.5, §5.6 and §5.6a, 03 §4). Work package MR-3.
#
# A join is an `op` ({kind: "join"}) so the HTTP answer comes back at once and
# the surfaces watch `op.phase` move through saving -> region (when asked) ->
# associating -> authenticating -> dhcp -> internet_check -> update_check.
# The region apply inside a join is the same code as POST .../region
# ({kind: "region_apply"}); they differ only in which field records a failure.
#
# Today's image predates OS-2 (stable Aux join codes), OS-3 (hidden networks),
# the region routes (KAN-321) and GET /wifi/uplink (W5). Every fallback is
# marked `# until OS-2` or `# until OS-3` so removing them is one grep.
#
# Secrets (02 §5.6 step 8, 07 S2): the psk goes from the request straight to
# Aux's POST /wifi/connect and nowhere else. It is never stored in the
# document or the op, never logged, and never carried inside an exception:
# refusals are raised `from None` so no traceback holds the connect argv.

from __future__ import annotations

import asyncio
import fcntl
import ipaddress
import logging
import os
import re
import socket
import struct
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from . import caller, clock, holder, model, psk_seal, update
from ...utils.exceptions import ServerError

if TYPE_CHECKING:
    from . import MuonSetup, OpHandle, WriteContext
    from ...common import WebRequest

#: 03 §4: how long the whole join may take; the connect call itself gets
#: longer because Aux's rollback budget sits on top of it.
CONNECT_TIMEOUT = 60.0
SCAN_TIMEOUT = 15.0
REGION_TIMEOUT = 60.0
#: GET /wifi/device/status while a join runs (03 §4).
STATUS_POLL = 0.5

#: The interface behind each `kind` of the network step.
UPLINK_INTERFACES = {"wifi": "wlan0", "ethernet": "eth0"}

JOIN_PHASES = ("saving", "region", "associating", "authenticating",
               "dhcp", "internet_check", "update_check")

#: Aux's GET /wifi/device/status `state`, mapped onto the phases (03 §4
#: step 2). Keys are `wifi_state_detail` output: the bracketed part of nmcli's
#: "connecting (...)" device words, or the bare word.
DEVICE_PHASES = {
    "prepare": "associating",
    "configuring": "associating",
    "need authentication": "authenticating",
    "getting ip configuration": "dhcp",
    "checking ip connectivity": "dhcp",
    "starting secondary connections": "dhcp",
    "connecting": "associating",
    "connected": "internet_check",
    # NetworkManager's own short names, and the connection vocabulary.
    "preparing": "associating",
    "need-auth": "authenticating",
    "ip-config": "dhcp",
    "ip-check": "dhcp",
    "secondaries": "dhcp",
    "activating": "associating",
    "activated": "internet_check",
}

# Two vocabularies reach this file. Aux's GET /wifi/device/status relays
# `nmcli device status`, whose STATE words are "connected", "connected
# (externally)", "connecting (prepare)", "connection failed" and so on; it
# never says "activated". `nmcli connection show` GENERAL.STATE (Aux's
# GET /wifi/show) says "activated"/"activating"/"deactivated". Both go through
# `wifi_state_class`, so a comparison cannot read the wrong one.
_STATE_NUMBERED = re.compile(r"^\d+\s*\((.*)\)$")
_CONNECTED_WORDS = ("connected", "activated")
_CONNECTING_WORDS = (
    "connecting", "activating", "preparing", "configuring", "need-auth",
    "ip-config", "ip-check", "secondaries")
_FAILED_WORDS = ("failed", "connection failed")


def wifi_state_detail(state: Any) -> str:
    """A device/connection state word, lower-cased and unwrapped: "100
    (connected)" -> "connected"; "connecting (prepare)" -> "prepare"."""
    if not isinstance(state, str):
        return ""
    text = state.strip().lower()
    numbered = _STATE_NUMBERED.match(text)
    if numbered:
        text = numbered.group(1).strip()
    if text.startswith("connecting (") and text.endswith(")"):
        return text[len("connecting ("):-1].strip()
    return text


def wifi_state_class(state: Any) -> str:
    """Classify an nmcli device or connection state as "connected",
    "connecting", "failed" or "other" ("disconnected", "unavailable",
    "deactivating", "deactivated", None, junk)."""
    if not isinstance(state, str):
        return "other"
    text = state.strip().lower()
    numbered = _STATE_NUMBERED.match(text)
    if numbered:
        text = numbered.group(1).strip()
    head = text.split("(", 1)[0].strip()
    if text in _FAILED_WORDS:
        return "failed"
    if head in _CONNECTED_WORDS:
        return "connected"
    if head in _CONNECTING_WORDS:
        return "connecting"
    if text in _CONNECTING_WORDS:
        return "connecting"
    return "other"


def wifi_state_phase(state: Any) -> Optional[str]:
    """The join phase a device state stands for, or None."""
    detail = wifi_state_detail(state)
    phase = DEVICE_PHASES.get(detail)
    if phase is None:
        kind = wifi_state_class(state)
        phase = {"connected": "internet_check",
                 "connecting": "associating"}.get(kind)
    return phase


SECURITY_KINDS = ("open", "owe", "wep", "wpa2", "wpa3", "wpa2_wpa3",
                  "enterprise")
#: How Aux's free `security` text sorts (02 §5.5). nmcli's SECURITY column
#: is things like "WPA2", "WPA1 WPA2", "802.1X", "" or "OWE".
SECURITY_MAP = {
    "": "open",
    "--": "open",
    "OPEN": "open",
    "OWE": "owe",
    "WEP": "wep",
    "802.1X": "enterprise",
    "WPA3": "wpa3",
    "WPA2 WPA3": "wpa2_wpa3",
    "WPA3 WPA2": "wpa2_wpa3",
}
_HEX64 = set("0123456789abcdefABCDEF")


def register(setup: MuonSetup) -> None:
    reg = setup.register_endpoint
    reg("/server/muon/setup/networks", ["GET"],
        lambda webreq: handle_networks(setup, webreq))
    reg("/server/muon/setup/network", ["POST"],
        lambda webreq: handle_network(setup, webreq))
    reg("/server/muon/setup/region", ["POST"],
        lambda webreq: handle_region(setup, webreq))

    setup.boot_op_handlers["join"] = lambda doc: _on_join_boot(setup, doc)
    setup.live_refreshers.append(lambda: _refresh_cleanup(setup))


def _on_join_boot(setup: MuonSetup, doc: Dict[str, Any]) -> None:
    setup._mark_interrupted(doc, doc["op"])


async def prepare_boot_cleanup(setup: MuonSetup, stored: Dict[str, Any]) -> None:
    # Save ownership before _load() can persist an interrupted op as None.
    if stored.get("version") != model.SCHEMA_VERSION:
        return
    op = stored.get("op")
    if isinstance(op, dict) and op.get("kind") == "join" and op.get("forget") is True:
        ssid = op.get("ssid")
        if isinstance(ssid, str) and ssid:
            if op.get("connect_started") is False:
                await _clear_cleanup(setup, ssid)
            else:
                # Legacy ops had no flag; retain their conservative recovery.
                await remember_cleanup(setup, ssid)


async def remember_cleanup(setup: MuonSetup, ssid: str) -> None:
    async with setup._lock:
        pending = setup._internal.get("join_cleanup_ssid")
        if pending == ssid:
            return
        if pending is not None:
            raise ServerError("a previous join cleanup is still pending", 409)
        setup._internal["join_cleanup_ssid"] = ssid
        try:
            await setup._persist_internal()
        except BaseException:
            setup._internal.pop("join_cleanup_ssid", None)
            raise


async def _clear_cleanup(
    setup: MuonSetup, ssid: str, handle: Optional[OpHandle] = None
) -> bool:
    async with setup._lock:
        if handle is not None and not handle.current():
            return False
        pending = setup._internal.get("join_cleanup_ssid")
        if pending is None:
            return True
        if pending != ssid:
            return False
        setup._internal.pop("join_cleanup_ssid")
        try:
            await setup._persist_internal()
        except BaseException:
            setup._internal["join_cleanup_ssid"] = ssid
            raise
        return True


def resume_cleanup(setup: MuonSetup) -> None:
    if setup._closed or setup.read_only_version is not None or setup.doc is None:
        return
    if (setup.doc.get("op") or {}).get("kind") == "join":
        return  # Ownership is reserved while a live join may still succeed.
    ssid = setup._internal.get("join_cleanup_ssid")
    task = setup._join_cleanup
    if isinstance(ssid, str) and ssid and (task is None or task.done()):
        setup._join_cleanup = setup._spawn(_join_cleanup(setup, ssid))


async def _refresh_cleanup(setup: MuonSetup) -> None:
    resume_cleanup(setup)
    if setup._internal.get("wifi_to_forget"):
        await forget_added(setup)


# --------------------------------------------------------------------------
# The Wi-Fi a turned-away device added (KAN-13115). The list is stored, so a
# power cut or an Aux that does not answer only delays it.
# --------------------------------------------------------------------------

def _forget_soon(setup: MuonSetup, ssid: str) -> bool:
    return ssid in (setup._internal.get("wifi_to_forget") or [])


def forget_later(setup: MuonSetup, ssids: List[str]) -> None:
    waiting = list(setup._internal.get("wifi_to_forget") or [])
    waiting += [ssid for ssid in ssids if ssid not in waiting]
    if waiting:
        setup._internal["wifi_to_forget"] = waiting


async def _keep(setup: MuonSetup, ssid: str) -> None:
    """Somebody joins this network again before it was forgotten."""
    if _forget_soon(setup, ssid):
        setup._internal["wifi_to_forget"].remove(ssid)
        await setup._persist_internal()


async def forget_added(setup: MuonSetup) -> None:
    """A join waits while this runs (handle_network), and the reverse.

    Forgetting the network in use also leaves it. It is not disconnected
    first: Aux takes that for somebody's wish to stay offline, and a network
    saved earlier would not come back."""
    if setup._forget_lock.locked():
        return
    async with setup._forget_lock:
        for ssid in list(setup._internal.get("wifi_to_forget") or []):
            op = (setup.doc or {}).get("op") or {}
            if op.get("kind") == "join":
                return
            if not await _forget_profile(setup, ssid):
                return
            setup._internal["wifi_to_forget"].remove(ssid)
            await setup._persist_internal()


async def _record_owner_region(
    setup: MuonSetup, handle: OpHandle, country: str
) -> bool:
    async with setup._lock:
        if not handle.current():
            return False
        setup._internal["owner_region"] = country
        await setup._persist_internal()
        return True


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def _aux_status(exc: BaseException) -> Optional[int]:
    """The HTTP status Aux answered with, under the Aux* wrapper."""
    cause = getattr(exc, "__cause__", None)
    return getattr(cause, "status_code", None)


async def aux_status(setup: MuonSetup, path: str,
                     timeout: float = SCAN_TIMEOUT) -> Any:
    """GET a route, the Aux* wrappers made an `AuxMissing`-aware read."""
    return await setup.aux("GET", path)


def _region_market(setup: MuonSetup) -> str:
    region = setup._live.get("region")
    if not isinstance(region, dict):
        # Images without the region routes (KAN-321): `none`, so a join
        # confirms the region by itself (02 §5.6a).
        return "none" if setup._region_missing else "unknown"
    return str(region.get("market") or "none")


async def region_countries(setup: MuonSetup) -> Optional[List[str]]:
    """The countries a declaration may name, or None when the image cannot
    say (no /region/options yet)."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        options = await setup.aux("GET", "/region/options")
    except (AuxMissing, AuxRefused, AuxUnavailable):
        return None
    countries = options.get("countries") if isinstance(options, dict) else None
    return countries if isinstance(countries, list) else None


def _invalid(field: str) -> Dict[str, Any]:
    return model.error(
        "invalid_network", f"the `{field}` field is invalid", field=field)


def _ipv4_ioctl(ifname: str) -> Optional[str]:
    """The interface's IPv4, read live off the kernel (SIOCGIFADDR). No
    subprocess, no reliance on machine's refresh cadence."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            req = struct.pack("256s", ifname.encode()[:15])
            address = socket.inet_ntoa(
                fcntl.ioctl(sock.fileno(), 0x8915, req)[20:24])
            return None if ipaddress.ip_address(address).is_link_local else address
        finally:
            sock.close()
    except OSError:
        return None


def _ipv4_machine(setup: MuonSetup, ifname: str) -> Optional[str]:
    machine = setup.server.lookup_component("machine", None)
    if machine is None:
        return None
    try:
        info = machine.get_system_info().get("network", {}).get(ifname, {})
    except Exception:
        return None
    for addr in info.get("ip_addresses", []):
        if (isinstance(addr, dict) and addr.get("family") == "ipv4"
                and addr.get("address")
                and not addr.get("is_link_local")):
            return addr["address"]
    return None


def interface_ipv4(setup: MuonSetup, ifname: str) -> Optional[str]:
    """The live IPv4 for an uplink interface.

    # until OS-2: without GET /wifi/uplink there is no on-demand address
    # source. `machine`'s network info refreshes on a slow stat cadence, not
    # on demand, so the ioctl answer is taken first and machine's copy is the
    # fallback for test rigs where the interface does not exist.
    """
    return _ipv4_ioctl(ifname) or _ipv4_machine(setup, ifname)


def moved_address(setup: MuonSetup, step: Dict[str, Any]) -> Optional[str]:
    """KAN-12581: the uplink's address now, if it is not the stored one.

    The step stores the address its join got, and nothing wrote it again: a
    new DHCP lease or another network left GET /server/muon/setup naming an
    address the printer no longer had. This only ever replaces an address.
    An empty list means "nothing joined yet" to the setup screens, so a step
    without one stays empty, and an uplink that is down keeps its last one:
    `_live["moved_address"]` is the (stored, live) pair the poll last saw.
    """
    ifname = UPLINK_INTERFACES.get(step.get("kind") or "")
    if ifname is None or not step.get("addresses"):
        return None
    stored = step["addresses"][0]
    address = interface_ipv4(setup, ifname)
    if address is None:
        seen = setup._live["moved_address"]
        return seen[1] if seen is not None and seen[0] == stored else None
    return address if address != stored else None


# --------------------------------------------------------------------------
# GET /server/muon/setup/networks (02 §5.5)
# --------------------------------------------------------------------------

def _security(raw: Any) -> str:
    text = str(raw or "").strip().upper()
    if text in SECURITY_MAP:
        return SECURITY_MAP[text]
    if "802.1X" in text or "EAP" in text:
        return "enterprise"
    if "WEP" in text:
        return "wep"
    if "OWE" in text:
        return "owe"
    if "WPA3" in text and "WPA2" in text:
        return "wpa2_wpa3"
    if "WPA3" in text:
        return "wpa3"
    if "WPA" in text:
        return "wpa2"
    return "open" if not text else "wpa2"


def _band(freq: Any) -> Optional[str]:
    try:
        mhz = float(freq)
    except (TypeError, ValueError):
        return None
    if mhz < 3000:
        return "2.4"
    if mhz < 5925:
        return "5"
    return "6"


def normalize_scan(
    setup: MuonSetup, scan: Any, saved_names: List[str]
) -> List[Dict[str, Any]]:
    """02 §5.5: drop empties and our own hotspot, merge by SSID keeping the
    strongest entry, sort strongest first."""
    own = (setup._live["hotspot"].get("ssid") or "").strip()
    channels = set((setup._live.get("region") or {}).get("channels") or [])
    merged: Dict[str, Dict[str, Any]] = {}
    for entry in scan if isinstance(scan, list) else []:
        if not isinstance(entry, dict):
            continue
        ssid = entry.get("ssid")
        if not isinstance(ssid, str) or not ssid.strip() or ssid == own:
            continue
        signal = entry.get("signal")
        signal = signal if isinstance(signal, (int, float)) and not isinstance(
            signal, bool) else 0
        channel = entry.get("chan")
        if isinstance(channel, bool) or not isinstance(channel, int):
            channel = entry.get("channel")
        security = _security(entry.get("security"))
        row = merged.get(ssid)
        if row is None:
            row = {
                "ssid": ssid, "security": security, "signal": signal,
                "band": _band(entry.get("freq")), "channel": channel,
                "bssids": 1, "saved": ssid in saved_names,
                "in_use": entry.get("in_use") is True,
                "supported": security not in ("wep", "enterprise"),
                "channel_permitted": not channels or channel in channels,
            }
            merged[ssid] = row
        else:
            row["bssids"] += 1
            if signal > row["signal"]:
                row["signal"] = signal
                row["band"] = _band(entry.get("freq"))
                row["channel"] = channel
                row["security"] = security
                row["supported"] = security not in ("wep", "enterprise")
                row["channel_permitted"] = (
                    not channels or channel in channels)
            if entry.get("in_use") is True:
                row["in_use"] = True
    return sorted(merged.values(), key=lambda r: -r["signal"])


async def _saved_ssids(setup: MuonSetup) -> List[str]:
    """The saved profile names (GET /wifi/saved). Until OS-2 lands it, `[]`:
    surfaces show no "Saved" badges."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        saved = await setup.aux("GET", "/wifi/saved")
    except (AuxMissing, AuxRefused, AuxUnavailable):
        return []
    names = []
    for profile in saved if isinstance(saved, list) else []:
        name = profile.get("name") if isinstance(profile, dict) else None
        if isinstance(name, str):
            names.append(name)
    return names


async def handle_networks(
    setup: MuonSetup, webreq: WebRequest
) -> Dict[str, Any]:
    from . import AuxMissing, AuxRefused, AuxUnavailable, STARTUP_WAIT
    kind = caller.caller_kind(webreq)
    caller.require(kind, caller.READ, setup.is_complete())
    await setup.wait_resolved(STARTUP_WAIT)
    rescan = str(webreq.get_args().get("rescan", "")).lower() == "true"
    try:
        scan = await setup.aux(
            "GET", "/wifi/scan?" + urlencode({"rescan": "true" if rescan
                                              else "false"}))
    except (AuxMissing, AuxRefused, AuxUnavailable) as exc:
        return {"ok": False,
                "error": model.error(
                    "aux_unavailable", f"Wi-Fi scan failed: {exc}"),
                "state": setup.public_state()}
    # KAN-12816: once set-up is complete the "saved" marks are the panel's.
    saved = (await _saved_ssids(setup)
             if not setup.is_complete() or kind in caller.PANEL_ONLY else [])
    return {
        "ok": True,
        "scanned_at": time.time(),
        "ethernet": ethernet_status(setup),
        "networks": normalize_scan(setup, scan, saved),
    }


def ethernet_status(setup: MuonSetup) -> Dict[str, Any]:
    """{present, carrier, address} for eth0 (02 §5.5)."""
    present = os.path.exists("/sys/class/net/eth0")
    carrier = False
    try:
        carrier = open("/sys/class/net/eth0/carrier").read().strip() == "1"
    except OSError:
        pass
    return {
        "present": present,
        "carrier": carrier,
        "address": _ipv4_ioctl("eth0") or _ipv4_machine(setup, "eth0"),
    }


# --------------------------------------------------------------------------
# The join orchestration (02 §5.6, 03 §4)
# --------------------------------------------------------------------------

def _join_code(exc: Any, result: Any) -> str:
    """The failure code for a join, preferring Aux's code until OS-2 ships
    them everywhere, then free-text mapping."""
    code = None
    if isinstance(result, dict):
        code = result.get("code")
    if code is None:
        code = getattr(exc, "code", None)
    if isinstance(code, str) and code in JOIN_FAILURE_CODES:
        return code
    text = ""
    if isinstance(result, dict):
        text = str(result.get("warning") or result.get("message") or "")
    if not text:
        text = str(exc or "")
    low = text.lower()
    if ("secrets were required" in low or "802-11-wireless-security" in low
            or "wrong password" in low or "psk" in low):
        return "wrong_password"
    if "no network with ssid" in low:
        return "ssid_not_found"
    if "ip configuration" in low or "dhcp" in low:
        return "no_address"
    return "timeout"


JOIN_FAILURE_CODES = {
    "wrong_password", "ssid_not_found", "no_address", "timeout",
    "eap_failed", "cert_invalid", "unsupported_security",
}


async def _ssid_saved_before(setup: MuonSetup, ssid: str) -> bool:
    """Was this SSID already a saved profile before the join? Used for the
    profile cleanup, where "can't tell" is treated as saved so nothing of the
    owner's is ever deleted."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        saved = await setup.aux("GET", "/wifi/saved")
    except AuxMissing:
        saved = None
    except (AuxRefused, AuxUnavailable):
        return True
    if isinstance(saved, list):
        return any(
            isinstance(p, dict) and p.get("name") == ssid for p in saved)
    # until OS-2: GET /wifi/show?ssid= stands in on this image.
    try:
        await setup.aux("GET", "/wifi/show?" + urlencode({"ssid": ssid}))
    except AuxMissing as exc:
        # Older Aux images use a resource-specific 404 for a missing profile.
        # A generic route 404 is ambiguous, so preserve the owner's profile.
        cause = exc.__cause__
        if isinstance(cause, ServerError) and cause.status_code == 404:
            message = str(cause)
            missing = f"Connection profile '{ssid}' not found"
            if message == missing or message.startswith(missing + ": "):
                return False
        return True
    except AuxRefused as exc:
        return exc.status != 404
    except AuxUnavailable:
        return True
    return True


async def _forget_after_join(setup: MuonSetup, ssid: str) -> None:
    """Forget the profile a join may have made, once the connect has ended.

    When /wifi/connect is still running at Aux (the join was cancelled or
    timed out), forgetting now would race it: nmcli can still finish and
    leave -- or activate -- the very profile we promised to remove. In that
    case the cleanup runs as a background task that waits for the connect,
    disconnects if it landed on the SSID, and forgets after that. The psk
    never enters the cleanup: it needs only the SSID."""
    await remember_cleanup(setup, ssid)
    connect = setup._join_connect
    cleanup = setup._join_cleanup
    if cleanup is not None and not cleanup.done():
        return
    if connect is not None and not connect.done():
        setup._join_cleanup = setup._spawn(_join_cleanup(setup, ssid))
        return
    await _join_cleanup(setup, ssid)


async def _join_cleanup(setup: MuonSetup, ssid: str) -> None:
    """Retain the durable ownership marker until disconnect/forget succeeds."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    await remember_cleanup(setup, ssid)
    connect = setup._join_connect
    try:
        if connect is not None:
            try:
                await asyncio.wait_for(
                    asyncio.shield(connect), CONNECT_TIMEOUT + 5.0)
            except asyncio.TimeoutError:
                # A late connect may still create the profile; keep both handles.
                logging.info("muon_setup: join cleanup: connect still pending")
                return
            except Exception as exc:
                logging.info("muon_setup: join cleanup: connect failed: %s", exc)
        current: Any = None
        known = False
        disconnected = True
        try:
            current = await setup.aux("GET", "/wifi/current")
            known = True
        except (AuxMissing, AuxRefused, AuxUnavailable) as exc:
            logging.info("muon_setup: join cleanup: current SSID unknown: %s", exc)
        if isinstance(current, dict) and current.get("ssid") == ssid:
            try:
                await setup.aux("POST", "/wifi/disconnect")
            except (AuxMissing, AuxRefused, AuxUnavailable) as exc:
                disconnected = False
                logging.info("muon_setup: join cleanup: disconnect failed: %s", exc)
        removed = await _forget_profile(setup, ssid)
        if known and disconnected and removed:
            try:
                await _clear_cleanup(setup, ssid)
            except Exception:
                logging.exception(
                    "muon_setup: cleanup marker could not be cleared; retrying")
    finally:
        if connect is not None and connect.done() and setup._join_connect is connect:
            setup._join_connect = None
            setup._join_requested = None


async def _forget_profile(setup: MuonSetup, ssid: str) -> bool:
    """Remove only a profile owned by this join; report confirmed removal."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        await setup.aux("DELETE", "/wifi/forget?" + urlencode({"ssid": ssid}))
    except AuxMissing as exc:
        cause = exc.__cause__
        missing = f"Connection profile '{ssid}' not found"
        if isinstance(cause, ServerError) and cause.status_code == 404 and (
            str(cause) == missing or str(cause).startswith(missing + ": ")
            or str(cause) == f"No saved connection profile named '{ssid}'"
        ):
            return True  # The owned profile is already gone.
        # Legacy images may have no forget route. A named missing-profile
        # response from their existing show route proves there is nothing to remove.
        try:
            await setup.aux("GET", "/wifi/show?" + urlencode({"ssid": ssid}))
        except AuxMissing as lookup:
            proof = lookup.__cause__
            if isinstance(proof, ServerError) and proof.status_code == 404 and (
                str(proof) == missing or str(proof).startswith(missing + ": ")
                or str(proof) == f"No saved connection profile named '{ssid}'"
            ):
                return True
        except (AuxRefused, AuxUnavailable):
            pass
        logging.info("muon_setup: no Aux DELETE /wifi/forget; keeping cleanup pending")
        return False
    except (AuxRefused, AuxUnavailable) as exc:
        logging.info("muon_setup: profile cleanup for %r failed: %s", ssid, exc)
        return False
    return True


def _join_fail(
    doc: Dict[str, Any], code: str, phase: Optional[str], ssid: str,
    message: str = ""
) -> None:
    step = doc["steps"]["network"]
    step["status"] = model.PENDING
    step["error"] = {
        "code": code, "at_phase": phase, "detail": {"ssid": ssid},
        "message": message or code,
    }


def cancel_cleanup_info(setup: MuonSetup) -> Tuple[Optional[str], bool]:
    """The join's (ssid, forget) from the op, read *before* cancel clears it.
    `forget` is True when the SSID wasn't a saved profile before the join."""
    doc = setup.doc
    op = (doc or {}).get("op") or {}
    if op.get("kind") != "join":
        return None, False
    ssid = op.get("ssid")
    return (ssid if isinstance(ssid, str) else None,
            op.get("forget") is True)


def cleanup_possible(setup: MuonSetup, ssid: str) -> bool:
    requested = setup._join_requested
    if requested is not None:
        return requested.is_set()
    return (setup._join_connect is not None
            or setup._internal.get("join_cleanup_ssid") == ssid)


async def cancel_cleanup(setup: MuonSetup, ssid: Optional[str],
                         forget: bool) -> None:
    """02 §5.6a: a cancelled join removes the partial profile -- unless the
    SSID was already saved before the join."""
    if ssid is not None and forget:
        if not cleanup_possible(setup, ssid):
            # Cancel a queued connect before deciding that its reservation is unused.
            connect = setup._join_connect
            if connect is not None and not connect.done():
                connect.cancel()
                try:
                    await connect
                except (asyncio.CancelledError, Exception):
                    pass
            if not cleanup_possible(setup, ssid):
                await _clear_cleanup(setup, ssid)
                setup._join_connect = None
                setup._join_requested = None
                return
        await _forget_after_join(setup, ssid)


# --------------------------------------------------------------------------
# Region apply (02 §5.6a), shared by POST .../region and a join's `region`
# --------------------------------------------------------------------------

REGION_CODES = {
    "country-not-in-token": "region_not_offered",
    "no-token": "needs_reregistration",
    "unreadable-token": "needs_reregistration",
    "bad-token-format": "needs_reregistration",
    "bad-signature": "needs_reregistration",
    "unknown-serial": "needs_reregistration",
    "serial-mismatch": "needs_reregistration",
    "no-signing-key": "needs_reregistration",
    "busy": "region_busy",
}


def _region_code(exc: BaseException) -> str:
    """Map an Aux refusal to the §5.6a table, free-text until OS-2."""
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code in REGION_CODES:
        return REGION_CODES[code]
    text = str(exc).lower()
    # # until OS-2: Aux's region failures arrive as free text.
    if "country-not-in-token" in text or "not in token" in text:
        return "region_not_offered"
    for marker in ("no-token", "no token", "unreadable-token",
                   "unreadable token", "bad-token-format", "bad-signature",
                   "unknown-serial", "serial-mismatch", "no-signing-key",
                   "signing key"):
        if marker in text:
            return "needs_reregistration"
    if "busy" in text:
        return "region_busy"
    return "region_apply_failed"


async def apply_region(
    setup: MuonSetup, country: str
) -> Optional[Dict[str, Any]]:
    """POST /region/country and judge it. Returns None on success or a
    {code, message} error dict."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        await setup.aux("POST", "/region/country", {"country": country},
                        timeout=REGION_TIMEOUT)
    except AuxMissing:
        # # until OS-2: this image has no region routes at all.
        return {"code": "region_apply_failed",
                "message": "this image has no region routes"}
    except AuxRefused as exc:
        return {"code": _region_code(exc), "message": str(exc)}
    except AuxUnavailable as exc:
        if _aux_status(exc) == 504:
            # The apply may still have landed; read the declaration before
            # deciding (02 §5.6a).
            try:
                state = await setup.aux("GET", "/region")
            except (AuxMissing, AuxRefused, AuxUnavailable):
                return {"code": "region_busy", "message": str(exc)}
            if (isinstance(state, dict)
                    and state.get("declared_country") == country):
                await setup._refresh_region()
                return None
            return {"code": "region_busy", "message": str(exc)}
        return {"code": "region_apply_failed", "message": str(exc)}
    # Success: refresh what GET /region would now say.
    await setup._refresh_region()
    return None


async def _single_zone_tz(
    setup: MuonSetup, doc: Dict[str, Any], country: Optional[str] = None
) -> None:
    # Owner timezone writes use this lock through write(); phone writes share
    # it too, so an automatic response cannot land after a later choice.
    async with setup._lock:
        if setup.doc is not doc:
            return
        await _single_zone_tz_locked(setup, doc, country)


async def _single_zone_tz_locked(
    setup: MuonSetup, doc: Dict[str, Any], country: Optional[str]
) -> None:
    """02 §5.6a step 4: a one-zone country sets the zone itself, unless the
    phone or the owner already chose."""
    region = setup._live.get("region") or {}
    country = country or region.get("declared_country")
    if not isinstance(country, str):
        return
    if setup._internal.get("tz_source") in ("phone", "owner"):
        return
    zones = clock.zones_for_country(country)
    if len(zones) != 1:
        return
    try:
        await clock._set_zone(setup, zones[0])
    except Exception as exc:
        logging.info("muon_setup: could not set the region's zone: %s", exc)
        return
    setup._internal["tz_source"] = "region"
    await setup._persist_internal()


# --------------------------------------------------------------------------
# POST /server/muon/setup/region {rev, country}
# --------------------------------------------------------------------------

async def handle_region(
    setup: MuonSetup, webreq: WebRequest
) -> Dict[str, Any]:
    async def handler(ctx: WriteContext) -> Optional[Dict[str, Any]]:
        doc = ctx.doc
        if doc["state"] != "complete" and not model.reachable(doc, "network"):
            return model.error("invalid_step", "the network step is not open")
        country = ctx.args.get("country")
        if not isinstance(country, str) or not country:
            return model.error(
                "region_not_offered", "'country' is not a country code")
        countries = await region_countries(setup)
        if countries is not None and country.upper() not in countries:
            return model.error(
                "region_not_offered",
                f"{country!r} is not offered on this printer")
        network = doc["steps"]["network"]
        network["region_error"] = None
        setup.start_op(
            "region_apply",
            _region_runner(setup, str(country).upper(), False),
            country=str(country).upper())
        return None
    return await setup.write(webreq, handler, after_complete=True)


def _region_runner(setup: MuonSetup, country: str, from_join: bool):
    async def run(handle: OpHandle) -> None:
        err = await apply_region(setup, country)
        if err is not None:
            await handle.finish(
                lambda doc: _region_outcome(setup, doc, country, err,
                                            from_join))
            return
        if not await _record_owner_region(setup, handle, country):
            return
        await handle.finish(
            lambda doc: _region_outcome(setup, doc, country, None, from_join))
        # A post-setup join may wait here for its region confirmation.
        if setup.doc is not None and setup.doc["state"] == "complete":
            setup._spawn(setup.schedule_hotspot_off())
    return run


def _region_outcome(
    setup: MuonSetup, doc: Dict[str, Any], country: str,
    err: Optional[Dict[str, Any]], from_join: bool
) -> None:
    network = doc["steps"]["network"]
    if err is not None:
        # 02 §5.6a: a failed apply is recorded on the step, whether it was
        # POST /region or a join's region phase.
        network["region_error"] = err
        return
    network["region_confirmed"] = True
    network["region_error"] = None
    if network["status"] == model.PENDING and network.get("kind"):
        # The join ran and has an uplink; confirming finishes the step.
        network["status"] = model.DONE
        if doc["state"] != "complete" and doc["cursor"] == "network":
            setup.advance()
    # else: called while network is still pending before a join -- apply
    # only; the join sets region_confirmed (02 §5.6a).
    setup._spawn(_single_zone_tz(setup, doc, country))


# --------------------------------------------------------------------------
# POST /server/muon/setup/network {rev, kind, ...}
# --------------------------------------------------------------------------

async def handle_network(
    setup: MuonSetup, webreq: WebRequest
) -> Dict[str, Any]:
    async def handler(ctx: WriteContext) -> Optional[Dict[str, Any]]:
        doc = ctx.doc
        if doc["state"] != "complete" and not model.reachable(doc, "network"):
            return model.error("invalid_step", "the network step is not open")
        step = doc["steps"]["network"]
        args = ctx.args
        kind = args.get("kind")
        if kind == "ethernet":
            # Ethernet is confirmed by an address already being there (02
            # §5.6): no psk, no op.
            address = interface_ipv4(setup, "eth0")
            if address is None:
                return _invalid("kind")
            step.update(kind="ethernet", ssid=None, addresses=[address],
                        hostname_local=_hostname_local(),
                        internet=None, error=None,
                        region_confirmed=True, region_error=None,
                        status=model.DONE)
            if doc["state"] != "complete":
                setup.advance()
            if doc["state"] == "complete":
                setup._spawn(setup.schedule_hotspot_off())
            return None
        if kind != "wifi":
            return _invalid("kind")
        ssid = args.get("ssid")
        if not isinstance(ssid, str) or not (1 <= len(ssid.encode("utf-8"))
                                             <= 32):
            return _invalid("ssid")
        security = args.get("security")
        if security is not None and security not in SECURITY_KINDS:
            return _invalid("security")
        if security in ("wep", "enterprise"):
            return model.error(
                "unsupported_security",
                f"{security} networks are not supported")
        if args.get("hidden") is True:
            # # until OS-3: hidden joins aren't on this image.
            return model.error(
                "unsupported_security", "hidden networks are not supported")
        psk = args.get("psk")
        sealed = args.get("psk_sealed")
        if security in ("open", "owe"):
            if psk is not None or sealed is not None:
                return _invalid("psk")
        elif security not in ("open", "owe"):
            if sealed is not None:
                # KAN-12608: the password arrives sealed to the printer's
                # per-session key. `psk` must then be absent.
                if psk is not None:
                    return _invalid("psk")
                psk, refusal = _open_sealed(ctx, sealed, "psk", security, ssid)
                if refusal is not None:
                    return refusal
            elif psk is not None:
                refusal = _plaintext_refusal(setup)
                if refusal is not None:
                    return refusal
                if setup.psk_sealer.enabled:
                    ctx.after_commit.append(setup.count_plaintext_psk)
            if not isinstance(psk, str) or not _valid_psk(psk):
                return _invalid("psk")
        region_arg = args.get("region")
        if region_arg is not None:
            if not isinstance(region_arg, str) or not region_arg:
                return model.error(
                    "region_not_offered", "region is not a country code")
            countries = await region_countries(setup)
            if (countries is not None
                    and region_arg.upper() not in countries):
                return model.error(
                    "region_not_offered",
                    f"{region_arg!r} is not offered on this printer")
        # Whether this SSID was already saved decides whether a failed join's
        # profile cleanup may run. The answer goes in the op so a later
        # cancel can see it too.
        saved_before = (
            not _forget_soon(setup, ssid)
            and await _ssid_saved_before(setup, ssid))
        # A cleanup still waiting on the last join's connect means another
        # join now would race it; `busy` is the same answer a running op
        # gives.
        cleanup = setup._join_cleanup
        if setup._internal.get("join_cleanup_ssid") is not None:
            resume_cleanup(setup)
            return model.error("busy", "a join cleanup is still pending")
        if cleanup is not None and not cleanup.done():
            return model.error(
                "busy", "a join cleanup is still running")
        if setup._forget_lock.locked():
            return model.error("busy", "a network is just being forgotten")
        connect = setup._join_connect
        if connect is not None and not connect.done():
            # A saved profile needs no cleanup, but its old Aux request can
            # still change the active network. Do not race it with a new join.
            return model.error("busy", "the previous join is still connecting")
        if step.get("kind") == "ethernet":
            # Ethernet's default flag is synthetic. Keep a separately stored
            # owner choice when a later Wi-Fi join needs confirmation.
            step["region_confirmed"] = isinstance(
                setup._internal.get("owner_region"), str)
        await _keep(setup, ssid)
        holder.note_join(doc, ssid, not saved_before, ctx.kind)
        setup._join_connect = None  # A completed prior request no longer owns this op.
        setup._join_requested = None
        step.update(ssid=ssid, status=model.PENDING, kind=None, addresses=[],
                    hostname_local=None, internet=None)
        step["error"] = None
        step["region_error"] = None
        setup.start_op(
            "join",
            _join_runner(setup, ssid, psk, security or "wpa2",
                         region_arg.upper() if isinstance(region_arg, str)
                         else None,
                         saved_before),
            phase="saving", ssid=ssid, forget=not saved_before, connect_started=False)
        return None
    return await setup.write(webreq, handler, after_complete=True)


def _plaintext_refusal(setup: MuonSetup) -> Optional[Dict[str, Any]]:
    """KAN-12608: `require_sealed_psk` refuses a plaintext secret, but only
    where the printer can take a sealed one: with no libsodium on the image
    the page must still work."""
    if setup.require_sealed_psk and setup.psk_sealer.enabled:
        return model.error(
            "sealed_required",
            "send the secret sealed (`psk_sealed`), not as plain text",
            field="psk")
    return None


def _open_sealed(
    ctx: WriteContext, sealed: Any, field: str, security: Optional[str],
    ssid: str
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Open a sealed secret bound to this request. Returns (secret, None),
    or (None, the error to answer). The envelope's `enc` is recorded once
    the write commits. Nothing from the ciphertext, the key or the secret
    goes in an error, a log line or an exception."""
    setup = ctx.setup
    try:
        secret, enc = setup.psk_sealer.open(
            sealed, field=field, security=security, ssid=ssid)
    except psk_seal.KeyRotated:
        # The client reads the state again and seals to the new key.
        return None, model.error(
            "key_rotated", "the seal key changed; seal again to the key "
            "in the state (a key from the panel's QR is replaced only by "
            "scanning the panel again)", field=field)
    except psk_seal.SealError:
        return None, _invalid(field)
    ctx.after_commit.append(lambda: setup.record_sealed(enc))
    return secret, None


def _valid_psk(psk: str) -> bool:
    if 8 <= len(psk) <= 63:
        return True
    return len(psk) == 64 and all(ch in _HEX64 for ch in psk)


def _hostname_local() -> Optional[str]:
    host = socket.gethostname()
    return f"{host}.local" if host else None


async def _active_connection_info(
    setup: MuonSetup, ssid: str
) -> Tuple[Optional[str], bool]:
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        profile = await setup.aux("GET", "/wifi/show?" + urlencode({"ssid": ssid}))
    except (AuxMissing, AuxRefused, AuxUnavailable):
        return None, False
    if not isinstance(profile, dict):
        return None, False
    path = profile.get("GENERAL.DBUS-PATH")
    prefix = "/org/freedesktop/NetworkManager/ActiveConnection/"
    if not isinstance(path, str) or not path.startswith(prefix):
        return None, False
    number = path[len(prefix):]
    if not number.isascii() or not number.isdigit():
        return None, False
    # `nmcli connection show` vocabulary ("activated"), not the device one.
    return path, wifi_state_class(profile.get("GENERAL.STATE")) == "connected"


def _join_runner(
    setup: MuonSetup, ssid: str, psk: Optional[str], security: str,
    region_arg: Optional[str], saved_before: bool
):
    #: The SSID of the working link at baseline, for `guarded` to restore.
    link_box: List[Optional[str]] = [None]

    async def run(handle: OpHandle) -> None:
        from . import AuxMissing, AuxRefused, AuxUnavailable
        # Step 3: the region switch runs first, still inside `kind: join`
        # (02 §5.6 step 3).
        if region_arg:
            await handle.update(phase="region")
            err = await apply_region(setup, region_arg)
            if err is not None:
                def failed(doc: Dict[str, Any]) -> None:
                    step = doc["steps"]["network"]
                    step["region_error"] = err
                    step.update(status=model.PENDING, kind=None, addresses=[],
                                hostname_local=None, internet=None)
                await handle.finish(failed)
                return
            if not await _record_owner_region(setup, handle, region_arg):
                return
            await _single_zone_tz(setup, setup.doc or {}, region_arg)
            if not handle.current():
                return
        # Step 4: the join. The connect call runs as a task while the device
        # status poll moves `op.phase`.
        requested = asyncio.Event()
        setup._join_requested = requested
        try:
            baseline = await setup.aux("GET", "/wifi/device/status")
        except (AuxMissing, AuxRefused, AuxUnavailable):
            baseline = None
        stale_failure = (isinstance(baseline, dict)
                         and wifi_state_class(baseline.get("state")) == "failed")
        try:
            previous = await setup.aux("GET", "/wifi/current")
        except (AuxMissing, AuxRefused, AuxUnavailable):
            previous = MISSING_UPLINK
        baseline_address = interface_ipv4(setup, "wlan0")
        baseline_ssid = (previous.get("ssid") if isinstance(previous, dict)
                         else None)
        # KAN-2519: wlan0 is already on the requested SSID with an IPv4, so
        # the join is already true. Nothing is torn down or re-activated, and
        # no fresh activation is waited for.
        already = (
            isinstance(baseline_ssid, str) and baseline_ssid == ssid
            and baseline_address is not None
            and not (isinstance(baseline, dict)
                     and baseline.get("state") is not None
                     and wifi_state_class(baseline.get("state")) != "connected"))
        # The working link to put back if a join to a different SSID fails.
        previous_link: Optional[str] = (
            baseline_ssid if (
                isinstance(baseline_ssid, str) and baseline_ssid
                and baseline_ssid != ssid and baseline_address is not None)
            else None)
        link_box[0] = previous_link
        if already and baseline_address is not None:
            await handle.update(connect_started=True)
            setup._join_requested = None
            await _complete_join(setup, handle, ssid, baseline_address,
                                 saved_before, bool(region_arg))
            return
        if not saved_before:
            await remember_cleanup(setup, ssid)
        known_previous = (previous is None or (
            isinstance(previous, dict) and isinstance(previous.get("ssid"), str)
            and bool(previous["ssid"])))
        need_fresh = (not known_previous or (
            isinstance(previous, dict) and previous.get("ssid") == ssid))
        previous_path = None
        if need_fresh:
            previous_path, _ = await _active_connection_info(setup, ssid)
        transitioned = False
        activation_failed = False

        def observe_state(value: Any, after_request: bool) -> None:
            nonlocal transitioned, activation_failed, stale_failure
            if not after_request or not isinstance(value, dict):
                return
            observed = value.get("state")
            kind = wifi_state_class(observed)
            if kind == "failed":
                if not stale_failure:
                    activation_failed = True
            elif kind == "connected":
                stale_failure = False
            elif kind == "connecting" or wifi_state_detail(observed) in (
                    "deactivating", "disconnected"):
                transitioned = True
                stale_failure = False

        if not await handle.update(connect_started=True):
            return

        async def request_connect() -> Tuple[Any, Any]:
            requested.set()
            return await _connect(setup, ssid, psk)

        connect = setup._spawn(request_connect())
        setup._join_connect = connect
        deadline = time.monotonic() + setup.join_timeout
        address: Optional[str] = None
        connect_done: Optional[Tuple[Any, Any]] = None
        while handle.current():
            if connect.done() and connect_done is None:
                connect_done = await _connect_result(connect)
            after_request = requested.is_set()
            try:
                status = await setup.aux("GET", "/wifi/device/status")
            except (AuxMissing, AuxRefused, AuxUnavailable):
                status = None
            observe_state(status, after_request)
            if isinstance(status, dict):
                phase = wifi_state_phase(status.get("state"))
                if phase is not None:
                    await handle.update(phase=phase)
            # Verify the target before sampling its activation and IPv4.
            # Earlier samples can belong to the previous network on a rejoin.
            if connect_done is not None:
                current_known = False
                try:
                    current = await setup.aux("GET", "/wifi/current")
                    current_known = True
                except (AuxMissing, AuxRefused, AuxUnavailable):
                    current = None
                if current_known and (current is None or (
                    isinstance(current, dict) and isinstance(current.get("ssid"), str)
                    and bool(current["ssid"]) and current["ssid"] != ssid
                )):
                    transitioned = True
                if isinstance(current, dict) and current.get("ssid") == ssid:
                    fresh = not need_fresh or transitioned
                    profile_active = False
                    profile_read = False
                    if not fresh and previous_path is not None:
                        path, profile_active = await _active_connection_info(
                            setup, ssid)
                        profile_read = True
                        fresh = path is not None and path != previous_path
                    try:
                        verified_status = await setup.aux(
                            "GET", "/wifi/device/status")
                    except (AuxMissing, AuxRefused, AuxUnavailable):
                        verified_status = None
                    observe_state(verified_status, True)
                    fresh = fresh or transitioned
                    activated = (isinstance(verified_status, dict)
                                 and wifi_state_class(
                                     verified_status.get("state")) == "connected")
                    if not isinstance(verified_status, dict):
                        if need_fresh:
                            if not profile_read:
                                _, profile_active = await _active_connection_info(
                                    setup, ssid)
                            activated = profile_active
                        else:
                            # Legacy: a different SSID now owns the IPv4.
                            activated = True
                    candidate_address = interface_ipv4(setup, "wlan0")
                    if (fresh and activated and not activation_failed
                            and candidate_address is not None):
                        address = candidate_address
                        break
            if connect_done is not None and (
                activation_failed or _connect_outcome(connect_done)[0] != "ok"
            ):
                break
            if time.monotonic() > deadline:
                break
            await asyncio.sleep(STATUS_POLL)
        if not connect.done():
            # The join outlived join_timeout: the connect keeps running at
            # Aux; the op answers `timeout`.
            code, detail_text = "timeout", "the join took too long"
        else:
            connect_done = connect_done or await _connect_result(connect)
            code, detail_text = _connect_outcome(connect_done)
        if code == "ok":
            if address is None:
                await _finish_fail(setup, handle, "no_address", "dhcp",
                                   ssid, saved_before,
                                   "no verified IPv4 on the requested network",
                                   previous_link)
                return
            await _complete_join(setup, handle, ssid, address,
                                 saved_before, bool(region_arg))
            return
        await _finish_fail(setup, handle, code,
                           _last_phase(setup, handle), ssid, saved_before,
                           detail_text, previous_link)

    async def guarded(handle: OpHandle) -> None:
        # Whatever goes wrong inside the join, the working link comes back.
        try:
            await run(handle)
        except asyncio.CancelledError:
            raise
        except Exception:
            logging.exception("muon_setup: the join raised")
            if handle.current():
                await _finish_fail(
                    setup, handle, "timeout", _last_phase(setup, handle),
                    ssid, saved_before, "the join failed unexpectedly",
                    link_box[0])
    return guarded


async def _connect(setup: MuonSetup, ssid: str,
                   psk: Optional[str]) -> Tuple[Any, Any]:
    """POST /wifi/connect, boxed so the poll can run beside it. The result is
    (raw_answer, exception) -- the secret never enters either."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    body: Dict[str, Any] = {"ssid": ssid}
    if psk is not None:
        body["password"] = psk
    try:
        return await setup.aux("POST", "/wifi/connect", body,
                               timeout=CONNECT_TIMEOUT), None
    except (AuxMissing, AuxRefused, AuxUnavailable) as exc:
        exc.__traceback__ = None
        exc.__cause__ = None
        exc.__context__ = None
        return None, exc
    except Exception as exc:  # noqa: BLE001 -- the join must report, not raise
        exc.__traceback__ = None
        exc.__cause__ = None
        exc.__context__ = None
        return None, exc


async def _connect_result(task: "asyncio.Task[Any]") -> Tuple[Any, Any]:
    try:
        return await task
    except asyncio.CancelledError:
        raise
    except Exception:
        return None, ServerError("the join raised", 500)


def _connect_outcome(done: Tuple[Any, Any]) -> Tuple[str, str]:
    """Judge the connect answer. Returns ("ok", "") or (code, detail)."""
    from . import AuxMissing, AuxUnavailable
    result, exc = done
    if exc is None and isinstance(result, dict):
        if result.get("status") == "connecting":
            return "ok", ""
        if result.get("status") == "restored":
            # A failed join that restored the previous connection (03 §4).
            return _join_code(None, result), str(result.get("warning") or "")
        return _join_code(None, result), str(result)
    if isinstance(exc, AuxUnavailable):
        # A failed join answers 500 with the join's own code (KAN-3358);
        # keep it. No code: classify the text, nmcli's wrong-key words
        # included, else the join timed out.
        return _join_code(exc, None), str(exc)
    if isinstance(exc, AuxMissing):
        return "timeout", "this image has no Aux Wi-Fi connect"
    return _join_code(exc, None), str(exc)


def _last_phase(setup: MuonSetup, handle: OpHandle) -> Optional[str]:
    op = (setup.doc or {}).get("op") or {}
    return op.get("phase")


async def _internet(setup: MuonSetup) -> Optional[Any]:
    """GET /wifi/uplink's verdict where the route exists (W5)."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        uplink = await setup.aux("GET", "/wifi/uplink")
    except AuxMissing:
        return MISSING_UPLINK
    except AuxUnavailable as exc:
        if _aux_status(exc) == 503:
            return None  # uplink_unavailable
        return None
    except AuxRefused:
        return None
    if isinstance(uplink, dict):
        internet = uplink.get("internet")
        if internet in (True, False) or internet == "portal":
            return internet
        return None
    return None


MISSING_UPLINK = "__no_uplink_route__"


async def _update_check(setup: MuonSetup) -> bool:
    """The join's update_check phase: Aux POST /update/check {wait: true},
    then the status refresh so the update step sees the answer. Returns
    whether Aux answered the check (the interim `internet` signal)."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    answered = False
    try:
        await setup.aux("POST", "/update/check", {"wait": True},
                        timeout=update.CHECK_TIMEOUT)
        answered = True
    except (AuxMissing, AuxRefused, AuxUnavailable) as exc:
        logging.info("muon_setup: update check failed: %s", exc)
    await update.refresh(setup)
    return answered


async def _complete_join(
    setup: MuonSetup, handle: OpHandle, ssid: str, address: str,
    saved_before: bool, explicit_region: bool
) -> None:
    """The success tail of a join: internet and update checks, then the
    step is finished."""
    await handle.update(phase="internet_check")
    internet = await _internet(setup)
    await handle.update(phase="update_check")
    # 02 s5.6 step 4: refresh the clock state first, then a waited
    # update check.
    await clock.refresh(setup)
    checked = await _update_check(setup)
    if internet is MISSING_UPLINK:
        # until OS-2: no /wifi/uplink on this image -- whether the
        # update check reached Aux is the internet verdict.
        internet = True if checked else None
    setup._join_connect = None
    setup._join_requested = None
    await _finish_join(setup, handle, ssid, address, internet,
                       saved_before, explicit_region)


#: How long a restore waits for the previous link to get its IPv4 back.
RESTORE_WAIT = 20.0


async def _link_up(setup: MuonSetup, ssid: str) -> bool:
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        current = await setup.aux("GET", "/wifi/current")
    except (AuxMissing, AuxRefused, AuxUnavailable):
        return False
    return (isinstance(current, dict) and current.get("ssid") == ssid
            and interface_ipv4(setup, "wlan0") is not None)


async def _restore_previous(setup: MuonSetup, ssid: str) -> Tuple[bool, bool]:
    """KAN-2519: put the link the printer had before a failed join back.

    Re-activates the saved profile (POST /wifi/connect with no password,
    which never creates or deletes a profile) and checks wlan0 has its IPv4.
    If that fails, raise the hotspot (POST /wifi/ap/up) so the printer stays
    reachable. Returns (restored, hotspot_up)."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    connect = setup._join_connect
    if connect is not None and not connect.done():
        # A late connect still running at Aux would race the restore.
        try:
            await asyncio.wait_for(
                asyncio.shield(connect), CONNECT_TIMEOUT + 5.0)
        except Exception:  # noqa: BLE001 -- timed out or failed; restore anyway
            pass
    if await _link_up(setup, ssid):
        return True, False
    try:
        await setup.aux("POST", "/wifi/connect", {"ssid": ssid},
                        timeout=CONNECT_TIMEOUT)
    except (AuxMissing, AuxRefused, AuxUnavailable) as exc:
        logging.info("muon_setup: restore of %r failed: %s", ssid, exc)
    except Exception:  # noqa: BLE001 -- the restore must still reach the hotspot
        logging.exception("muon_setup: restore raised")
    deadline = time.monotonic() + RESTORE_WAIT
    while True:
        if await _link_up(setup, ssid):
            return True, False
        if time.monotonic() > deadline:
            break
        await asyncio.sleep(STATUS_POLL)
    return False, await _raise_hotspot(setup)


async def _hotspot_live(setup: MuonSetup) -> bool:
    """Is ap0 up right now? Read from Aux's device status, as the setup
    document's own hotspot flag is, not from what a request answered."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        status = await setup.aux("GET", "/wifi/ap/device/status")
    except (AuxMissing, AuxRefused, AuxUnavailable):
        return False
    state = str(status.get("state", "")) if isinstance(status, dict) else ""
    return state.startswith("connected")


def _aux_restore_report(
    setup: MuonSetup
) -> Tuple[Optional[bool], Optional[str]]:
    """What Aux said about the restore in the failed join's answer, if it
    said: (restored, restore_detail). Aux read `restored` from live state."""
    connect = setup._join_connect
    if connect is None or not connect.done() or connect.cancelled():
        return None, None
    try:
        result, exc = connect.result()
    except Exception:  # noqa: BLE001
        return None, None
    detail = getattr(exc, "detail", None)
    if not isinstance(detail, dict) and isinstance(result, dict):
        detail = result
    if not isinstance(detail, dict):
        return None, None
    restored = detail.get("restored")
    why = detail.get("restore_detail")
    return (restored if isinstance(restored, bool) else None,
            why if isinstance(why, str) and why else None)


async def _raise_hotspot(setup: MuonSetup) -> bool:
    """POST /wifi/ap/up so the printer stays reachable. Never raises;
    returns whether the hotspot was brought up."""
    from . import AuxMissing, AuxRefused, AuxUnavailable
    try:
        await setup.aux("POST", "/wifi/ap/up")
        return True
    except (AuxMissing, AuxRefused, AuxUnavailable) as exc:
        logging.warning("muon_setup: hotspot up after a failed join: %s", exc)
    except Exception:  # noqa: BLE001
        logging.exception("muon_setup: hotspot up raised")
    return False


async def _finish_join(
    setup: MuonSetup, handle: OpHandle, ssid: str, address: str,
    internet: Any, saved_before: bool, explicit_region: bool = False
) -> None:
    market = _region_market(setup)
    region = setup._live.get("region") or {}
    declared = region.get("declared_country")
    detected = region.get("detected_country")
    confirmed = (
        explicit_region or market in ("none", "locked")
        or (isinstance(declared, str) and declared == detected)
    )

    def mutate(doc: Dict[str, Any]) -> None:
        step = doc["steps"]["network"]
        current_confirmation = confirmed or step.get("region_confirmed") is True
        step.update(kind="wifi", ssid=ssid, addresses=[address],
                    hostname_local=_hostname_local(),
                    internet=internet,
                    region_confirmed=current_confirmation)
        holder.note_joined(doc, ssid)
        if internet == "portal":
            step["error"] = {"code": "portal_required",
                             "detail": {"ssid": ssid}}
        else:
            step["error"] = None
        if current_confirmation:
            step["status"] = model.DONE
            if doc["state"] != "complete" and doc["cursor"] == "network":
                setup.advance()
        else:
            # Picker: the region line is the question now (02 §5.6a).
            step["status"] = model.PENDING
    if not saved_before and not await _clear_cleanup(setup, ssid, handle):
        return
    await handle.finish(mutate)
    # E5: a join after `complete` reschedules the hotspot auto-off.
    if setup.doc is not None and setup.doc["state"] == "complete":
        setup._spawn(setup.schedule_hotspot_off())


async def _finish_fail(
    setup: MuonSetup, handle: OpHandle, code: str, phase: Optional[str],
    ssid: str, saved_before: bool, detail: str,
    previous: Optional[str] = None
) -> None:
    # Read before the cleanup below: it clears `_join_connect` when done.
    aux_report = _aux_restore_report(setup)
    cleanup = None
    if not saved_before:
        await remember_cleanup(setup, ssid)
        # Register required cleanup before finish() clears the operation.
        # Reset can then cancel the runner without losing this owned work.
        cleanup = setup._join_cleanup = setup._spawn(_join_cleanup(setup, ssid))
    outcome: Optional[Tuple[bool, bool]] = None
    if previous is not None:
        # The new profile's cleanup goes first (it may disconnect the new
        # SSID); then the previous link comes back, or the hotspot does.
        if cleanup is not None:
            await asyncio.shield(cleanup)
        outcome = await _restore_previous(setup, previous)
        # The request's answer is not the state: read ap0 itself.
        outcome = (outcome[0], await _hotspot_live(setup))
    else:
        # No working link before (first-run over the hotspot): never leave
        # both radios down.
        await _raise_hotspot(setup)
        outcome = (False, await _hotspot_live(setup))

    def failed(doc: Dict[str, Any]) -> None:
        _join_fail(doc, code, phase, ssid, detail)
        if outcome is not None:
            info = doc["steps"]["network"]["error"]["detail"]
            aux_restored, aux_why = aux_report
            info["restored_previous"] = (
                aux_restored if aux_restored is not None else outcome[0])
            info["hotspot_up"] = outcome[1]
            if aux_why is not None:
                info["restore_detail"] = aux_why
    await handle.finish(failed)
    connect = setup._join_connect
    if connect is not None and connect.done():
        setup._join_connect = None
        setup._join_requested = None
    if cleanup is not None:
        await asyncio.shield(cleanup)

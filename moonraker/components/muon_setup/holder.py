# MUON, KAN-13115 -- which device sets this printer up.
#
# A phone or browser claims setup with POST .../driver and becomes the holder.
# While it is active, other devices can follow along but not change anything
# (`held`). The person at the printer sees who it is and may turn it away;
# from then on the printer asks before the next device starts (`ask_first`).
#
# A client that sends `app_setup` gets a `driver_token` with its claim. The
# token, not the kind of connection, says who the holder is, so a phone stays
# the holder when it moves from Bluetooth to the home network. Only a digest
# of it is kept. Older clients have no token; among themselves they work as
# before: the latest one to write takes over.
#
# What is kept lies under the document's own `access` key, so it is saved and
# rolled back together with the steps. It is never part of the public state
# (MuonSetup.public_state lists what is).

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
import time
import unicodedata
from typing import (
    TYPE_CHECKING, Any, Callable, Dict, List, NamedTuple, Optional, Tuple
)

from . import caller, model
from ...utils.exceptions import ServerError

if TYPE_CHECKING:
    from . import MuonSetup

DEVICES = frozenset((
    "iphone", "ipad", "android", "mac", "windows", "linux", "browser"))
#: A client that names a device this build does not know: "A device".
OTHER_DEVICE = "other"
PERSON_MAX = 20

#: How long the printer asks about one device.
ASK_SECONDS = 60.0
#: No new question for this long after a No or an unanswered one.
ASK_PAUSE = 60.0
#: How long "show me which one" lasts, and how often it may be asked for.
SHOW_SECONDS = 10.0
#: How many turned-away devices are remembered. The oldest go first.
AWAY_MAX = 8

#: `live`: what the holder's page shows right now. A name and a network name
#: have 32 characters at most, a Wi-Fi password 64.
LIVE_FIELDS = ("name", "network", "password")
LIVE_TEXT_MAX = 32
LIVE_CHOICE_MAX = 64
LIVE_LENGTH_MAX = 64
#: At most one announcement in this time; the last one always goes out.
LIVE_GAP = 0.1

_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")

Error = Dict[str, Any]


class Claim(NamedTuple):
    """The outcome of POST .../driver."""

    error: Optional[Error] = None
    #: The token to answer with.
    token: Optional[str] = None
    #: The state changed, so it is saved and announced.
    changed: bool = False
    #: Another device than before now sets the printer up.
    started: bool = False


def clean_device(value: Any) -> Optional[str]:
    """None when the client says nothing (an older one)."""
    if value is None:
        return None
    return value if isinstance(value, str) and value in DEVICES else OTHER_DEVICE


def clean_person(value: Any) -> Optional[str]:
    """A first name, or None: letters, space, ' and -, 20 at most."""
    if not isinstance(value, str):
        return None
    name = value.strip()
    if not 0 < len(name) <= PERSON_MAX or not any(ch.isalpha() for ch in name):
        return None
    if all(ch in " '-" or unicodedata.category(ch)[0] in "LM" for ch in name):
        return name
    return None


def _shown_text(value: Any, limit: int, what: str) -> Optional[str]:
    """Text for the screen, without control and direction characters."""
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > limit:
        raise ServerError(
            f"muon_setup: '{what}' must be text of at most {limit} characters",
            400)
    return "".join(
        ch for ch in value if unicodedata.category(ch)[0] != "C")


def clean_live(value: Any) -> Optional[Dict[str, Any]]:
    """`live` as a client sends it, checked. No message repeats a value."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ServerError("muon_setup: 'live' must be an object or null", 400)
    step, field = value.get("step"), value.get("field")
    text, length = value.get("text"), value.get("length")
    if step not in model.STEP_ORDER:
        raise ServerError("muon_setup: 'step' is not a setup step", 400)
    if field is not None and field not in LIVE_FIELDS:
        raise ServerError(
            "muon_setup: 'field' must be one of " + ", ".join(LIVE_FIELDS), 400)
    if field == "password":
        if text is not None:
            raise ServerError(
                "muon_setup: a password is not sent here, only its length", 400)
        if isinstance(length, bool) or not isinstance(length, int) or not (
            0 <= length <= LIVE_LENGTH_MAX
        ):
            raise ServerError(
                f"muon_setup: 'length' must be 0 to {LIVE_LENGTH_MAX}", 400)
    else:
        length = None
    return {
        "step": step, "field": field,
        "text": _shown_text(text, LIVE_TEXT_MAX, "text") if field else None,
        "length": length,
        "choice": _shown_text(value.get("choice"), LIVE_CHOICE_MAX, "choice"),
    }


def digest(token: Any) -> Optional[str]:
    if not isinstance(token, str) or not _TOKEN_RE.match(token):
        return None
    return hashlib.sha256(token.encode()).hexdigest()


def new_access() -> Dict[str, Any]:
    return {
        # The holder's token (digest) and the surface its claim named.
        "token": None, "surface": None,
        "ask_first": False,
        # Turned-away devices, newest first, and those let in by the person
        # at the printer: [{id, device, person, client_id, token}].
        "away": [], "allowed": [],
        # The last device other than the printer's screen that set up.
        "last": None,
        # What that device added and turn_away takes back: Wi-Fi profiles
        # that were not saved before, and the name from before (`name_was`).
        "wifi": [], "joining": None,
        # Somebody has pressed at the printer, or a print has started.
        "settled": False,
    }


def access(doc: Dict[str, Any]) -> Dict[str, Any]:
    """The document's `access`, with every key present (a document stored by
    an earlier build has none)."""
    record = doc.get("access")
    if not isinstance(record, dict):
        record = doc["access"] = {}
    for key, value in new_access().items():
        record.setdefault(key, value)
    return record


class Device:
    """The device behind one request."""

    def __init__(self, kind: str, args: Dict[str, Any],
                 client_id: Optional[str],
                 origin: Tuple[str, Optional[str]] = ("", None)) -> None:
        self.kind = kind
        self.client_id = client_id
        #: Where it comes from: its address, and over Bluetooth the
        #: connection's code (every phone has the same address there).
        self.origin = origin
        self.token = args.get("driver_token")
        self.token_digest = digest(self.token)
        self.sent_token = self.token is not None
        #: It knows this version of the setup API (`app_setup`).
        self.current = bool(args.get("app_setup")) or self.sent_token
        self.device = clean_device(args.get("device"))
        self.person = clean_person(args.get("person"))

    def is_one(self, record: Optional[Dict[str, Any]]) -> bool:
        """Whether `record` is this device: by its token when it was given
        one, else by its client id."""
        if not record:
            return False
        if record.get("token"):
            return self.token_digest == record["token"]
        return self.client_id is not None and (
            self.client_id == record.get("client_id"))

    def resembles(self, record: Dict[str, Any]) -> bool:
        """By token or by client id: enough to be refused, never enough to
        be let in."""
        return self.is_one(record) or (
            self.client_id is not None
            and self.client_id == record.get("client_id"))


class Holder:
    """Who sets the printer up, and who may.

    Every method that decides or changes something is called with the setup
    lock held. Times are monotonic: a new printer's clock jumps when it is
    first set, which must not end anybody's claim.
    """

    def __init__(self, setup: MuonSetup) -> None:
        self.setup = setup
        self.clock: Callable[[], float] = time.monotonic
        self.ask_seconds = ASK_SECONDS
        self.ask_pause = ASK_PAUSE
        self.show_seconds = SHOW_SECONDS
        self._renewed: Optional[float] = None
        #: The open question: {id, device, person, client_id, token, surface,
        #: until}. Not stored: after a restart the device asks again.
        self._ask: Optional[Dict[str, Any]] = None
        self._pause_until = 0.0
        self._unanswered: Optional[Dict[str, Any]] = None
        self._show_until = 0.0
        #: What the holder's page shows. Only ever here: not in the document.
        self._live: Optional[Dict[str, Any]] = None
        self._live_sent = float("-inf")
        self._timers: Dict[str, asyncio.TimerHandle] = {}

    # ------------------------------------------------------------------
    # The rule: may a device start by itself?
    # ------------------------------------------------------------------

    def asks_first(self, doc: Dict[str, Any]) -> bool:
        """THE one place that decides whether a device may start setting up
        by itself (False) or the person at the printer is asked (True).

        Today: any device may start until one has been turned away. Asking
        always, or only some time after power-on, is a change to this
        function and to nothing else.
        """
        return access(doc)["ask_first"] is True

    # ------------------------------------------------------------------
    # Reading
    # ------------------------------------------------------------------

    def _doc(self) -> Dict[str, Any]:
        assert self.setup.doc is not None
        return self.setup.doc

    def live(self, doc: Dict[str, Any]) -> bool:
        """Whether somebody holds setup now. The printer's screen does only
        when it claimed setup; a press there for one step is not a claim."""
        driver = doc.get("driver")
        if driver is None:
            return False
        if driver.get("kind") == "panel" and not driver.get("claimed"):
            return False
        return self._renewed is not None and (
            self.clock() - self._renewed <= self.setup.driver_lease)

    def loaded(self) -> None:
        """After a start with a stored holder: it has the usual time to come
        back before somebody else may take over."""
        self._renewed = self.clock()
        self._arm("lapse", self.setup.driver_lease + 0.5, self._on_lapse)

    def driver_public(self, doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        driver = doc.get("driver")
        if driver is None:
            return None
        return {
            "kind": driver.get("kind"), "client_id": driver.get("client_id"),
            "since": driver.get("since"), "renewed": driver.get("renewed"),
            "device": driver.get("device"), "person": driver.get("person"),
            "lapsed": not self.live(doc),
        }

    def public(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        """The state's fields from here. `expires_in` is for the clients:
        the printer's clock may be wrong until it is online."""
        record = access(doc)
        complete = doc["state"] == "complete"
        ask = self._ask if not complete else None
        now = self.clock()
        showing = None
        if not complete and self._show_until > now:
            showing = self._expiry(self._show_until - now)
        return {
            "ask_first": not complete and self.asks_first(doc),
            "ask": None if ask is None else {
                "id": ask["id"], "device": ask["device"],
                "person": ask["person"], **self._expiry(ask["until"] - now)},
            "turned_away": [] if complete else [
                {key: gone.get(key) for key in ("id", "device", "person")}
                for gone in record["away"]],
            "show": showing,
            "can_turn_away": self.can_turn_away(doc),
            # For the printer's own screen; caller.py takes it out for
            # everybody else.
            "live": (dict(self._live) if self._live is not None
                     and not complete and self.live(doc) else None),
        }

    @staticmethod
    def _expiry(left: float) -> Dict[str, float]:
        left = round(max(left, 0.0), 1)
        return {"expires_at": round(time.time() + left, 1), "expires_in": left}

    def can_turn_away(self, doc: Dict[str, Any]) -> bool:
        """During setup, once a device has set something up. Afterwards until
        the first press at the printer or the first print."""
        record = access(doc)
        if record["last"] is None:
            return False
        return doc["state"] != "complete" or not record["settled"]

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    def refusal(self, device: Device) -> Optional[Error]:
        """Why this device may not change setup now, or None."""
        doc = self._doc()
        if device.kind in caller.PANEL_ONLY or doc["state"] == "complete":
            return None
        driver = doc.get("driver")
        if self._is_holder(device):
            return None
        record = access(doc)
        if any(device.resembles(gone) for gone in record["away"]):
            return self._turned_away(device)
        if self.live(doc):
            by_panel = driver is not None and driver.get("kind") == "panel"
            if record["token"] or by_panel or device.current:
                return self._held(doc)
            return None  # Older clients among themselves, as before.
        if self.asks_first(doc) and not self._allowed(device):
            return self._ask_error(None)
        if device.current:
            # It has to claim (again) first.
            return self._held(doc)
        return None

    def took(self, device: Device, now: float) -> None:
        """A write by this device went through (01 §3): keep or change the
        driver. A press at the printer for one step leaves the holder be."""
        doc = self._doc()
        self._live = None  # That page is done.
        surface = caller.SURFACE_FOR_KIND.get(device.kind)
        if surface is None or doc["state"] == "complete":
            return
        record = access(doc)
        driver = doc.get("driver")
        if surface == "panel":
            if record["token"] is not None:
                return
        elif self._is_holder(device) and driver is not None:
            driver["kind"] = self._surface_now(device, record)
            self._renew(driver, now)
            return
        elif record["token"] is not None:
            # The holder went quiet and an older client carries on.
            record.update(token=None, surface=None)
            driver = None
        if driver is not None and driver.get("kind") == surface:
            if device.client_id is not None:
                driver["client_id"] = device.client_id
            self._renew(driver, now)
        else:
            self._set_driver(device, surface, now, claimed=False)
        if surface != "panel":
            record["last"] = self._record(device)

    def _is_holder(self, device: Device) -> bool:
        doc = self._doc()
        driver = doc.get("driver")
        if driver is None or driver.get("kind") == "panel":
            return False
        token = access(doc)["token"]
        if token is not None:
            return device.token_digest == token
        return device.client_id is not None and (
            device.client_id == driver.get("client_id"))

    def _allowed(self, device: Device) -> bool:
        return any(
            device.is_one(one) for one in access(self._doc())["allowed"])

    # ------------------------------------------------------------------
    # POST .../driver
    # ------------------------------------------------------------------

    def claim(
        self, device: Device, surface: str, now: float
    ) -> Claim:
        doc = self._doc()
        record = access(doc)
        driver = doc.get("driver")
        if doc["state"] == "complete":
            # Nothing is held any more. An older client may still claim.
            if driver is not None and driver.get("kind") == surface and (
                driver.get("client_id") == device.client_id
            ):
                self._renew(driver, now)
                return Claim()
            self._set_driver(device, surface, now, claimed=True)
            return Claim(changed=True)
        if surface == "panel":
            if driver is not None and driver.get("kind") == "panel" and (
                driver.get("claimed")
                and driver.get("client_id") == device.client_id
            ):
                lapsed = not self.live(doc)
                self._renew(driver, now)
                return Claim(changed=lapsed)
            self._end_question()
            record["token"] = record["surface"] = None
            self._set_driver(device, surface, now, claimed=True)
            return Claim(changed=True)
        if self._is_holder(device):
            assert driver is not None
            before = (driver.get("kind"), not self.live(doc), record["token"])
            token = self._token_for(device)
            driver["kind"] = surface
            record["surface"] = surface
            record["token"] = digest(token)
            self._renew(driver, now)
            after = (surface, False, record["token"])
            return Claim(token=token, changed=before != after)
        if any(device.resembles(gone) for gone in record["away"]):
            return Claim(self._turned_away(device))
        if self.live(doc):
            by_panel = driver is not None and driver.get("kind") == "panel"
            if record["token"] or by_panel or device.current:
                return Claim(self._held(doc))
        elif self.asks_first(doc) and not self._allowed(device):
            return self._question(device, surface)
        token = self._token_for(device)
        self._grant(device, surface, digest(token), now)
        return Claim(token=token, changed=True, started=True)

    def _token_for(self, device: Device) -> Optional[str]:
        """The device's token. One it already holds is kept, so it stays the
        same device to the printer for the whole setup."""
        if not device.current:
            return None
        known = [access(self._doc())["token"]]
        known += [one.get("token") for one in access(self._doc())["allowed"]]
        if device.token_digest is not None and device.token_digest in known:
            return device.token
        return secrets.token_hex(16)

    def _grant(self, device: Device, surface: str,
               token: Optional[str], now: float) -> None:
        record = access(self._doc())
        self._set_driver(device, surface, now, claimed=True)
        record.update(token=token, surface=surface)
        record["last"] = dict(self._record(device), token=token)

    def _question(
        self, device: Device, surface: str
    ) -> Claim:
        """Ask the person at the printer about this device. One question at
        a time, and a pause after each that was not a Yes."""
        now = self.clock()
        ask = self._ask
        if ask is not None and ask["until"] > now:
            if device.is_one(ask):
                return Claim(self._ask_error(ask),
                             device.token if ask["token"] else None)
            if device.client_id == ask["client_id"] and (
                device.origin == ask["origin"]
            ):
                # The same device over the same connection: the answer with
                # its token did not arrive. It gets a new one.
                token = secrets.token_hex(16)
                ask["token"] = digest(token)
                return Claim(self._ask_error(ask), token)
            return Claim(self._wait(ask["until"] - now))
        if self._pause_until > now:
            left = self._pause_until - now
            if self._unanswered is not None and device.resembles(
                self._unanswered
            ):
                return Claim(model.error(
                    "no_answer", "nobody answered at the printer",
                    retry_in=round(left, 1)))
            return Claim(self._wait(left))
        new_token = secrets.token_hex(16) if device.current else None
        self._ask = dict(
            self._record(device), id=f"ask_{secrets.token_hex(4)}",
            token=digest(new_token), surface=surface, origin=device.origin,
            until=now + self.ask_seconds)
        self._unanswered = None
        self._arm("ask", self.ask_seconds, self._on_unanswered)
        return Claim(self._ask_error(self._ask), new_token, changed=True)

    # ------------------------------------------------------------------
    # POST .../driver/live
    # ------------------------------------------------------------------

    def show_live(self, device: Device,
                  value: Optional[Dict[str, Any]]) -> Optional[Error]:
        """What the holder's page shows now. It also counts as a renewal."""
        doc = self._doc()
        error = self.refusal(device)
        if error is not None:
            return error
        if not self._is_holder(device):
            return self._held(doc)
        self._renew(doc["driver"], time.time())
        if value != self._live:
            self._live = value
            wait = self._live_sent + LIVE_GAP - self.clock()
            if wait <= 0:
                self._send_live()
            elif "live" not in self._timers:
                self._arm("live", wait, self._send_live)
        return None

    def _send_live(self) -> None:
        self._timers.pop("live", None)
        self._live_sent = self.clock()
        self.setup.notify_live()

    # ------------------------------------------------------------------
    # At the printer
    # ------------------------------------------------------------------

    def answer(self, ask_id: Any, allow: bool, now: float) -> Optional[Error]:
        """Yes or No to the open question; or a turned-away device is let in
        after all, which then may claim without a question."""
        doc = self._doc()
        record = access(doc)
        ask = self._ask
        if ask is not None and ask["id"] == ask_id:
            self._end_question()
            entry = {key: ask[key] for key in (
                "id", "device", "person", "client_id", "token")}
            if not allow:
                self._add_away(entry)
                self._pause_until = self.clock() + self.ask_pause
                return None
            record["allowed"].append(entry)
            doc["driver"] = {
                "kind": ask["surface"], "client_id": ask["client_id"],
                "since": now, "renewed": now, "claimed": True,
                "device": ask["device"], "person": ask["person"],
            }
            record.update(
                token=ask["token"], surface=ask["surface"], last=entry)
            self._renewed = self.clock()
            self._arm("lapse", self.setup.driver_lease + 0.5, self._on_lapse)
            return None
        gone = next((g for g in record["away"] if g.get("id") == ask_id), None)
        if gone is None:
            return model.error(
                "invalid_step", "this question is not open", id=ask_id)
        if allow:
            record["away"].remove(gone)
            record["allowed"].append(gone)
        return None

    def turn_away(self) -> None:
        """The last device that set the printer up is no longer the holder,
        and the printer asks before the next one starts."""
        doc = self._doc()
        record = access(doc)
        last = record["last"]
        if last is not None:
            self._add_away(dict(last))
        self._end_question()
        doc["driver"] = None
        record.update(token=None, surface=None, last=None, ask_first=True)
        self._renewed = self._live = None

    def _add_away(self, entry: Dict[str, Any]) -> None:
        record = access(self._doc())
        record["allowed"] = [
            one for one in record["allowed"]
            if one.get("client_id") != entry.get("client_id")]
        entry["id"] = f"away_{secrets.token_hex(4)}"
        record["away"] = [entry, *record["away"]][:AWAY_MAX]

    def release(self, device: Device) -> Optional[Error]:
        doc = self._doc()
        driver = doc.get("driver")
        if driver is None:
            return None
        mine = self._is_holder(device) or (
            device.kind in caller.PANEL_ONLY and driver.get("kind") == "panel")
        if not mine:
            return self._held(doc) if self.live(doc) else None
        doc["driver"] = None
        record = access(doc)
        record.update(token=None, surface=None)
        if all(step["status"] in (model.PENDING, model.HIDDEN)
               for name, step in doc["steps"].items() if name != "language"):
            record["last"] = None  # It changed nothing, so nothing to undo.
        self._renewed = self._live = None
        return None

    def finished(self) -> None:
        """Setup is complete: nobody holds it, nobody is asked about. What
        turn_away takes back is kept (see can_turn_away)."""
        doc = self._doc()
        self._end_question()
        self._pause_until = self._show_until = 0.0
        self._unanswered = self._live = None
        doc["driver"] = None
        access(doc).update(token=None, surface=None, ask_first=False,
                           away=[], allowed=[])

    def forget(self) -> None:
        """The document was replaced (a setup reset)."""
        self._end_question()
        self._pause_until = self._show_until = 0.0
        self._unanswered = self._live = None
        self._renewed = None

    # ------------------------------------------------------------------
    # Show me which one
    # ------------------------------------------------------------------

    def show(self) -> Optional[Error]:
        now = self.clock()
        if self._show_until > now:
            return model.error(
                "busy", "already showing", op="show",
                retry_in=round(self._show_until - now, 1))
        self._show_until = now + self.show_seconds
        self._arm("show", self.show_seconds + 0.1, self.setup._notify)
        return None

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _surface_now(self, device: Device, record: Dict[str, Any]) -> str:
        """The surface of a holder that writes: Bluetooth when it comes over
        it, else what its claim named."""
        if device.kind == caller.BLUETOOTH:
            return "bluetooth"
        named = record.get("surface")
        if named in (None, "bluetooth"):
            return "app" if device.current else (
                caller.SURFACE_FOR_KIND[device.kind])
        return named

    def _record(self, device: Device) -> Dict[str, Any]:
        return {
            "id": None, "device": device.device, "person": device.person,
            "client_id": device.client_id, "token": device.token_digest,
        }

    def _set_driver(self, device: Device, surface: str, now: float,
                    claimed: bool) -> None:
        self._doc()["driver"] = {
            "kind": surface, "client_id": device.client_id,
            "since": now, "renewed": now, "claimed": claimed,
            "device": None if surface == "panel" else device.device,
            "person": None if surface == "panel" else device.person,
        }
        self._live = None
        self._renewed = self.clock()
        self._arm("lapse", self.setup.driver_lease + 0.5, self._on_lapse)

    def _renew(self, driver: Dict[str, Any], now: float) -> None:
        driver["renewed"] = now
        self._renewed = self.clock()
        self._arm("lapse", self.setup.driver_lease + 0.5, self._on_lapse)

    def _held(self, doc: Dict[str, Any]) -> Error:
        return model.error(
            "held", "another device is setting this printer up",
            driver=self.driver_public(doc))

    def _turned_away(self, device: Device) -> Error:
        gone = next(g for g in access(self._doc())["away"]
                    if device.resembles(g))
        return model.error(
            "turned_away", "somebody at the printer said no", id=gone["id"])

    def _ask_error(self, ask: Optional[Dict[str, Any]]) -> Error:
        """`id` is None for a write by a device that has not claimed."""
        detail: Dict[str, Any] = {
            "id": None, "expires_at": None, "expires_in": None}
        if ask is not None:
            detail = {"id": ask["id"],
                      **self._expiry(ask["until"] - self.clock())}
        return model.error(
            "ask_at_printer",
            "somebody at the printer has to allow this device", **detail)

    @staticmethod
    def _wait(left: float) -> Error:
        return model.error(
            "busy", "the printer is asking about another device", op="ask",
            retry_in=round(left, 1))

    def _end_question(self) -> None:
        self._ask = None
        self._cancel("ask")

    # ------------------------------------------------------------------
    # Timers. A client is told when something ends by itself: a renewal is
    # not announced, so nothing else would tell it.
    # ------------------------------------------------------------------

    def _arm(self, name: str, delay: float, func: Callable[[], None]) -> None:
        self._cancel(name)
        self._timers[name] = asyncio.get_event_loop().call_later(delay, func)

    def _cancel(self, name: str) -> None:
        timer = self._timers.pop(name, None)
        if timer is not None:
            timer.cancel()

    def close(self) -> None:
        for name in list(self._timers):
            self._cancel(name)

    def _on_lapse(self) -> None:
        doc = self.setup.doc
        if doc is not None and doc.get("driver") is not None:
            if not self.live(doc):
                self.setup._notify()

    def _on_unanswered(self) -> None:
        """Nobody answered: not a No. The question ends, and the same device
        may ask again after the pause."""
        ask = self._ask
        if ask is None:
            return
        self._unanswered = ask
        self._end_question()
        self._pause_until = self.clock() + self.ask_pause
        self.setup._notify()


# ----------------------------------------------------------------------
# What a device added to the printer, for turn_away
# ----------------------------------------------------------------------

def note_join(doc: Dict[str, Any], ssid: str, added: bool, kind: str) -> None:
    """A join starts. `added`: the profile was not saved before. One the
    person at the printer asks for is theirs and stays."""
    record = access(doc)
    if kind in caller.PANEL_ONLY:
        record["wifi"] = [name for name in record["wifi"] if name != ssid]
        record["joining"] = None
    else:
        record["joining"] = ssid if added else None


def note_joined(doc: Dict[str, Any], ssid: str) -> None:
    record = access(doc)
    if record["joining"] == ssid and ssid not in record["wifi"]:
        record["wifi"].append(ssid)
    record["joining"] = None


def note_name(doc: Dict[str, Any], before: Optional[str], kind: str) -> None:
    """The name is about to change from `before`."""
    record = access(doc)
    if kind in caller.PANEL_ONLY:
        record.pop("name_was", None)
    elif "name_was" not in record:
        record["name_was"] = before


def settle(doc: Dict[str, Any]) -> bool:
    """Somebody pressed at the printer, or a print started. True when that
    changes anything: it only counts after a device has set something up."""
    record = access(doc)
    if record["settled"] or record["last"] is None:
        return False
    record["settled"] = True
    return True


def restart_steps(doc: Dict[str, Any], ready_item_ids: List[str]) -> None:
    """Back to the first step after the language. What somebody pressed for
    at the printer stays: a linked account, a finished check."""
    old = doc["steps"]
    steps = model.default_steps(ready_item_ids)
    steps["language"] = old["language"]
    if old["remote"]["status"] == model.DONE and (
        (old["remote"].get("link") or {}).get("phase") == "linked"
    ):
        steps["remote"] = old["remote"]
    done = {item["id"] for item in old["ready"]["items"]
            if item["status"] == model.DONE}
    for item in steps["ready"]["items"]:
        if item["id"] in done:
            item["status"] = model.DONE
    doc["steps"] = steps
    doc["state"] = (
        "in_progress" if steps["language"]["status"] == model.DONE else "new")
    doc["card_dismissed"] = False
    record = access(doc)
    record.update(wifi=[], joining=None)
    record.pop("name_was", None)
    record["settled"] = steps["remote"]["status"] == model.DONE
    model.advance(doc)

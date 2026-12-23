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
# of it is kept. Older clients have no token: one of them is known by its
# client id on the connection it claimed from. Among themselves they work as
# before, the latest one to write takes over, until a first step is done.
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
#: A device whose question nobody answered may ask again after this long.
ASK_PAUSE = 60.0
#: How many devices wait for their question, and how often each says that it
#: still waits.
WAITING_MAX = 5
WAITING_RETRY = 5.0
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
        if length is not None and (
            isinstance(length, bool) or not isinstance(length, int)
            or not 0 <= length <= LIVE_LENGTH_MAX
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
        # The holder's token (digest), the surface its claim named, and the
        # connection it was last heard on (digest).
        "token": None, "surface": None, "origin": None,
        "ask_first": False,
        # A device has done a step in this setup.
        "progressed": False,
        # Turned-away devices, newest first, and those that need no question:
        # let in by the person at the printer, or they did a step already.
        # [{id, device, person, client_id, token, origin, proven}].
        "away": [], "allowed": [],
        # The last device other than the printer's screen that set up.
        "last": None,
        # What that device added and turn_away takes back: Wi-Fi profiles
        # that were not saved before, and the name from before (`name_was`).
        "wifi": [], "joining": None,
        # Somebody has pressed at the printer, or started a print there,
        # since a device set something up.
        "settled": False,
        # Somebody has pressed at the printer at all since it was new.
        "pressed": False,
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
                 client_id: Optional[str], origin: Optional[str] = None,
                 proven: bool = False, code: Optional[str] = None) -> None:
        self.kind = kind
        self.client_id = client_id
        #: Its connection (a digest), None when that says nothing. `proven`:
        #: muon-link checked the device's own key, so the origin alone is the
        #: device; on a network it is only an address.
        self.origin = origin
        self.proven = proven and origin is not None
        #: The six characters of its Bluetooth connection.
        self.code = code
        self.token = args.get("driver_token")
        self.token_digest = digest(self.token)
        self.sent_token = self.token is not None
        #: It knows this version of the setup API (`app_setup`).
        self.current = bool(args.get("app_setup")) or self.sent_token
        self.device = clean_device(args.get("device"))
        self.person = clean_person(args.get("person"))

    def same_connection(self, record: Dict[str, Any]) -> bool:
        return self.origin is not None and self.origin == record.get("origin")

    def is_one(self, record: Optional[Dict[str, Any]]) -> bool:
        """Whether `record` is this device: by its token when it was given
        one, else by its client id on the same connection."""
        if not record:
            return False
        if record.get("token"):
            return self.token_digest == record["token"]
        return self._same_client(record)

    def resembles(self, record: Dict[str, Any]) -> bool:
        """Enough to be refused, never enough to be let in."""
        return self.is_one(record) or self._same_client(record) or (
            self.proven and self.same_connection(record))

    def _same_client(self, record: Dict[str, Any]) -> bool:
        """The same client id on the same connection. Older clients leave
        the id out of their writes; then the connection has to do."""
        ids = (self.client_id, record.get("client_id"))
        return self.same_connection(record) and (
            None in ids or ids[0] == ids[1])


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
        #: The open question: a device's record with {id, surface, code,
        #: until}, and the devices that wait for theirs, in order, with
        #: {surface, code, seen}. Not stored: after a restart they ask again.
        self._ask: Optional[Dict[str, Any]] = None
        self._waiting: List[Dict[str, Any]] = []
        #: Devices nobody answered about, each with `until` it pauses.
        self._unanswered: List[Dict[str, Any]] = []
        self._show_until = 0.0
        #: What the holder's page shows. Only ever here: not in the document.
        self._live: Optional[Dict[str, Any]] = None
        self._live_sent = float("-inf")
        #: This holder has both numbers for the characters on the phone and
        #: on the printer (compare.py), on the connection it is on. Only for
        #: whether the screen is told a password's length: the printer does
        #: not know what the person said, so it decides nothing else by it.
        self.compared = False
        self._timers: Dict[str, asyncio.TimerHandle] = {}

    # ------------------------------------------------------------------
    # The rule: may a device start by itself?
    # ------------------------------------------------------------------

    def asks_first(self, doc: Dict[str, Any]) -> bool:
        """THE one place that decides whether a device may start setting up
        by itself (False) or the person at the printer is asked (True).

        Today: any device may start until one has been turned away, or until
        one has done a step; then every other device is asked about. Asking
        always, or only some time after power-on, is a change to this
        function and to nothing else.
        """
        record = access(doc)
        return record["ask_first"] is True or record["progressed"] is True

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

    def driver_public(
        self, doc: Dict[str, Any], viewer: Optional[Device] = None
    ) -> Optional[Dict[str, Any]]:
        """The driver as `viewer` may see it: the client id goes only to the
        device that sent it."""
        driver = doc.get("driver")
        if driver is None:
            return None
        own = viewer is not None and (
            self.holds_token(viewer) or viewer.same_connection(access(doc)))
        return {
            "kind": driver.get("kind"),
            "client_id": driver.get("client_id") if own else None,
            "since": driver.get("since"), "renewed": driver.get("renewed"),
            "device": driver.get("device"), "person": driver.get("person"),
            "lapsed": not self.live(doc),
        }

    def holds_token(self, viewer: Device) -> bool:
        """Whether this request carries the holder's token."""
        if self.setup.doc is None:
            return False
        token = access(self.setup.doc)["token"]
        return token is not None and viewer.token_digest == token

    def view(self, state: Any, viewer: Device) -> Any:
        """A public state as `viewer` may see it. Never changes `state`.

        The printer's own screen sees all of it. What is being typed (`live`)
        is for it alone. The account link's code is for it and for requests
        that carry the holder's token."""
        if not isinstance(state, dict):
            return state
        if self.setup.doc is not None and state.get("driver") is not None:
            own = (self.driver_public(self.setup.doc, viewer)
                   or {}).get("client_id")
            state = type(state)(state, driver=dict(state["driver"], client_id=own))
        if viewer.kind in caller.PANEL_ONLY:
            return state
        state = caller.without_live(state)
        if not self.holds_token(viewer):
            state = caller.without_link_secrets(state)
        return state

    def is_setup_holder(self, origin: str) -> bool:
        """For muon_gateway: whether the holder was last heard on this
        connection. muon-link keeps a place for it."""
        doc = self.setup.doc
        return doc is not None and doc["state"] != "complete" and (
            self.live(doc) and access(doc)["origin"] == origin)

    def shown_origin(self, doc: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """Whose six characters the screen shows: (decided, connection).
        During a question the asking device's, else the holder's. Not decided
        while neither is there."""
        if self._ask is not None:
            return True, self._ask["origin"]
        if self.live(doc):
            by_panel = doc["driver"].get("kind") == "panel"
            return True, None if by_panel else access(doc)["origin"]
        return False, None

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
                "person": ask["person"],
                "code": None if self.setup.compare_required else ask["code"],
                **self._expiry(ask["until"] - now)},
            "turned_away": [] if complete else [
                {key: gone.get(key) for key in ("id", "device", "person")}
                for gone in record["away"]],
            "show": showing,
            "can_turn_away": self.can_turn_away(doc),
            "needs_press": record["pressed"] is not True,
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

    def refusal(self, device: Device, link: bool = False) -> Optional[Error]:
        """Why this device may not change setup now, or None. `link`: it is
        about the account link, which one device at a time does also after
        setup is complete."""
        doc = self._doc()
        if device.kind in caller.PANEL_ONLY or self._is_holder(device):
            return None
        record = access(doc)
        if doc["state"] == "complete":
            if link and record["token"] and self.live(doc):
                return self._held(doc)
            return None
        if any(device.resembles(gone) for gone in record["away"]):
            return self._turned_away(device)
        if self.live(doc):
            if self._holds_out(doc, device):
                return self._held(doc)
            if not record["progressed"]:
                return None  # Older clients among themselves, as before.
        if self.asks_first(doc) and not self._allowed(device):
            return self._ask_error(None)
        if device.current:
            # It has to claim (again) first.
            return self._held(doc)
        return None

    def _holds_out(self, doc: Dict[str, Any], device: Device) -> bool:
        """Whether the live holder keeps this other device out. Only older
        clients without a token give way to each other."""
        driver = doc.get("driver") or {}
        return bool(access(doc)["token"]) or (
            driver.get("kind") == "panel") or device.current

    def took(self, device: Device, now: float) -> None:
        """A write by this device went through (01 §3): keep or change the
        driver. A press at the printer for one step leaves the holder be."""
        doc = self._doc()
        self._live = None  # That page is done.
        if device.kind not in caller.PANEL_ONLY:
            self.compared = False  # And its characters.
            self.setup.comparing.drop()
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
            self._renew(driver, now, device)
            self._progressed(device)
            return
        elif record["token"] is not None:
            # The holder went quiet and an older client carries on.
            record.update(token=None, surface=None)
            driver = None
        if driver is not None and driver.get("kind") == surface:
            if device.client_id is not None:
                driver["client_id"] = device.client_id
            self._renew(driver, now, device)
        else:
            self._set_driver(device, surface, now, claimed=False)
        if surface != "panel":
            record["last"] = self._record(device)
            self._progressed(device)

    def _progressed(self, device: Device) -> None:
        """This device did a step: it needs no question later, every other
        one does."""
        record = access(self._doc())
        record["progressed"] = True
        if not self._allowed(device):
            record["allowed"].append(self._record(device))

    def _is_holder(self, device: Device) -> bool:
        doc = self._doc()
        driver = doc.get("driver")
        if driver is None or driver.get("kind") == "panel":
            return False
        record = access(doc)
        return device.is_one({
            "token": record["token"], "origin": record["origin"],
            "client_id": driver.get("client_id")})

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
        complete = doc["state"] == "complete"
        if surface == "panel":
            if driver is not None and driver.get("kind") == "panel" and (
                driver.get("claimed")
                and driver.get("client_id") == device.client_id
            ):
                lapsed = not self.live(doc)
                self._renew(driver, now, device)
                return Claim(changed=lapsed)
            self._end_question()
            record["token"] = record["surface"] = None
            self._set_driver(device, surface, now, claimed=True)
            return Claim(changed=True)
        if self._is_holder(device):
            assert driver is not None
            before = (driver.get("kind"), not self.live(doc),
                      record["token"], record["origin"])
            token = self._token_for(device)
            driver["kind"] = surface
            record["surface"] = surface
            record["token"] = digest(token)
            self._renew(driver, now, device)
            after = (surface, False, record["token"], record["origin"])
            return Claim(token=token, changed=before != after)
        if not complete and any(
            device.resembles(gone) for gone in record["away"]
        ):
            return Claim(self._turned_away(device))
        if self.live(doc) and self._holds_out(doc, device):
            return Claim(self._held(doc))
        if not complete and self.asks_first(doc) and not self._allowed(device):
            return self._question(device, surface)
        token = self._token_for(device)
        self._set_driver(device, surface, now, claimed=True)
        record.update(token=digest(token), surface=surface)
        if complete:
            # For the account link: setup itself is over.
            return Claim(token=token, changed=True)
        record["last"] = dict(self._record(device), token=digest(token))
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

    def _question(self, device: Device, surface: str) -> Claim:
        """The person at the printer is asked about this device: now, or when
        it is its turn. One question at a time. Only the device nobody
        answered about pauses; the next in line is asked about at once."""
        now = self.clock()
        self._unanswered = [
            one for one in self._unanswered if one["until"] > now]
        self._waiting = [
            one for one in self._waiting
            if now - one["seen"] <= self.setup.driver_lease]
        asked = [self._ask] if self._ask is not None else []
        for entry in asked + self._waiting:
            known = device.is_one(entry)
            if not known and not device.resembles(entry):
                continue
            entry["seen"], entry["code"] = now, device.code
            token = device.token if entry["token"] else None
            if not known:
                # The same device on the same connection: the answer with its
                # token did not arrive. It gets a new one.
                token = secrets.token_hex(16)
                entry["token"] = digest(token)
            elif device.origin is not None:
                entry["origin"], entry["proven"] = device.origin, device.proven
            return Claim(
                self._ask_error(entry) if entry is self._ask
                else self._wait(self._waiting.index(entry) + 1), token)
        paused = next((one for one in self._unanswered
                       if device.resembles(one)), None)
        if paused is not None:
            return Claim(model.error(
                "no_answer", "nobody answered at the printer",
                retry_in=round(paused["until"] - now, 1)))
        if self._ask is not None and len(self._waiting) >= WAITING_MAX:
            return Claim(self._wait(None))
        new_token = secrets.token_hex(16) if device.current else None
        entry = dict(self._record(device), token=digest(new_token),
                     surface=surface, code=device.code, seen=now)
        if self._ask is None:
            self._start_question(entry)
            return Claim(self._ask_error(self._ask), new_token, changed=True)
        self._waiting.append(entry)
        return Claim(self._wait(len(self._waiting)), new_token)

    def _start_question(self, entry: Dict[str, Any]) -> None:
        self._ask = dict(entry, id=f"ask_{secrets.token_hex(4)}",
                         until=self.clock() + self.ask_seconds)
        self._arm("ask", self.ask_seconds, self._on_unanswered)

    def _next_question(self) -> None:
        """The open question is over: ask about the next device in line that
        is still there."""
        self._ask = None
        self._cancel("ask")
        while self._waiting:
            entry = self._waiting.pop(0)
            if self.clock() - entry["seen"] <= self.setup.driver_lease:
                self._start_question(entry)
                return

    def only_the_holder(self, device: Device) -> Optional[Error]:
        """Why this request is not the holder's, or None."""
        error = self.refusal(device)
        if error is None and not self._is_holder(device):
            error = self._held(self._doc())
        return error

    @property
    def asking(self) -> bool:
        return self._ask is not None

    def left(self) -> None:
        """The holder is another one, or on another connection, or its key is
        gone: nothing of what it showed or compared holds any more."""
        self._live = None
        self.compared = False
        self.setup.comparing.drop()

    # ------------------------------------------------------------------
    # POST .../driver/live
    # ------------------------------------------------------------------

    def show_live(self, device: Device,
                  value: Optional[Dict[str, Any]]) -> Optional[Error]:
        """What the holder's page shows now. It also counts as a renewal."""
        doc = self._doc()
        error = self.only_the_holder(device)
        if error is not None:
            return error
        self._renew(doc["driver"], time.time(), device)
        if value is not None and not self.compared:
            # "Somebody is typing": how much stays out until the person has
            # compared the characters.
            value = dict(value, length=None)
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
            entry = {key: ask[key] for key in (
                "id", "device", "person", "client_id", "token", "origin",
                "proven")}
            if not allow:
                self._add_away(entry)
                self._next_question()
                return None
            self._end_question()
            record["pressed"] = True
            record["allowed"].append(entry)
            doc["driver"] = {
                "kind": ask["surface"], "client_id": ask["client_id"],
                "since": now, "renewed": now, "claimed": True,
                "device": ask["device"], "person": ask["person"],
            }
            record.update(
                token=ask["token"], surface=ask["surface"],
                origin=ask["origin"], last=entry)
            self.left()
            self._renewed = self.clock()
            self._arm("lapse", self.setup.driver_lease + 0.5, self._on_lapse)
            return None
        gone = next((g for g in record["away"] if g.get("id") == ask_id), None)
        if gone is None:
            return model.error(
                "invalid_step", "this question is not open", id=ask_id)
        if allow:
            record["pressed"] = True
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
        record.update(token=None, surface=None, origin=None, last=None,
                      ask_first=True)
        self._renewed = None
        self.left()

    def _add_away(self, entry: Dict[str, Any]) -> None:
        record = access(self._doc())
        same = ("client_id", "token", "origin")
        record["allowed"] = [
            one for one in record["allowed"]
            if [one.get(key) for key in same] != [entry.get(key) for key in same]
            and not (entry.get("token") and one.get("token") == entry["token"])]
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
        record.update(token=None, surface=None, origin=None)
        if all(step["status"] in (model.PENDING, model.HIDDEN)
               for name, step in doc["steps"].items() if name != "language"):
            record["last"] = None  # It changed nothing, so nothing to undo.
        self._renewed = None
        self.left()
        return None

    def finished(self) -> None:
        """Setup is complete: nobody holds it, nobody is asked about. What
        turn_away takes back is kept (see can_turn_away)."""
        doc = self._doc()
        self._end_question()
        self._show_until = 0.0
        self._unanswered = []
        self.left()
        doc["driver"] = None
        access(doc).update(token=None, surface=None, origin=None,
                           ask_first=False, progressed=False,
                           away=[], allowed=[])

    def forget(self) -> None:
        """The document was replaced (a setup reset)."""
        self._end_question()
        self._show_until = 0.0
        self._unanswered = []
        self.left()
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
        if isinstance(named, str) and named != "bluetooth":
            return named
        return "app" if device.current else (
            caller.SURFACE_FOR_KIND[device.kind])

    def _record(self, device: Device) -> Dict[str, Any]:
        return {
            "id": None, "device": device.device, "person": device.person,
            "client_id": device.client_id, "token": device.token_digest,
            "origin": device.origin, "proven": device.proven,
        }

    def _set_driver(self, device: Device, surface: str, now: float,
                    claimed: bool) -> None:
        self._doc()["driver"] = {
            "kind": surface, "client_id": device.client_id,
            "since": now, "renewed": now, "claimed": claimed,
            "device": None if surface == "panel" else device.device,
            "person": None if surface == "panel" else device.person,
        }
        access(self._doc())["origin"] = device.origin
        self.left()
        self._renewed = self.clock()
        self._arm("lapse", self.setup.driver_lease + 0.5, self._on_lapse)

    def _renew(self, driver: Dict[str, Any], now: float,
               device: Device) -> None:
        driver["renewed"] = now
        record = access(self._doc())
        if not self.live(self._doc()):
            self.left()  # It was away.
        if device.origin is not None and device.origin != record["origin"]:
            record["origin"] = device.origin
            self.left()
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

    def _wait(self, place: Optional[int]) -> Error:
        """`place` in the line, or None when the line is full."""
        return model.error(
            "busy", "the printer is asking about another device", op="ask",
            place=place, retry_in=WAITING_RETRY)

    def _end_question(self) -> None:
        """No more questions: somebody holds setup, or it starts again."""
        self._ask = None
        self._waiting = []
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
        self._unanswered.append(
            dict(ask, until=self.clock() + self.ask_pause))
        self._next_question()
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
    """Somebody pressed at the printer, or started a print there. True when
    that changes anything: it only counts after a device has set something
    up."""
    record = access(doc)
    if record["settled"] or record["last"] is None:
        return False
    record["settled"] = True
    return True


def pressed(doc: Dict[str, Any]) -> bool:
    """Whether somebody has pressed at the printer since it was new. Until
    then every other way reaches the setup routes and the emergency stop."""
    return access(doc)["pressed"] is True


def note_stored(doc: Dict[str, Any]) -> None:
    """A document that does not say yet whether somebody has pressed: one from
    an earlier build, or a new one. A printer that is set up, or whose
    language was chosen at the printer, counts as pressed."""
    record = doc.get("access")
    if isinstance(record, dict) and "pressed" in record:
        return
    access(doc)["pressed"] = doc["state"] == "complete" or (
        doc["steps"]["language"].get("source") in ("panel", "migrated"))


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
    record.update(wifi=[], joining=None, progressed=False)
    record.pop("name_was", None)
    record["settled"] = steps["remote"]["status"] == model.DONE
    model.advance(doc)

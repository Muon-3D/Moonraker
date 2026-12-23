# Moonraker component -- muon_setup
#
# MUON, KAN-203: the M1's first-run setup state machine.
#
# Enable it in moonraker.conf:
#     [muon_setup]
#
# Spec: specs/m1-first-run-setup/ in Muon-3D/OrcaSlicer, chiefly 01 (the flow),
# 02 (this component's API) and 08 (the error codes). The panel (MuonUI), the
# phone page (the /setup route in Fluidd) and later the Bluetooth bridge all
# render this state and send it intents. None of them keeps its own copy of
# progress, so a phone that drops off the hotspot, or a power cut, loses
# nothing: the state is here, in Moonraker's database, and every change is
# saved before it is announced.
#
# This package is the core (work package MR-1): the document, persistence,
# `rev`/`driver`/`op`, who may call what, migration of printers already in the
# field, and the navigation endpoints. Each step's own endpoints arrive in its
# own module (MR-2 language/clock/name, MR-3 network, MR-4 update, MR-5 remote,
# MR-7 ready) through the hooks below, so the step packages do not all edit
# one file.

from __future__ import annotations

import asyncio
import copy
import hashlib
import logging
import os
import re
import secrets
import socket
import time
from typing import (
    TYPE_CHECKING, Any, Awaitable, Callable, Dict, FrozenSet, List, Optional,
    Set, Tuple
)
from urllib.parse import urlencode

from . import (
    caller, clock, compare, holder, language, lights, manifest, model, name,
    network, psk_seal, ready, region, remote, update)
from .model import DONE, FINISH, HIDDEN, PENDING, SKIPPED
from ... import muon_access_policy, muon_floor
from ...utils.exceptions import ServerError

if TYPE_CHECKING:
    from ...common import WebRequest
    from ...confighelper import ConfigHelper

NAMESPACE = "muon_setup"
STATE_KEY = "state"
#: Bookkeeping that is not part of the document: whether the completion marker
#: reached Aux, and when the hotspot was asked to turn itself off.
INTERNAL_KEY = "internal"

DEFAULT_READY_MANIFEST = "/usr/share/muon/setup/ready.json"
#: OS-7's completion marker (MuonOS#313, 02 §4). The only marker route: #174's
#: `/setup` is replaced by it, and H1 never reads a marker written there.
MARKER_PATH = "/setup/complete"
DEFAULT_LANGUAGES = "en, de, fr, es, it"

#: Wi-Fi profiles that say nothing about earlier use (01 §7): the hotspot's
#: own, and the one every M1-dev image bakes in (MuonOS layers/output-dev.toml).
IGNORED_WIFI_PROFILES = frozenset({"ap0-con", "Muon3D_Dev"})

#: How long GET waits at boot for the migration check before it answers.
STARTUP_WAIT = 10.0
#: The most scanned SSIDs asked about one by one on images without
#: GET /wifi/saved (each is one `nmcli connection show`).
WIFI_SHOW_LIMIT = 30
#: How often to retry the migration check while it cannot decide.
MIGRATION_RETRY = 3.0
#: How long "can't tell yet" from the Wi-Fi scan or muon-link may hold the
#: decision. Aux not answering holds it for as long as that lasts.
MIGRATION_UNSURE_LIMIT = 600.0
#: How often to retry writing or clearing the marker while Aux is down.
MARKER_RETRY = 30.0
#: 02 §6: poll the hotspot's station count every 2 s while setup runs.
POLL_ACTIVE = 2.0
POLL_IDLE = 30.0

#: The languages the setup screens offer, by their own name.
ENDONYMS = {
    "en": "English", "de": "Deutsch", "fr": "Français", "es": "Español",
    "it": "Italiano", "nl": "Nederlands", "pl": "Polski", "pt": "Português",
    "sv": "Svenska", "da": "Dansk", "nb": "Norsk bokmål", "fi": "Suomi",
    "cs": "Čeština", "ja": "日本語", "ko": "한국어", "zh-Hans": "简体中文",
}
_LANGUAGE_RE = re.compile(r"^[a-z]{2,3}(-[A-Z][a-z]{3})?(-[A-Z]{2})?$")
_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

#: 02 §5.11. `app` is the Muon3D phone app (KAN-399), on the hotspot or LAN.
#: `bluetooth` is a phone on muon-link's Bluetooth transport (KAN-436, ADR 0032
#: D4): a Bluetooth caller's claim is stored as `bluetooth` whatever non-panel
#: kind it names, and no other caller may claim it.
DRIVER_KINDS = ("panel", "phone", "web", "app", "bluetooth")

#: ADR 0032 D7 "State": `nearby` is cleared this long after the last
#: Bluetooth request that carried a well-formed code.
NEARBY_TTL = 20.0
#: A phone connected over Bluetooth for this long without a claim has an app
#: that waits for characters this printer does not show.
NEARBY_UNCLAIMED = 10.0

#: A migration signal that cannot say yet (01 §7), as distinct from "no".
UNSURE = "unsure"

def origin_digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:32]


Handler = Callable[["WriteContext"], Awaitable[Optional[Dict[str, Any]]]]
OpRunner = Callable[["OpHandle"], Awaitable[None]]


class AuxUnavailable(Exception):
    """Aux did not answer, or answered with a server error. When the error
    came with a body, `code` is its `detail.code` and `detail` the whole
    object (KAN-3358: a failed join's 500 keeps the join's own code)."""

    def __init__(self, message: str = "", code: Optional[str] = None,
                 detail: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(message)
        self.code = code
        self.detail = detail


class AuxMissing(Exception):
    """This image's Aux API has no such route (yet)."""


class AuxRefused(Exception):
    """Aux answered with a 4xx. `code` is its `detail.code`, when it gave one
    (02 §1: the 409 and 422 mappings need it)."""

    def __init__(self, status: int, message: str,
                 code: Optional[str] = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class WriteContext:
    """What a step handler gets: who called, with what, and when."""

    def __init__(
        self, setup: MuonSetup, kind: str, args: Dict[str, Any], now: float,
        device: holder.Device,
    ) -> None:
        self.setup = setup
        self.kind = kind
        self.args = args
        self.device = device
        self.now = now
        #: Set by a handler whose change lives outside the document (the
        #: time zone's `tz_source`), so it is still committed and announced.
        self.changed = False
        #: KAN-12608: callables run once the change is committed, inside the
        #: write lock (a sealed secret's `enc` is recorded here, so a refused
        #: or failed write leaves it usable).
        self.after_commit: List[Callable[[], None]] = []

    @property
    def doc(self) -> Dict[str, Any]:
        assert self.setup.doc is not None
        return self.setup.doc


class OpHandle:
    """A running operation's view of the state (01 §3 `op`).

    Every update is persisted and announced. Once the operation has been
    cancelled or replaced, updates are dropped: a runner that outlives its
    operation cannot write over whatever came next.
    """

    def __init__(self, setup: MuonSetup, op_id: str) -> None:
        self.setup = setup
        self.op_id = op_id

    def current(self) -> bool:
        doc = self.setup.doc
        return bool(doc and doc["op"] and doc["op"].get("id") == self.op_id)

    async def update(self, **fields: Any) -> bool:
        async with self.setup._lock:
            if not self.current():
                return False
            assert self.setup.doc is not None
            self.setup.doc["op"].update(fields)
            await self.setup._commit()
            return True

    async def finish(
        self, mutate: Optional[Callable[[Dict[str, Any]], None]] = None
    ) -> bool:
        """Clear the operation and apply its outcome in one change."""
        async with self.setup._lock:
            if not self.current():
                return False
            doc = self.setup.doc
            assert doc is not None
            doc["op"] = None
            if mutate is not None:
                mutate(doc)
            await self.setup._commit()
            return True


class MuonSetup:
    def __init__(self, config: ConfigHelper) -> None:
        self.server = config.get_server()
        self.languages: List[str] = [
            code for code in
            config.getlist("languages", None, separator=",") or []
            if code
        ] or [c.strip() for c in DEFAULT_LANGUAGES.split(",")]
        for code in self.languages:
            if not _LANGUAGE_RE.match(code):
                raise config.error(
                    f"[muon_setup] '{code}' is not a BCP 47 language code"
                )
        self.hotspot_off_delay = config.getint("hotspot_off_delay", 900, minval=0)
        self.driver_lease = config.getfloat("driver_lease", 30., above=0.)
        self.join_timeout = config.getint("join_timeout", 45, minval=5)
        self.manifest_path = config.get("ready_manifest", DEFAULT_READY_MANIFEST)
        self.manifest = manifest.load(self.manifest_path)
        # KAN-12608: with this on, a Wi-Fi password sent as plain `psk` is
        # refused (`sealed_required`). Off in the first image, so apps that do
        # not seal yet keep working; flipping it is Jack's decision, once the
        # app versions that seal are the floor.
        self.require_sealed_psk = config.getboolean(
            "require_sealed_psk", False)
        #: The per-session key the sealed secrets are opened with. In RAM
        #: only, made again at start, set-up complete and reset.
        self.psk_sealer = psk_seal.PskSealer()
        self.psk_plaintext_accepted = 0
        if self.require_sealed_psk and not self.psk_sealer.enabled:
            logging.warning(
                "muon_setup: require_sealed_psk is on but sealing is not "
                "available on this image; plaintext stays accepted")

        self.database = self.server.lookup_component("database")
        self.database.register_local_namespace(NAMESPACE, forbidden=True)
        self.server.register_notification("muon_setup:muon_setup_changed")
        # KAN-429, KAN-13115: each connection is sent the state as it may see
        # it, as answers to requests are.
        muon_access_policy.register_notification_filter(
            caller.CHANGED_NOTIFICATION, self._filter_changed)

        #: The stored document. None until the migration check has decided
        #: what this printer is (see _startup).
        self.doc: Optional[Dict[str, Any]] = None
        #: A document of a schema version this build does not know, from a
        #: newer build. Shown as complete and never written (02 §4).
        self.read_only_version: Optional[Any] = None
        self._resolved = asyncio.Event()
        self._lock = asyncio.Lock()
        self._reset_lock = asyncio.Lock()
        self._internal_lock = asyncio.Lock()
        self._forget_lock = asyncio.Lock()
        self._region_missing = False
        self._region_state_missing = False
        self._region_options_missing = False
        #: `marker_written` / `marker_by`: the marker's POST reached Aux, and
        #: with which `by`. `marker_clear_pending`: a reset's DELETE has not
        #: yet. `tz_source`: who set the time zone (02 §6 `clock`).
        self._internal: Dict[str, Any] = {
            "marker_written": False, "tz_source": None,
        }
        self._marker_task: Optional[asyncio.Task] = None
        self._live: Dict[str, Any] = {
            "printer": None,
            "derived_name": None,
            "hotspot": {
                "up": False, "ssid": None, "clients": 0, "auto_off_at": None,
                "address": caller.HOTSPOT_ADDRESS,
            },
            "moved_address": None,
            "clock": {"synced": False, "source": None, "tz": None,
                      "tz_source": None},
            "region": None,
            "capabilities": {
                "ethernet": False, "enterprise": False, "cloud_link": False,
                "self_hosted": False, "bluetooth": False,
                # KAN-13115: this build knows driver_token, turn_away, show.
                "app_setup": 1,
            },
        }
        self._op_task: Optional[asyncio.Task] = None
        self._pending_op: Optional[Tuple[str, OpRunner]] = None
        self._tasks: Set[asyncio.Task] = set()
        #: KAN-13115: which device sets the printer up.
        self.holder = holder.Holder(self)
        #: KAN-12608, KAN-13265: the characters it compares.
        self.comparing = compare.Comparing(self)
        self._poll_task: Optional[asyncio.Task] = None
        #: remote.py's link-phase poller (MR-5), while the remote step
        #: waits on muon-link.
        self._remote_poll_task: Optional[asyncio.Task] = None
        self._remote_generation = 0
        #: network.py's in-flight Aux /wifi/connect, and the cleanup that
        #: waits it out before forgetting a partial profile.
        self._join_connect: Optional[asyncio.Task] = None
        self._join_requested: Optional[asyncio.Event] = None
        self._join_cleanup: Optional[asyncio.Task] = None
        self._stations_route = True
        self._clock_from_phone = False
        self._closed = False
        #: KAN-436: the codes of the Bluetooth connections heard lately, by
        #: connection: {code, seen} (`nearby_clock`, injectable for tests).
        #: The first one is shown while nobody sets the printer up.
        self._nearby: Dict[str, Dict[str, Any]] = {}
        self._first_nearby: Optional[str] = None
        self._nearby_timer: Optional[asyncio.TimerHandle] = None
        self.nearby_clock: Callable[[], float] = time.monotonic
        # KAN-436: muon_floor holds a phone on Bluetooth to the setup routes
        # until setup is complete, and asks this component when it is.
        muon_floor.set_setup_complete_source(self.complete_for_floor)
        # KAN-13115: and whether somebody has pressed at the printer yet.
        muon_floor.set_first_press_source(self.pressed_for_floor)
        # The next print was asked for at the printer (can_turn_away).
        self._start_asked_here = False
        muon_floor.set_print_start_sink(self._note_print_start)
        self.server.register_event_handler(
            "job_state:started", self._on_print_started)

        #: Hooks for the step packages. `hide_when_current[step](doc)` decides
        #: whether a step is hidden at the moment it becomes current (01 §2);
        #: `boot_op_handlers[kind](doc)` takes over an operation found in the
        #: stored state at boot, instead of marking it `interrupted`.
        self.hide_when_current: Dict[str, Callable[[Dict[str, Any]], bool]] = {
            "update": self._hide_update,
        }
        self.boot_op_handlers: Dict[str, Callable[[Dict[str, Any]], None]] = {}
        #: Extra live refreshes a step module needs (MR-4: Aux's OTA status).
        self.live_refreshers: List[Callable[[], Awaitable[None]]] = []

        reg = self.register_endpoint
        reg("/server/muon/setup", ["GET"], self._handle_get)
        reg("/server/muon/setup/options", ["GET"], self._handle_options)
        reg("/server/muon/setup/driver", ["POST"], self._handle_driver)
        reg("/server/muon/setup/driver/release", ["POST"], self._handle_release)
        reg("/server/muon/setup/driver/turn_away", ["POST"],
            self._handle_turn_away)
        reg("/server/muon/setup/driver/answer", ["POST"], self._handle_answer)
        reg("/server/muon/setup/driver/live", ["POST"], self._handle_live)
        reg("/server/muon/setup/show", ["POST"], self._handle_show)
        reg("/server/muon/setup/press", ["POST"], self._handle_press)
        reg("/server/muon/setup/goto", ["POST"], self._handle_goto)
        reg("/server/muon/setup/skip", ["POST"], self._handle_skip)
        reg("/server/muon/setup/finish", ["POST"], self._handle_finish)
        reg("/server/muon/setup/card/dismiss", ["POST"], self._handle_card_dismiss)
        reg("/server/muon/setup/reset", ["POST"], self._handle_reset)
        reg("/server/muon/setup/network/cancel", ["POST"],
            self._handle_network_cancel)
        reg("/server/muon/setup/remote/cancel", ["POST"],
            lambda webreq: remote.handle_cancel(self, webreq))
        # The steps' own endpoints, one module each.
        for step_module in (language, clock, name, update, ready, network,
                            remote, compare):
            step_module.register(self)

    # ------------------------------------------------------------------
    # Startup, migration and shutdown
    # ------------------------------------------------------------------

    def register_endpoint(
        self, path: str, verbs: List[str],
        handler: Callable[[WebRequest], Awaitable[Any]],
    ) -> None:
        """Every muon_setup route answers through here, so that the state is
        shaped for the caller."""
        async def answer(webreq: WebRequest) -> Any:
            result = await handler(webreq)
            device = self.device(webreq, caller.caller_kind(webreq))
            return caller.answer_for(
                result, webreq, lambda state: self.holder.view(state, device))

        self.server.register_endpoint(path, verbs, answer)

    async def component_init(self) -> None:
        # Never blocks on Aux and never raises because of it (02 §1): the
        # decision about what this printer is runs in the background, and
        # GET waits a bounded time for it.
        self._spawn(self._startup())

    async def _startup(self, poll: bool = True) -> None:
        stored = await self.database.get_item(NAMESPACE, STATE_KEY, None)
        internal = await self.database.get_item(NAMESPACE, INTERNAL_KEY, None)
        if isinstance(internal, dict):
            self._internal.update(internal)
        if isinstance(stored, dict):
            await network.prepare_boot_cleanup(self, stored)
            self._load(stored)
            network.resume_cleanup(self)
            # Discovery may already be registered after a slow database load.
            # An unchanged document still supplies its initial name/status.
            self.server.send_event(
                "muon_setup:muon_setup_changed", self.public_state())
        else:
            await self._migrate()
        if poll:
            self._poll_task = self._spawn(self._poll())
        if self.doc is not None and self.read_only_version is None:
            # A marker write or clear that an earlier boot could not finish.
            if self.doc["state"] == "complete":
                if not self._internal.get("marker_written"):
                    self._start_marker_sync()
            elif self._internal.get("marker_clear_pending"):
                self._start_marker_sync()

    def _load(self, stored: Dict[str, Any]) -> None:
        if stored.get("version") != model.SCHEMA_VERSION:
            # A newer build wrote this. Treat it as complete, so a downgrade
            # never re-runs setup, and never write over it.
            logging.warning(
                "muon_setup: stored state has version %r; this build knows %d. "
                "Treating setup as complete and leaving the state read-only.",
                stored.get("version"), model.SCHEMA_VERSION,
            )
            self.read_only_version = stored.get("version")
            doc = model.migrated_document(manifest.item_ids(self.manifest))
            doc["steps"]["language"]["source"] = None
            holder.note_stored(doc)
            self.doc = doc
            self._resolved.set()
            return
        doc = copy.deepcopy(stored)
        changed = model.reconcile_ready_items(doc, manifest.item_ids(self.manifest))
        # Not a change to save by itself: it comes out the same at every start
        # until the next change saves it.
        holder.note_stored(doc)
        op = doc.get("op")
        if op is not None:
            handler = self.boot_op_handlers.get(op.get("kind"))
            if handler is not None:
                handler(doc)
            else:
                # 01 §3: an operation a power cut stopped is failed, not resumed.
                self._mark_interrupted(doc, op)
            changed = True
        self.doc = doc
        self._resolved.set()
        if doc.get("driver") is not None:
            self.holder.loaded()
        if changed:
            self._spawn(self._persist_quietly())

    @staticmethod
    def _mark_interrupted(doc: Dict[str, Any], op: Dict[str, Any]) -> None:
        doc["op"] = None
        step_id = model.OP_STEPS.get(op.get("kind") or "")
        err = {"code": "interrupted", "at_phase": op.get("phase")}
        if step_id == "ready":
            for item in doc["steps"]["ready"]["items"]:
                if item.get("id") == op.get("item"):
                    item["status"] = PENDING
                    item["error"] = err
        elif step_id is not None:
            doc["steps"][step_id]["error"] = err
        doc["rev"] += 1

    async def _migrate(self) -> None:
        """01 §7: a printer updated from firmware with no setup flow must not
        be sent into setup. Decide once, before anything is stored, and store
        nothing until the answer is certain: a `new` saved on a guess traps a
        field unit in setup on every later boot."""
        loop = asyncio.get_event_loop()
        first_unsure: Optional[float] = None
        while not self._closed:
            verdict = await self._field_signals()
            if verdict == UNSURE:
                now = loop.time()
                first_unsure = now if first_unsure is None else first_unsure
                if now - first_unsure >= MIGRATION_UNSURE_LIMIT:
                    logging.warning(
                        "muon_setup: the Wi-Fi scan or muon-link still cannot "
                        "say after %.0f s; deciding without them",
                        MIGRATION_UNSURE_LIMIT)
                    verdict = False
            if verdict is True or verdict is False:
                ids = manifest.item_ids(self.manifest)
                if verdict:
                    logging.info(
                        "muon_setup: this printer was in use before setup "
                        "existed; marking setup complete (migrated)")
                    doc = model.migrated_document(ids)
                else:
                    doc = model.new_document(ids)
                holder.note_stored(doc)
                self.doc = doc
                await self._persist()
                self._resolved.set()
                self._notify()
                if verdict:
                    # 02 §4: without the marker, OS-5's H1 keeps a field
                    # unit's hotspot up for good.
                    self._internal["marker_by"] = "migrated"
                    self._start_marker_sync()
                return
            logging.info(
                "muon_setup: cannot tell yet whether this printer is new; "
                "retrying in %.0f s", MIGRATION_RETRY)
            await asyncio.sleep(MIGRATION_RETRY)

    async def _field_signals(self) -> Any:
        """True if any sign of earlier use is found, False if every source
        answered and none did. None while Aux is not answering, and UNSURE
        while the Wi-Fi scan or muon-link cannot say yet."""
        fluidd = await self.database.get_item("fluidd", None, {})
        if isinstance(fluidd, dict) and fluidd.get("uiSettings"):
            return True
        verdict: Any = False
        for probe in (self._marker_present, self._wifi_saved, self._linked):
            try:
                found = await probe()
            except AuxUnavailable as exc:
                logging.info("muon_setup: migration check: %s", exc)
                verdict = None
                continue
            if found is True:
                return True
            if found == UNSURE and verdict is False:
                verdict = UNSURE
        return verdict

    async def _marker_present(self) -> bool:
        # OS-7's marker (MuonOS#313): GET /setup/complete -> {complete, ...}.
        try:
            marker = await self.aux("GET", MARKER_PATH)
        except AuxMissing:
            return False
        return isinstance(marker, dict) and marker.get("complete") is True

    async def _wifi_saved(self) -> Any:
        """A saved Wi-Fi profile other than the hotspot's and the dev image's.

        MuonOS#210's GET /wifi/saved answers exactly. Images without it are
        asked about the networks in range (01 §7): the connection in use, then
        GET /wifi/show?ssid= for each scanned SSID. An empty scan, or no radio
        yet, is UNSURE, never "none": NetworkManager may simply not be up.
        """
        try:
            saved = await self.aux("GET", "/wifi/saved")
        except AuxMissing:
            saved = None
        if isinstance(saved, list):
            return any(
                isinstance(p, dict) and p.get("name") not in IGNORED_WIFI_PROFILES
                for p in saved
            )
        try:
            current = await self.aux("GET", "/wifi/current")
        except (AuxMissing, AuxRefused):
            current = None
        if isinstance(current, dict):
            ssid = current.get("ssid")
            if ssid and ssid not in IGNORED_WIFI_PROFILES:
                return True
        try:
            scan = await self.aux("GET", "/wifi/scan")
        except (AuxMissing, AuxRefused):
            return UNSURE
        ssids: List[str] = []
        for net in scan if isinstance(scan, list) else []:
            ssid = net.get("ssid") if isinstance(net, dict) else None
            if (isinstance(ssid, str) and ssid and ssid not in ssids
                    and ssid not in IGNORED_WIFI_PROFILES):
                ssids.append(ssid)
        if not ssids:
            return UNSURE
        for ssid in ssids[:WIFI_SHOW_LIMIT]:
            try:
                await self.aux("GET", "/wifi/show?" + urlencode({"ssid": ssid}))
            except (AuxMissing, AuxRefused):
                continue
            return True
        return False

    async def _linked(self) -> Any:
        # muon-link's GET /link answers {"phase": "linked", ...} once an
        # account is linked (LinkPhase), through the muon_link component
        # (Moonraker#20) when it is configured. A 503 is muon-link not
        # answering yet: UNSURE, not "never linked".
        link = self.server.lookup_component("muon_link", None)
        if link is None or not hasattr(link, "call"):
            return False
        try:
            status = await link.call("GET", "/link")
        except ServerError as exc:
            if exc.status_code >= 500:
                return UNSURE
            logging.info("muon_setup: migration check: link status: %s", exc)
            return False
        except Exception as exc:
            logging.info("muon_setup: migration check: link status: %s", exc)
            return UNSURE
        return isinstance(status, dict) and status.get("phase") == "linked"

    async def close(self) -> None:
        self._closed = True
        if muon_floor._setup_complete_source == self.complete_for_floor:
            muon_floor.set_setup_complete_source(None)
        if muon_floor._first_press_source == self.pressed_for_floor:
            muon_floor.set_first_press_source(None)
        if muon_floor._print_start_sink == self._note_print_start:
            muon_floor.set_print_start_sink(None)
        self.holder.close()
        if self._nearby_timer is not None:
            self._nearby_timer.cancel()
        tasks = list(self._tasks)
        if self._op_task is not None:
            tasks.append(self._op_task)
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    def _spawn(self, coro: Awaitable[Any]) -> asyncio.Task:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def drain(self) -> None:
        """Wait for the background work already started, except the poller.
        For tests."""
        while True:
            pending = [
                t for t in self._tasks if not t.done() and t is not self._poll_task
            ]
            if self._op_task is not None and not self._op_task.done():
                pending.append(self._op_task)
            if not pending:
                return
            await asyncio.gather(*pending, return_exceptions=True)

    # ------------------------------------------------------------------
    # Aux, through aux_api_proxy's helpers (02 §1)
    # ------------------------------------------------------------------

    async def aux(self, method: str, path: str, body: Any = None,
                  timeout: Optional[float] = None) -> Any:
        """Call the Aux API, sorting failures into unavailable / missing /
        refused. aux_api_proxy adds the token and turns an HTTP error into a
        ServerError that keeps the status code and Aux's `detail.code`."""
        proxy = self.server.lookup_component("aux_api_proxy", None)
        if proxy is None:
            raise AuxUnavailable("aux_api_proxy is not loaded")
        try:
            if method == "GET":
                # KAN-12816: the saved-profile reads say they are set-up's own.
                if (path.split("?", 1)[0] in ("/wifi/saved", "/wifi/show")
                        and hasattr(proxy, "get_for_setup")):
                    return await proxy.get_for_setup(path)
                return await proxy.get(path)
            if method == "DELETE":
                if not hasattr(proxy, "delete"):
                    raise AuxMissing(path)
                return await proxy.delete(path)
            if timeout is not None:
                return await proxy.post(path, body, timeout=timeout)
            return await proxy.post(path, body)
        except ServerError as exc:
            status = exc.status_code
            if status in (404, 405):
                raise AuxMissing(path) from exc
            if status >= 500 or status in (401, 403):
                detail = getattr(exc, "aux_detail", None)
                raise AuxUnavailable(
                    f"{method} {path}: {exc}",
                    getattr(exc, "aux_code", None),
                    detail if isinstance(detail, dict) else None) from exc
            raise AuxRefused(
                status, str(exc), getattr(exc, "aux_code", None)) from exc

    # ------------------------------------------------------------------
    # The document as clients see it
    # ------------------------------------------------------------------

    def public_state(self) -> Dict[str, Any]:
        doc = self.doc
        if doc is None:
            # Still deciding whether this printer is new (see _migrate). Say
            # "complete": a printer in the field that briefly reads "new"
            # would be sent into setup by the panel's boot-time guard, which
            # is exactly what 01 §7 forbids, while a new printer that briefly
            # reads "complete" is corrected by the next change notification.
            doc = model.new_document(manifest.item_ids(self.manifest))
            doc["state"] = "complete"
            doc["cursor"] = FINISH
        public = copy.deepcopy(doc)
        public["driver"] = self.holder.driver_public(doc)
        public.update(self.holder.public(doc))
        public["nearby"] = (
            None if public["state"] == "complete" else self._nearby_public())
        public["nearby_reason"] = self._nearby_reason()
        live = self._live
        if live["printer"] is not None:
            public["printer"] = copy.deepcopy(live["printer"])
            # 02 §6: `value` is the effective name, so until the owner keeps
            # or renames it, it follows the identity; `derived` always does.
            name_step = public["steps"]["name"]
            if name_step["status"] == PENDING or not name_step.get("value"):
                name_step["value"] = live["printer"]["name"]
            if live.get("derived_name"):
                name_step["derived"] = live["derived_name"]
        # KAN-12581: the stored address is the one the join got; say the one
        # the printer has now.
        network_step = public["steps"]["network"]
        moved = network.moved_address(self, network_step)
        if moved is not None:
            network_step["addresses"] = [moved]
        public["hotspot"] = dict(live["hotspot"])
        clock = dict(live["clock"])
        clock["tz_source"] = self._internal.get("tz_source")
        public["clock"] = clock
        public["region"] = copy.deepcopy(live["region"])
        public["capabilities"] = dict(live["capabilities"])
        seal = self.psk_sealer.public()
        if seal is not None:
            public["capabilities"]["psk_seal"] = seal
            public["capabilities"]["compare_required"] = compare.VERSION
        # Key order as in 02 §6, for anyone reading a dump.
        order = ("version", "rev", "state", "cursor", "driver", "nearby",
                 "nearby_reason",
                 "ask_first", "ask", "turned_away", "show", "can_turn_away",
                 "needs_press", "live", "op",
                 "printer", "hotspot", "clock", "region", "capabilities",
                 "card_dismissed", "steps")
        return {k: public[k] for k in order if k in public}

    def _notify(self) -> None:
        self.server.send_event("muon_setup:muon_setup_changed", self.public_state())

    def notify_live(self) -> None:
        """Only `live` changed: for the printer's own screen."""
        self.server.send_event(
            "muon_setup:muon_setup_changed", caller.LiveState(self.public_state()))

    def count_plaintext_psk(self) -> None:
        """KAN-12608: a plaintext Wi-Fi password was taken while sealing was
        on offer. A count only; never the value."""
        self.psk_plaintext_accepted += 1
        logging.info("muon_setup: psk_plaintext_accepted=%d",
                     self.psk_plaintext_accepted)

    def rotate_seal(self) -> None:
        """A new seal key, announced to whoever uses it."""
        self.new_seal_key()
        self._notify()

    def new_seal_key(self) -> None:
        self.psk_sealer.rotate()
        self.holder.left()  # What was compared was the old key.

    def record_sealed(self, enc: bytes) -> None:
        """Remember an accepted sealed secret; a full replay set rotates the
        key, and the new one is announced."""
        before = self.psk_sealer.rotations
        self.psk_sealer.record(enc)
        if self.psk_sealer.rotations != before:
            self.holder.left()
            self._notify()

    async def _persist(self) -> None:
        assert self.doc is not None
        stored = model.storable(self.doc)
        if self._live["printer"] is not None:
            stored["printer"] = copy.deepcopy(self._live["printer"])
        await self.database.insert_item(NAMESPACE, STATE_KEY, stored)

    async def _persist_internal(self) -> None:
        async with self._internal_lock:
            await self.database.insert_item(
                NAMESPACE, INTERNAL_KEY, dict(self._internal))

    async def _persist_quietly(self) -> None:
        async with self._lock:
            try:
                await self._persist()
            except Exception:
                logging.exception("muon_setup: could not save the state")
        self._notify()

    async def _commit(self) -> None:
        """Bump `rev`, save, then announce. Save before announcing (02 §4):
        a client must never see a state that a power cut could take back."""
        assert self.doc is not None
        self.doc["rev"] += 1
        await self._persist()
        self._notify()

    # ------------------------------------------------------------------
    # The write pipeline (02 §5)
    # ------------------------------------------------------------------

    def envelope(
        self, err: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        return {"ok": err is None, "error": err, "state": self.public_state()}

    def allowed_hosts(self) -> Set[str]:
        return caller.printer_hosts(self.server)

    def is_complete(self) -> bool:
        """Whether setup counts as complete for a caller's rights. True until
        the migration check has decided, and for a read-only newer state, so
        a `bluetooth` caller gets the narrower rights while nobody knows."""
        return (
            self.doc is None or self.read_only_version is not None
            or self.doc["state"] == "complete"
        )

    def complete_for_floor(self) -> bool:
        """For muon_floor.check_bluetooth: complete once the state says so,
        a newer build's read-only state included. Unlike is_complete, "not
        known yet" is NOT complete: there the narrower side is the other one,
        a Bluetooth phone held to the setup routes."""
        return self.doc is not None and self.doc["state"] == "complete"

    def pressed_for_floor(self) -> bool:
        """For muon_floor.check_first_press: whether somebody has pressed at
        the printer since it was new. Not known yet is not pressed."""
        return self.doc is not None and holder.pressed(self.doc)

    def classify(self, webreq: WebRequest) -> str:
        """The caller's kind (02 §3). A `bluetooth` caller's code is also
        noted here, so every muon_setup request counts: the state read, the
        options, the driver claim and every write, over HTTP or the
        websocket."""
        kind = caller.caller_kind(webreq)
        if kind == caller.BLUETOOTH:
            self._note_nearby(self.device(webreq, kind))
        return kind

    def authorise(self, webreq: WebRequest, allowed: FrozenSet[str]) -> str:
        """Classify and authorise a read or a write. Returns the kind."""
        kind = self.classify(webreq)
        caller.require(kind, allowed, self.is_complete())
        return kind

    def begin(
        self, webreq: WebRequest, allowed: FrozenSet[str] = caller.WRITE
    ) -> str:
        """Classify, authorise and hygiene-check a write. Returns the kind."""
        kind = self.authorise(webreq, allowed)
        # KAN-436: a `bluetooth` caller cannot choose its Host (see
        # caller.check_hygiene); every other class keeps the Host rule.
        caller.check_hygiene(webreq, self.allowed_hosts(),
                             host_exempt=kind == caller.BLUETOOTH)
        return kind

    async def wait_resolved(self, timeout: Optional[float] = None) -> bool:
        if self._resolved.is_set():
            return True
        try:
            await asyncio.wait_for(self._resolved.wait(), timeout)
        except asyncio.TimeoutError:
            return False
        return True

    @staticmethod
    def parse_rev(args: Dict[str, Any]) -> int:
        rev = args.get("rev")
        if isinstance(rev, bool) or not isinstance(rev, int):
            raise ServerError("muon_setup: 'rev' must be an integer", 400)
        return rev

    async def write(
        self,
        webreq: WebRequest,
        handler: Handler,
        *,
        allowed: FrozenSet[str] = caller.WRITE,
        needs_rev: bool = True,
        after_complete: bool = False,
        busy_exempt: bool = False,
        protection_exempt: bool = False,
    ) -> Dict[str, Any]:
        """Run one state change under 02 §5's rules.

        The order of refusals: who you are (403), what you sent (415/403/400),
        then the domain -- read-only, not yet resolved, protected (403, SEC-8
        Level 1 once setup is complete), complete, another device's setup
        (`held`, see holder.py), `busy`, `stale_rev` -- and only then the
        step's own handler. A handler returns None for success or a
        model.error() dict; on an error, any change it made is thrown away.
        `protection_exempt` is for the one write here that Level 1 leaves
        open, dismissing the card.
        """
        kind = self.begin(webreq, allowed)
        args = webreq.get_args()
        device = self.device(webreq, kind)
        rev = self.parse_rev(args) if needs_rev else None
        if self.read_only_version is not None:
            raise ServerError(
                "muon_setup: the stored setup state is from a newer version "
                f"({self.read_only_version!r}) and is read-only", 409)
        if not await self.wait_resolved(STARTUP_WAIT) or self.doc is None:
            return self.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        started_op: Optional[Tuple[str, OpRunner]] = None
        async with self._reset_lock, self._lock:
            doc = self.doc
            # A `bluetooth` caller's rights depend on `state`, which may have
            # become `complete` while this write waited for the lock.
            caller.require(kind, allowed, self.is_complete())
            if not protection_exempt:
                caller.refuse_if_protected(kind, doc["state"])
            if doc["state"] == "complete" and not after_complete:
                return self.envelope(model.error(
                    "invalid_step", "setup is complete"))
            refusal = self.holder.refusal(device)
            if refusal is not None:
                return self.envelope(refusal)
            if doc["op"] is not None and not busy_exempt:
                return self.envelope(model.error(
                    "busy", f"{doc['op']['kind']} is running",
                    op=doc["op"]["kind"]))
            if needs_rev and rev != doc["rev"]:
                return self.envelope(model.error(
                    "stale_rev", f"rev {rev} is stale; current is {doc['rev']}",
                    current_rev=doc["rev"]))
            before = copy.deepcopy(doc)
            ctx = WriteContext(self, kind, args, time.time(), device)
            self._pending_op = None
            try:
                err = await handler(ctx)
            except BaseException:
                self.doc = before
                self._pending_op = None
                raise
            if err is not None:
                self.doc = before
                self._pending_op = None
                return self.envelope(err)
            if self.doc != before or ctx.changed:
                self.holder.took(device, ctx.now)
                if kind == caller.PANEL:
                    holder.access(self.doc)["pressed"] = True
                if self.doc["state"] == "new":
                    self.doc["state"] = "in_progress"
                try:
                    await self._commit()
                except BaseException:
                    self.doc = before
                    self._pending_op = None
                    raise
            for hook in ctx.after_commit:
                try:
                    hook()
                except Exception:
                    # Committed already: a bookkeeping hook must not turn
                    # the answer into a 500 or drop the op started above.
                    logging.exception("muon_setup: after-commit hook failed")
            started_op, self._pending_op = self._pending_op, None
        if started_op is not None:
            self._op_task = asyncio.ensure_future(self._run_op(*started_op))
        return self.envelope()

    def device(self, webreq: WebRequest, kind: str) -> holder.Device:
        """The device behind a request, for holder.py."""
        args = webreq.get_args()
        client_id = args.get("client_id")
        if not (isinstance(client_id, str) and _CLIENT_ID_RE.match(client_id)):
            client_id = None
        code = caller.ble_code(webreq) if kind == caller.BLUETOOTH else None
        origin, proven = self.origin_of(
            kind, webreq.get_ip_address(), webreq.get_current_user())
        return holder.Device(kind, args, client_id, origin, proven, code)

    @staticmethod
    def origin_of(kind: str, ip: Any, user: Any) -> Tuple[Optional[str], bool]:
        """The connection a request came on, as a digest, and whether it is
        proven to be one device: muon-link names each one by its own key. On
        a network it is the address."""
        name = str(getattr(user, "username", "") or "")
        if kind in (caller.BLUETOOTH, caller.REMOTE):
            if not name.startswith(caller.GATEWAY_USER_PREFIX):
                return None, False
            return origin_digest(name), True
        if kind in caller.PANEL_ONLY:
            return origin_digest("printer"), True
        return (None if ip is None else origin_digest(str(ip))), False

    def _filter_changed(self, data: Any, connection: Any) -> Any:
        kind = caller.connection_kind(connection)
        origin, proven = self.origin_of(
            kind, getattr(connection, "ip_addr", None),
            getattr(connection, "user_info", None))
        device = holder.Device(kind, {}, None, origin, proven)
        return caller.filter_changed_notification(
            data, connection, lambda state: self.holder.view(state, device))

    def holds_setup(self, username: str) -> bool:
        """For muon_gateway: whether the device muon-link names like this is
        the one that sets the printer up."""
        return self.holder.is_setup_holder(origin_digest(username))

    def other_device_error(
        self, webreq: WebRequest, link: bool = False
    ) -> Optional[Dict[str, Any]]:
        """Why this caller may not change setup because of another device, or
        None. For the writes that do not go through write()."""
        if self.doc is None or self.read_only_version is not None:
            return None
        kind = caller.caller_kind(webreq)
        return self.holder.refusal(self.device(webreq, kind), link)

    def sees_link_code(self, webreq: WebRequest) -> bool:
        """For muon_link: the printer's own screen, and requests that carry
        the holder's token."""
        kind = caller.caller_kind(webreq)
        return kind in caller.PANEL_ONLY or self.holder.holds_token(
            self.device(webreq, kind))

    def advance(self) -> None:
        """Move the cursor on, hiding steps that are not wanted when they come
        up (01 §2: `update` with no internet, no update or no clock). A `ready`
        step with nothing to offer is done as the cursor reaches it."""
        doc = self.doc
        assert doc is not None
        while True:
            model.advance(doc)
            current = doc["cursor"]
            if current == FINISH:
                return
            if current == "ready" and ready.nothing_offered(doc):
                doc["steps"][current]["status"] = DONE
                continue
            hide = self.hide_when_current.get(current)
            if hide is None or not hide(doc):
                return
            doc["steps"][current]["status"] = HIDDEN

    def _hide_update(self, doc: Dict[str, Any]) -> bool:
        network = doc["steps"]["network"]
        update = doc["steps"]["update"]
        return not (
            network.get("internet") is True
            and bool(update.get("available"))
            and self._live["clock"].get("synced") is True
        )

    # ------------------------------------------------------------------
    # Operations (01 §3 `op`)
    # ------------------------------------------------------------------

    def start_op(self, kind: str, runner: OpRunner, **fields: Any) -> str:
        """Start a long-running operation from inside a write handler.

        The state shows `op` in the same change as the write, so the HTTP
        answer comes back at once with the operation visible; the runner
        starts once that change is saved. Everything it reports goes through
        its OpHandle.
        """
        doc = self.doc
        assert doc is not None
        # Random, not counted: a counter restarts at every boot and after a
        # reset, and an old OpHandle must never match a new operation.
        op_id = f"op_{secrets.token_hex(4)}"
        doc["op"] = {
            "kind": kind, "id": op_id, "started": time.time(),
            "phase": fields.pop("phase", None), "progress": None, **fields,
        }
        self._pending_op = (op_id, runner)
        return op_id

    async def _run_op(self, op_id: str, runner: OpRunner) -> None:
        handle = OpHandle(self, op_id)
        try:
            await runner(handle)
        except asyncio.CancelledError:
            pass
        except Exception:
            logging.exception("muon_setup: operation %s failed", op_id)
        finally:
            # Whatever the runner did or did not do, an operation that has
            # stopped must not leave the state `busy` -- unless Moonraker is
            # shutting down. Then the operation stays stored: the next boot
            # marks it `interrupted` (01 §3), or, for an update, judges the
            # reboot it was waiting for (02 §5.8).
            async with self._lock:
                if handle.current() and not self._closed:
                    assert self.doc is not None
                    self.doc["op"] = None
                    try:
                        await self._commit()
                    except Exception:
                        logging.exception("muon_setup: could not save the state")

    async def cancel_op(self, kinds: Tuple[str, ...]) -> bool:
        """Stop the running operation if it is one of `kinds`."""
        doc = self.doc
        if doc is None or doc["op"] is None or doc["op"].get("kind") not in kinds:
            return False
        task = self._op_task
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(task), 15.)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass
        async with self._lock:
            if self.doc is not None and self.doc["op"] is not None and (
                self.doc["op"].get("kind") in kinds
            ):
                self.doc["op"] = None
                await self._commit()
        return True

    # ------------------------------------------------------------------
    # Endpoints
    # ------------------------------------------------------------------

    async def _handle_get(self, webreq: WebRequest) -> Dict[str, Any]:
        self.authorise(webreq, caller.READ_STATE)
        await self.wait_resolved(STARTUP_WAIT)
        return self.public_state()

    async def _handle_options(self, webreq: WebRequest) -> Dict[str, Any]:
        self.authorise(webreq, caller.READ)
        options: Dict[str, Any] = {
            "languages": [
                {"code": code, "endonym": ENDONYMS.get(code, code)}
                for code in self.languages
            ],
            # Aux GET /region/options, verbatim (02 §5.2).
            "region": await self._options_region(),
            "ready_manifest": copy.deepcopy(self.manifest),
        }
        country = webreq.get_args().get("country")
        if isinstance(country, str) and country:
            options["timezones"] = clock.zones_for_country(country)
        return options

    async def _options_region(self) -> Optional[Dict[str, Any]]:
        try:
            options = await self.aux("GET", "/region/options")
        except (AuxUnavailable, AuxMissing, AuxRefused) as exc:
            logging.debug("muon_setup: no region data: %s", exc)
            return None
        if not isinstance(options, dict):
            return None
        return copy.deepcopy(options)

    async def _handle_driver(self, webreq: WebRequest) -> Dict[str, Any]:
        """Claim or renew the driver (02 §5.11). Never changes `rev`, and is
        not refused while an operation runs: the phone renews every 10 s,
        including through a 45 s join."""
        kind = self.begin(webreq)
        args = webreq.get_args()
        surface = args.get("kind")
        client_id = args.get("client_id")
        if surface not in DRIVER_KINDS:
            raise ServerError(
                "muon_setup: 'kind' must be one of " + ", ".join(DRIVER_KINDS),
                400)
        if (surface == "panel") != (kind in caller.PANEL_ONLY) or (
            surface == "bluetooth" and kind != caller.BLUETOOTH
        ):
            raise ServerError(
                f"muon_setup: a {kind} caller cannot drive as {surface}", 403)
        if kind == caller.BLUETOOTH:
            # ADR 0032 D4 rule 4: the transport decides, not the body. The
            # panel says "a phone over Bluetooth" only for one that is.
            surface = "bluetooth"
        if not (isinstance(client_id, str) and _CLIENT_ID_RE.match(client_id)):
            raise ServerError("muon_setup: 'client_id' is not a valid id", 400)
        if self.read_only_version is not None or not await self.wait_resolved(
            STARTUP_WAIT
        ) or self.doc is None:
            return self.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        async with self._lock:
            caller.require(kind, caller.WRITE, self.is_complete())
            result = self.holder.claim(
                self.device(webreq, kind), surface, time.time())
            if kind == caller.PANEL and not holder.pressed(self.doc):
                holder.access(self.doc)["pressed"] = True
                result = result._replace(changed=True)
            if result.changed:
                await self._persist()
                self._notify()
        if result.started:
            self._spawn(lights.pulse(self, self.holder.show_seconds))
        answer = self.envelope(result.error)
        if result.token is not None:
            answer["driver_token"] = result.token
        return answer

    async def _setup_write(
        self, webreq: WebRequest, allowed: FrozenSet[str],
        change: Callable[[], Optional[Dict[str, Any]]],
    ) -> Dict[str, Any]:
        """A change to who sets up. No `rev`, and not refused while an
        operation runs, like the claim itself."""
        kind = self.begin(webreq, allowed)
        if self.read_only_version is not None or not await self.wait_resolved(
            STARTUP_WAIT
        ) or self.doc is None:
            return self.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        async with self._lock:
            caller.require(kind, allowed, self.is_complete())
            before = copy.deepcopy(self.doc)
            if self.doc["state"] == "complete":
                return self.envelope(model.error(
                    "invalid_step", "setup is complete"))
            error = change()
            if error is None:
                if self.doc != before:
                    await self._persist()
                self._notify()
        return self.envelope(error)

    async def _handle_release(self, webreq: WebRequest) -> Dict[str, Any]:
        """The holder lets go. The steps stay as they are."""
        device = self.device(webreq, caller.caller_kind(webreq))
        return await self._setup_write(
            webreq, caller.WRITE, lambda: self.holder.release(device))

    async def _handle_answer(self, webreq: WebRequest) -> Dict[str, Any]:
        """The person at the printer answers `ask`, or lets a turned-away
        device in after all."""
        args = webreq.get_args()
        allow = args.get("allow")

        def change() -> Optional[Dict[str, Any]]:
            if not isinstance(allow, bool):
                raise ServerError("muon_setup: 'allow' must be true or false", 400)
            return self.holder.answer(args.get("id"), allow, time.time())
        return await self._setup_write(webreq, caller.PANEL_ONLY, change)

    async def _handle_live(self, webreq: WebRequest) -> Dict[str, Any]:
        """What the holder's page shows right now, for the printer's screen.
        Comes several times a second, so it waits for nothing, changes no
        `rev`, saves nothing, and answers without the state."""
        kind = self.begin(webreq)
        value = holder.clean_live(webreq.get_args().get("live"))
        if self.doc is None or self.read_only_version is not None:
            return self.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        if self.doc["state"] == "complete":
            return self.envelope(model.error(
                "invalid_step", "setup is complete"))
        error = self.holder.show_live(self.device(webreq, kind), value)
        if error is not None:
            return self.envelope(error)
        return {"ok": True, "error": None}

    async def _handle_show(self, webreq: WebRequest) -> Dict[str, Any]:
        """Show me which one: the lights, and the name on the screen."""
        answer = await self._setup_write(
            webreq, caller.WRITE, self.holder.show)
        if answer["ok"]:
            self._spawn(lights.pulse(self, self.holder.show_seconds))
        return answer

    async def _handle_turn_away(self, webreq: WebRequest) -> Dict[str, Any]:
        """The person at the printer says "not me": the device that set the
        printer up is out at once, what it added is taken back, and setup
        starts again after the language. A running update or check goes on."""
        self.begin(webreq, caller.PANEL_ONLY)
        if self.read_only_version is not None or not await self.wait_resolved(
            STARTUP_WAIT
        ) or self.doc is None:
            return self.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        async with self._reset_lock:
            async with self._lock:
                if not self.holder.can_turn_away(self.doc):
                    return self.envelope(model.error(
                        "invalid_step", "nobody to turn away"))
                was_complete = self.doc["state"] == "complete"
                self.doc["state"] = "in_progress"
                self.holder.turn_away()
                # The next device gets a key of its own.
                self.new_seal_key()
                await self._commit()
            try:
                await self._stop_join()
            except Exception:
                # The device is out already; the steps still start again.
                logging.exception("muon_setup: the join was not stopped")
            async with self._lock:
                doc = self.doc
                record = holder.access(doc)
                network.forget_later(self, record["wifi"])
                rename = "name_was" in record
                name_was = record.get("name_was")
                holder.restart_steps(doc, manifest.item_ids(self.manifest))
                ready.settle(self, doc)
                self.advance()
                if was_complete:
                    self._internal["marker_written"] = False
                    self._internal["marker_clear_pending"] = True
                await self._persist_internal()
                if rename:
                    await name.restore(self, name_was)
                await self._commit()
            self._spawn(network.forget_added(self))
            self._spawn(remote.stop_pending(self))
        if was_complete and await self._marker_once() == "retry":
            self._start_marker_sync()
        logging.info("muon_setup: the last device was turned away")
        return self.envelope()

    async def _stop_join(self) -> None:
        """Stop a running region change or join; a profile that the join
        added goes too (02 §5.6a)."""
        ssid, forget = network.cancel_cleanup_info(self)
        if ssid is not None and forget and network.cleanup_possible(self, ssid):
            await network.remember_cleanup(self, ssid)
        await self.cancel_op(("region_apply", "join"))
        await network.cancel_cleanup(self, ssid, forget)

    async def _handle_press(self, webreq: WebRequest) -> Dict[str, Any]:
        """Somebody pressed the knob, for a screen that waits for just that
        (`needs_press`)."""
        self.begin(webreq, caller.PANEL_ONLY)
        if not await self.wait_resolved(STARTUP_WAIT) or self.doc is None:
            return self.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        await self.note_press()
        return self.envelope()

    def _note_print_start(self, here: bool) -> None:
        self._start_asked_here = here

    async def _on_print_started(self, *args: Any) -> None:
        """A print that somebody at the printer started: what was set up is in
        use now, so the last device stays (can_turn_away)."""
        here, self._start_asked_here = self._start_asked_here, False
        if here:
            await self.note_press(settle=True)

    async def note_press(self, settle: bool = False) -> None:
        async with self._lock:
            if self.doc is None or self.read_only_version is not None:
                return
            changed = settle and holder.settle(self.doc)
            if not holder.pressed(self.doc):
                holder.access(self.doc)["pressed"] = changed = True
            if changed:
                await self._persist()
                self._notify()

    # ------------------------------------------------------------------
    # `nearby`: a phone connecting over Bluetooth (ADR 0032 D7 "State")
    # ------------------------------------------------------------------

    def _nearby_shown(self) -> Optional[Dict[str, Any]]:
        """The code to show: the device's that is asked about, else the
        holder's. While neither is there, the first one that was heard, for
        as long as it is heard: never whoever spoke last."""
        if self.doc is None:
            return None
        if self.compare_required:
            # The holder's, once it has compared (compare.py), or none.
            decided, _ = self.holder.shown_origin(self.doc)
            shown = self.comparing.shown
            if not decided or self.holder.asking or shown is None:
                return None
            return shown if shown["code"] else None
        return self._nearby_heard()

    def _nearby_heard(self) -> Optional[Dict[str, Any]]:
        """The Bluetooth connection the screen is about."""
        assert self.doc is not None
        decided, origin = self.holder.shown_origin(self.doc)
        if not decided:
            origin = self._first_nearby
        record = self._nearby.get(origin) if origin is not None else None
        if record is None or self._nearby_age(record) >= NEARBY_TTL:
            return None
        return record

    @property
    def compare_required(self) -> bool:
        """This printer shows only the characters of a comparison, on every
        way and from its first state on (`capabilities.compare_required`)."""
        return self.psk_sealer.public() is not None

    def _nearby_reason(self) -> Optional[str]:
        """Why there are no characters: `update_app`, the app of the phone
        the screen is about does not know the comparison. While nobody is in
        charge or asks, any phone that waits for them counts."""
        if self.doc is None or self.is_complete() or not self.compare_required:
            return None
        decided, _ = self.holder.shown_origin(self.doc)
        if decided:
            record = self._nearby_heard()
            old = record is not None and not record["current"]
        else:
            now = self.nearby_clock()
            old = any(
                not record["current"]
                and self._nearby_age(record) < NEARBY_TTL
                and now - record["since"] >= NEARBY_UNCLAIMED
                for record in self._nearby.values())
        return "update_app" if old else None

    def _nearby_age(self, record: Dict[str, Any]) -> float:
        return self.nearby_clock() - record["seen"]

    def _nearby_public(self) -> Optional[Dict[str, Any]]:
        record = self._nearby_shown()
        return None if record is None else {"code": record["code"]}

    def _note_nearby(self, device: holder.Device) -> None:
        """A `bluetooth` request came with its connection's code. Announce it
        if `nearby` changes; a repeat of the same code only moves the 20 s
        on, and is not announced (like a driver renewal)."""
        if self.is_complete() or device.code is None or device.origin is None:
            return
        before = self._nearby_public(), self._nearby_reason()
        self._nearby = {
            origin: record for origin, record in self._nearby.items()
            if self._nearby_age(record) < NEARBY_TTL}
        if self._first_nearby not in self._nearby:
            self._first_nearby = device.origin
        now = self.nearby_clock()
        known = self._nearby.get(device.origin) or {"since": now, "current": False}
        self._nearby[device.origin] = {
            "code": device.code, "seen": now, "since": known["since"],
            "current": known["current"] or device.current}
        self._arm_nearby_timer()
        if (self._nearby_public(), self._nearby_reason()) != before:
            self._notify()

    def _arm_nearby_timer(self) -> None:
        """For the next change that no request announces: a phone that has
        gone, or one that has waited."""
        if self._nearby_timer is not None:
            self._nearby_timer.cancel()
        now = self.nearby_clock()
        delay = min(
            min((left for left in (
                NEARBY_TTL - self._nearby_age(record),
                NEARBY_UNCLAIMED - (now - record["since"])) if left > 0),
                default=NEARBY_TTL)
            for record in self._nearby.values())
        loop = asyncio.get_event_loop()
        self._nearby_timer = loop.call_later(delay, self._on_nearby_timer)

    def _on_nearby_timer(self) -> None:
        """Forget the codes not heard for NEARBY_TTL, and say so: nothing else
        would tell the panel that a phone has gone, or has waited."""
        self._nearby_timer = None
        if not self._nearby or self._closed:
            return
        ages = {origin: self._nearby_age(record)
                for origin, record in self._nearby.items()}
        gone = [origin for origin, age in ages.items() if age >= NEARBY_TTL]
        for origin in gone:
            del self._nearby[origin]
        if self._nearby:
            self._arm_nearby_timer()
        if (gone or self._nearby_reason()) and not self.is_complete():
            self._notify()

    def _clear_nearby(self) -> None:
        self._nearby = {}
        self._first_nearby = None
        if self._nearby_timer is not None:
            self._nearby_timer.cancel()
            self._nearby_timer = None

    async def _handle_goto(self, webreq: WebRequest) -> Dict[str, Any]:
        async def handler(ctx: WriteContext) -> Optional[Dict[str, Any]]:
            step = ctx.args.get("step")
            doc = ctx.doc
            if step == FINISH:
                if model.first_pending(doc) is not None:
                    return model.error("invalid_step", "steps are still pending")
                doc["cursor"] = FINISH
                return None
            if step not in model.STEP_ORDER or not model.reachable(doc, step):
                return model.error(
                    "invalid_step", f"cannot go to {step!r} from here", step=step)
            doc["cursor"] = step
            return None
        return await self.write(webreq, handler)

    async def _handle_skip(self, webreq: WebRequest) -> Dict[str, Any]:
        async def handler(ctx: WriteContext) -> Optional[Dict[str, Any]]:
            step = ctx.args.get("step")
            doc = ctx.doc
            complete = doc["state"] == "complete"
            if step in ("language", "name"):
                return model.error(
                    "not_skippable", f"{step} cannot be skipped", step=step)
            if step not in model.SKIPPABLE:
                return model.error("invalid_step", f"unknown step {step!r}")
            if complete:
                # 02 §5: after `complete` the only skip is `ready`'s, from
                # the "Finish setup" card, and it never undoes a done step.
                # Anything else would put a finished step back on the card.
                if step != "ready" or doc["steps"][step]["status"] == DONE:
                    return model.error(
                        "invalid_step", f"{step} cannot be skipped now")
            elif not model.reachable(doc, step):
                return model.error(
                    "invalid_step", f"cannot skip {step!r} from here", step=step)
            doc["steps"][step]["status"] = SKIPPED
            # 01 §6: a new skip brings a dismissed card back.
            doc["card_dismissed"] = False
            if not complete:
                self.advance()
            return None
        return await self.write(webreq, handler, after_complete=True)

    def effective_name(self) -> Optional[str]:
        """The name "Keep" keeps: the identity's current name (the owner's
        rename if there is one), else the derived name, else the last one
        stored. Never None while any of them is known."""
        printer = self._live.get("printer") or {}
        if printer.get("name"):
            return printer["name"]
        if self._live.get("derived_name"):
            return str(self._live["derived_name"]).title()
        stored = (self.doc or {}).get("printer") or {}
        return stored.get("name")

    async def _handle_finish(self, webreq: WebRequest) -> Dict[str, Any]:
        async def handler(ctx: WriteContext) -> Optional[Dict[str, Any]]:
            doc = ctx.doc
            if doc["state"] == "complete":
                return None
            steps = doc["steps"]
            if steps["language"]["status"] != DONE:
                return model.error(
                    "required_steps_pending", "language is not done",
                    steps=["language"])
            for step_id in model.STEP_ORDER:
                step = steps[step_id]
                if step["status"] != PENDING:
                    continue
                # "Keep" is the name step's default answer; it cannot end
                # up skipped (01 §2), and it keeps a real name, not null.
                if step_id == "name":
                    step["status"] = DONE
                    step["value"] = step.get("value") or self.effective_name()
                else:
                    step["status"] = SKIPPED
            doc["state"] = "complete"
            doc["cursor"] = FINISH
            self.holder.finished()
            # KAN-12608: the set-up session's seal key ends with set-up.
            ctx.after_commit.append(self.rotate_seal)
            self._spawn(self._on_complete(webreq))
            return None
        return await self.write(webreq, handler, after_complete=True)

    async def _on_complete(self, webreq: WebRequest) -> None:
        """After the response: marker, complete event, then hotspot auto-off.

        The BLE gateway enrols the setup peer only after a successful finish
        response. Waiting prevents the marker from making Moonraker treat the
        still-unenrolled peer as an ordinary client first. ``write()`` still
        supplies the lock barrier for the committed state.
        """
        async with self._lock:
            pass
        await webreq.wait_for_response_sent()
        if self.doc is None or self.doc["state"] != "complete":
            return
        # ADR 0032 D7: `nearby` is null once setup is complete. The state
        # already says so; this drops the code itself, so a reset does not
        # bring back one from before it.
        self._clear_nearby()
        self._internal["marker_by"] = "muon_setup"
        if await self._marker_once() == "retry":
            self._start_marker_sync()
        if self.doc is None or self.doc["state"] != "complete":
            return
        self.server.send_event("muon_setup:complete", self.public_state())
        await self.schedule_hotspot_off()

    # --------------------------------------------------------------
    # The completion marker follows `state` (02 §4, 03 §7)
    # --------------------------------------------------------------

    def _start_marker_sync(self) -> None:
        """(Re)start the task that makes Aux's marker match `state`."""
        if self._marker_task is not None and not self._marker_task.done():
            self._marker_task.cancel()
        self._marker_task = self._spawn(self._marker_sync())

    async def _marker_sync(self) -> None:
        while not self._closed:
            outcome = await self._marker_once()
            if outcome != "retry":
                return
            await asyncio.sleep(MARKER_RETRY)

    async def _marker_once(self) -> str:
        """One attempt to make the marker match `state`, re-read every time,
        so a retry that outlives a `reset` never writes the marker back.
        Returns "done", "retry" (Aux down) or "stop" (nothing to do, or it
        cannot be done on this image)."""
        doc = self.doc
        if doc is None or self.read_only_version is not None:
            return "stop"
        if doc["state"] == "complete":
            if self._internal.get("marker_written"):
                return "stop"
            method, body = "POST", {
                "by": self._internal.get("marker_by") or "muon_setup"}
        elif self._internal.get("marker_clear_pending"):
            method, body = "DELETE", None
        else:
            return "stop"
        try:
            await self.aux(method, MARKER_PATH, body)
        except AuxMissing:
            logging.warning(
                "muon_setup: this image has no Aux %s %s (OS-7); the setup "
                "marker was not changed", method, MARKER_PATH)
            return "stop"
        except AuxRefused as exc:
            logging.error("muon_setup: Aux refused the setup marker: %s", exc)
            return "stop"
        except AuxUnavailable as exc:
            logging.info(
                "muon_setup: setup marker not changed yet (%s); retrying", exc)
            return "retry"
        # The state may have moved on while Aux answered: record only what
        # still holds, and let the next attempt put the marker right.
        if self.doc is not None and self.doc["state"] == "complete":
            if method == "DELETE":
                return "retry"
            self._internal["marker_written"] = True
        else:
            if method == "POST":
                self._internal["marker_clear_pending"] = True
                return "retry"
            self._internal["marker_clear_pending"] = False
        await self._persist_internal()
        return "done"

    async def schedule_hotspot_off(self) -> None:
        """01 §6 / 03 §1 H3: the hotspot goes off `hotspot_off_delay` after
        finish, or after a join once setup is complete (E5), but only if an
        uplink has an address to fall back on. The deadline is the OS's; it
        comes back through GET /wifi/ap/stations, never stored here."""
        assert self.doc is not None
        network = self.doc["steps"]["network"]
        if network.get("status") != DONE or not network.get("addresses"):
            return
        try:
            answer = await self.aux(
                "POST", "/wifi/ap/auto_off", {"after_s": self.hotspot_off_delay})
        except AuxMissing:
            logging.warning(
                "muon_setup: this image has no Aux POST /wifi/ap/auto_off "
                "(OS-5); the hotspot stays up")
            return
        except (AuxUnavailable, AuxRefused) as exc:
            logging.warning("muon_setup: hotspot auto-off not scheduled: %s", exc)
            return
        if isinstance(answer, dict) and "auto_off_at" in answer:
            self._live["hotspot"]["auto_off_at"] = answer["auto_off_at"]
        await self._refresh_hotspot(check_up=True)
        self._notify()

    async def _handle_card_dismiss(self, webreq: WebRequest) -> Dict[str, Any]:
        async def handler(ctx: WriteContext) -> Optional[Dict[str, Any]]:
            ctx.doc["card_dismissed"] = True
            return None
        # Level 1 leaves this open (02 §3): hiding the card changes nothing
        # about the printer.
        return await self.write(
            webreq, handler, after_complete=True, protection_exempt=True)

    async def _handle_network_cancel(
        self, webreq: WebRequest
    ) -> Dict[str, Any]:
        kind = self.begin(webreq)
        if not await self.wait_resolved(STARTUP_WAIT) or self.doc is None:
            return self.envelope(model.error(
                "aux_unavailable", "setup state is not ready yet"))
        async with self._reset_lock:
            # Not through write(), so the Level 1 check is made here: at Level 1
            # the LAN may not stop a join the panel started.
            caller.refuse_if_protected(kind, self.doc["state"])
            refusal = self.other_device_error(webreq)
            if refusal is not None:
                return self.envelope(refusal)
            await self._stop_join()
            return self.envelope()

    async def _handle_reset(self, webreq: WebRequest) -> Dict[str, Any]:
        """Development and support only (02 §5.11, 07 S11). Floored, and
        panel-only here as well -- not even another component may call it.
        Resets setup state; it is not a factory reset and touches nothing
        else. `rev` keeps increasing, so screens holding the old state take
        the new one."""
        self.begin(webreq, caller.RESET)
        await self.wait_resolved(STARTUP_WAIT)
        async with self._reset_lock:
            ssid, forget = network.cancel_cleanup_info(self)
            connect = self._join_connect
            if ssid is not None and forget and network.cleanup_possible(self, ssid):
                await network.remember_cleanup(self, ssid)
            if self._marker_task is not None and not self._marker_task.done():
                self._marker_task.cancel()
            if self._op_task is not None and not self._op_task.done():
                self._op_task.cancel()
                try:
                    await asyncio.wait_for(asyncio.shield(self._op_task), 15.)
                except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                    pass
            # Finish pending join work before replacing the document. New profiles
            # are cleaned up; owner profiles remain intact and are only awaited.
            await network.cancel_cleanup(self, ssid, forget)
            network.resume_cleanup(self)
            if self._join_cleanup is not None:
                await asyncio.shield(self._join_cleanup)
            if connect is not None:
                await network._connect_result(connect)
            if self._internal.get("join_cleanup_ssid") is not None:
                raise ServerError("join profile cleanup has not finished", 409)
            async with self._lock:
                old_rev = self.doc["rev"] if self.doc is not None else 0
                if self.read_only_version is not None:
                    stored = await self.database.get_item(NAMESPACE, STATE_KEY, None)
                    if isinstance(stored, dict) and isinstance(stored.get("rev"), int):
                        old_rev = max(old_rev, stored["rev"])
                for key in (STATE_KEY, INTERNAL_KEY):
                    try:
                        await self.database.delete_item(NAMESPACE, key)
                    except Exception:
                        pass
                self.read_only_version = None
                waiting = self._internal.get("wifi_to_forget")
                self._internal = {
                    "marker_written": False, "tz_source": None,
                    "marker_clear_pending": True,
                }
                if waiting:
                    self._internal["wifi_to_forget"] = waiting
                doc = model.new_document(manifest.item_ids(self.manifest))
                holder.note_stored(doc)
                doc["rev"] = old_rev + 1
                self.doc = doc
                self.holder.forget()
                await self._persist()
                await self._persist_internal()
                self._resolved.set()
                self.new_seal_key()
                self._notify()
        # OS-7's DELETE /setup/complete, so the hotspot's H1 rule sees a new
        # printer again. Retried every 30 s while Aux is down, for as long as
        # the state stays short of `complete`.
        if await self._marker_once() == "retry":
            self._start_marker_sync()
        logging.info("muon_setup: setup state reset by the panel")
        return self.envelope()

    # ------------------------------------------------------------------
    # Live fields: the printer, the hotspot, the region, capabilities
    # ------------------------------------------------------------------

    async def _poll(self) -> None:
        tick = 0
        while not self._closed:
            try:
                changed = await self.refresh_live(full=tick % 15 == 0)
            except asyncio.CancelledError:
                raise
            except Exception:
                logging.exception("muon_setup: live refresh failed")
                changed = False
            if changed and self.doc is not None:
                self._notify()
            tick += 1
            active = self.doc is not None and self.doc["state"] != "complete"
            await asyncio.sleep(POLL_ACTIVE if active else POLL_IDLE)

    async def refresh_live(self, full: bool = True) -> bool:
        """Refresh the computed fields. Returns True if any changed."""
        before = copy.deepcopy(self._live)
        await self._refresh_hotspot(check_up=full or not self._live["hotspot"]["up"])
        if self.doc is not None:
            # Compared below, so a moved address is announced (KAN-12581).
            network_step = self.doc["steps"]["network"]
            moved = network.moved_address(self, network_step)
            self._live["moved_address"] = (
                None if moved is None else (network_step["addresses"][0], moved))
        if full:
            await self._refresh_printer()
            await self._refresh_region()
            await clock.refresh(self)
            for refresher in self.live_refreshers:
                await refresher()
            self._refresh_capabilities()
        return self._live != before

    async def _refresh_hotspot(self, check_up: bool) -> None:
        """02 §6: `hotspot` is OS-5's GET /wifi/ap/stations
        {up, count, auto_off_at}. Only the OS knows the auto-off deadline
        after a reboot or an owner's "off", so it is never stored here.
        Images without OS-5 fall back to the device state and the bare
        POST /wifi/ap/count, with no deadline."""
        hotspot = self._live["hotspot"]
        if self._stations_route:
            try:
                stations = await self.aux("GET", "/wifi/ap/stations")
            except AuxMissing:
                self._stations_route = False
            except (AuxUnavailable, AuxRefused):
                return
            else:
                if isinstance(stations, dict):
                    hotspot["up"] = stations.get("up") is True
                    count = stations.get("count")
                    hotspot["clients"] = (
                        count if isinstance(count, int)
                        and not isinstance(count, bool) else 0)
                    deadline = stations.get("auto_off_at")
                    hotspot["auto_off_at"] = (
                        deadline if isinstance(deadline, (int, float))
                        and not isinstance(deadline, bool) else None)
                return
        hotspot["auto_off_at"] = None
        if check_up:
            try:
                status = await self.aux("GET", "/wifi/ap/device/status")
            except AuxMissing:
                hotspot["up"] = False
            except (AuxUnavailable, AuxRefused):
                pass
            else:
                state = str(status.get("state", "")) if isinstance(status, dict) else ""
                hotspot["up"] = state.startswith("connected")
        if not hotspot["up"]:
            hotspot["clients"] = 0
            return
        try:
            count = await self.aux("POST", "/wifi/ap/count")
        except (AuxUnavailable, AuxRefused, AuxMissing):
            return
        if isinstance(count, int) and not isinstance(count, bool):
            hotspot["clients"] = count

    async def _refresh_printer(self) -> None:
        """The name and fingerprint, from aux_api_proxy.get_identity(), so
        there is one definition of the name (the owner's rename over the
        derived one)."""
        proxy = self.server.lookup_component("aux_api_proxy", None)
        identity: Any = None
        if proxy is not None and hasattr(proxy, "get_identity"):
            try:
                identity = await proxy.get_identity()
            except Exception as exc:
                logging.debug("muon_setup: identity unavailable: %s", exc)
        hostname = socket.gethostname()
        if not isinstance(identity, dict):
            if self._live["printer"] is None and self.doc is not None:
                stored = self.doc.get("printer") or {}
                if stored.get("name"):
                    self._live["printer"] = dict(stored, hostname=hostname)
            return
        derived = identity.get("derived_name")
        name = identity.get("name") or derived
        if isinstance(name, str) and identity.get("source") != "owner":
            name = name.title()
        self._live["printer"] = {
            "name": name,
            "display": identity.get("display"),
            "hostname": hostname,
            "fingerprint": identity.get("fingerprint"),
        }
        self._live["derived_name"] = derived
        self._live["endpoint_id"] = identity.get("endpoint_id")
        self._live["hotspot"]["ssid"] = identity.get("ssid")

    async def _refresh_region(self) -> None:
        state: Any = None
        options: Any = None
        try:
            state = await self.aux("GET", "/region")
        except AuxMissing:
            self._region_state_missing = True
        except (AuxUnavailable, AuxRefused):
            pass  # Preserve prior evidence until this endpoint answers.
        else:
            # Even a malformed successful reply proves the route exists.
            self._region_state_missing = False
        try:
            options = await self.aux("GET", "/region/options")
        except AuxMissing:
            self._region_options_missing = True
        except (AuxUnavailable, AuxRefused):
            pass
        else:
            self._region_options_missing = False
        self._region_missing = (
            self._region_state_missing and self._region_options_missing)
        if self._region_missing:
            self._live["region"] = None
        elif isinstance(state, dict) and isinstance(options, dict):
            self._live["region"] = region.state_region(state, options)
        elif isinstance(state, dict):
            # A partial capability must not imply an unrestricted market.
            self._live["region"] = dict(state, market="unknown")
        elif self._region_state_missing or self._region_options_missing:
            self._live["region"] = None

    def _refresh_capabilities(self) -> None:
        caps = self._live["capabilities"]
        caps["ethernet"] = os.path.exists("/sys/class/net/eth0")
        # cloud_link follows GET /server/muon/link (02 §5.9); remote.py's
        # live refresher keeps it current.


def load_component(config: ConfigHelper) -> MuonSetup:
    return MuonSetup(config)

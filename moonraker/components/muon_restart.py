# MUON: restarting the whole printer, never in the middle of something.
# Loaded by components/aux_api_proxy.py, not by a config section. Its name in
# server.info's `components` tells a client that the printer can be asked.
#
#   POST   /machine/reboot            as upstream; this file is what it does
#   POST   /machine/shutdown          the same, for switching the printer off
#   POST   /server/muon/restart_hold  the Aux API: stop starting things, and
#                                     say whether the printer is at rest
#   DELETE /server/muon/restart_hold  the Aux API: carry on
#
# IT NEEDS ITS OTHER HALF. The Aux API of the same printer has to have
# /system/restart and /system/shutdown (MuonOS, system_routes.py). With only
# one of the two, every restart from a network is refused.
#
# HOW A RESTART HAPPENS
#
# The Aux API restarts the printer, in one place, for every way in. It holds
# its update lock, then asks for the hold here. Moonraker looks first, with
# everything still working, so asking during a print disturbs nothing. Only a
# printer at rest is held: from then on klippy_connection passes nothing new to
# Klipper, and Moonraker looks again. Two seconds later the Aux API asks once
# more, and only that yes is followed by the restart. A no lifts the hold. So
# does the Aux API's DELETE, and so does time (HOLD_SECONDS), so a restart that
# never comes leaves a printer that works.
#
# What makes the printer safer always passes, held or not: the emergency stop,
# pause, cancel, and turning a heater off (while_held). Reads do too. An
# emergency stop during the hold also calls the restart off, and so does
# anything else that stops Klipper: somebody has just said that something is
# wrong. A restart asked for after that is a new one.
#
# SWITCHING IT OFF AT THE PRINTER'S OWN SCREEN is always possible. With
# `ask_first` the screen is told when a print or a firmware flash is under way,
# as a question to show; without it, or asked again, it is switched off.
#
# What was refused during the hold is not kept: nothing runs late. After the
# restart nothing starts by itself, because the hold is refused while a print
# runs, is paused, waits or is queued, and the job queue is not stored.
#
# WHAT "AT REST" MEANS
#
# Nothing prints, waits, moves or heats, and the hot end no longer needs its
# fan: the nozzle is under NOZZLE_LIMIT_C, and the heat sink under the
# temperature at which the printer's own configuration starts its fan. When
# Klipper starts again it resets its boards, and the fan stands still from then
# until the first readings; before that it keeps the speed it had. Anything
# that cannot be read is a no.
#
# Two exceptions. Klipper has stopped (shutdown, error, or its service not
# running): the heaters are off then, no temperature can be read, and this is
# when a restart is needed most. And the toolhead does not answer: Klipper
# goes on without it and keeps its last temperatures, so they say nothing.
#   - It has been taken off, by Klipper's own evidence (the release button,
#     then its power gone: conditions.bed_power is "toolhead_removed"). Then its
#     heater and fan have had no power since, and there is nothing to protect.
#   - Otherwise it may only be a loose data line, with a hot nozzle and power.
#     Nothing here can tell. The answer is then a yes with `toolhead_silent`,
#     which the Aux API takes from somebody at the printer's screen alone.
from __future__ import annotations

import asyncio
import functools
import ipaddress
import json
import logging
import math
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from .. import muon_access_policy as policy
from .. import muon_floor
from ..common import RequestType, WebRequest
from ..utils.exceptions import BodyError, ServerError

if TYPE_CHECKING:
    from ..confighelper import ConfigHelper
    from ..server import Server
    from .job_queue import JobQueue
    from .klippy_apis import KlippyAPI
    from .klippy_connection import KlippyConnection

HOLD_ENDPOINT = "/server/muon/restart_hold"
#: The Aux API's routes. Not mirrored under /server/aux.
AUX_RESTART_PATH = "/system/restart"
AUX_SHUTDOWN_PATH = "/system/shutdown"
AUX_WRITING_PATH = "/system/writing"
#: The Aux API answers after its first look: update state, then the hold. It
#: gives up on every part of that itself, after 47 s at most.
AUX_TIMEOUT = 60.
#: Longer than the Aux API takes to restart or to give up (MuonOS
#: system_restart.py), so that it, and not the clock, normally ends a hold.
HOLD_SECONDS = 90.
#: One question to Klipper. No answer is a no.
KLIPPER_TIMEOUT = 5.

#: Klipper's own default for a fan that cools a heater (heater_fan.py,
#: heater_temp). The M1's configuration has no such section.
NOZZLE_LIMIT_C = 50.

PRINT_OBJECTS = ("print_stats", "virtual_sdcard", "pause_resume", "m1_machine")
PRINT_STATES_AT_REST = ("standby", "complete", "cancelled", "error")
KLIPPER_STOPPED = ("shutdown", "error")
AT_REST = "nothing prints, moves or is hot"
TOOLHEAD_SILENT = "at rest, but the toolhead does not answer"
#: What `check` says while Klipper runs. Anything else: it has stopped.
RUNNING = (AT_REST, TOOLHEAD_SILENT)
SERVICE_STOPPED = ("inactive", "failed")

MESSAGES: Dict[str, str] = {
    "printing": "A print is running. Wait for it to finish, or cancel it first.",
    "paused": "A print is paused. Resume or cancel it first.",
    "print_waiting": "A print is waiting to start. Start or cancel it first.",
    "moving": "The printer is busy. Try again when it has stopped.",
    "heating": "A heater is on. Turn it off first.",
    "cooling": "Still cooling, try again in a few minutes.",
    "starting": "The printer is still starting. Try again in a minute.",
    "stopped": "The printer has just been stopped, so it stays on. "
               "Try again if you still want to.",
    "unknown": "The printer can't tell whether it is at rest. "
               "Do this at the printer.",
}


#: Home for a restart, beside the networks the printer is on: whoever has such
#: an address is on a network of the same house or office, or on its VPN, and
#: can start a print from there already. Not home is a public address.
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10", "fc00::/7", "fe80::/10"))

#: For the printer's own screen, before it is switched off there.
QUESTIONS: Dict[str, str] = {
    "printing": "A print is running. Switch off anyway?",
    "paused": "A print is paused. Switch off anyway?",
    "print_waiting": "A print is waiting to start. Switch off anyway?",
    "updating": "The printer is writing firmware or an update. Switch off anyway?",
    "unknown": "The printer can't tell whether firmware is being written. "
               "Switch off anyway?",
}


def refusal(reason: str, status: int = 409,
            message: Optional[str] = None, **more: Any) -> BodyError:
    text = message or MESSAGES[reason]
    return BodyError(text, status, {"reason": reason, "message": text, **more})


class _No(Exception):
    """The printer may not restart now, for this reason."""

    def __init__(self, reason: str, why: str) -> None:
        super().__init__(why)
        self.reason = reason


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value) if math.isfinite(value) else None


def _temperature(status: Any) -> float:
    """A temperature Klipper has really read. Exactly 0.0 is what a sensor
    says before its first reading, so it is not one."""
    value = _number(status.get("temperature")) if isinstance(status, dict) \
        else None
    if value is None or value == 0.:
        raise _No("unknown", "a temperature cannot be read")
    return value


def fan_starts_at(settings: Dict[str, Any], section: str) -> float:
    """The temperature at which a [temperature_fan]'s own configuration
    starts it: the first point of its curve with a speed, else its target."""
    conf = settings.get(section)
    if not isinstance(conf, dict):
        raise _No("unknown", f"no configuration of [{section}]")
    if conf.get("control") == "curve":
        try:
            points = sorted((float(t), float(s)) for t, s in conf["points"])
        except (KeyError, TypeError, ValueError):
            points = []
        for temp, speed in points:
            if speed > 0. and math.isfinite(temp):
                return temp
    else:
        target = _number(conf.get("target_temp"))
        if target is not None:
            return target
    raise _No("unknown", f"[{section}] does not say when its fan starts")


def cooling_limits(settings: Dict[str, Any],
                   heaters: List[str]) -> Dict[str, float]:
    """What has to be below which temperature before the fans may stop:
    every hot end, and the heat sink an extruder's configuration names."""
    limits: Dict[str, float] = {}
    for name in heaters:
        if not name.startswith("extruder"):
            continue
        limits[name] = NOZZLE_LIMIT_C
        conf = settings.get(name.lower())
        if not isinstance(conf, dict):
            raise _No("unknown", f"no configuration of [{name}]")
        heatsink = conf.get("heatsink_sensor")
        if isinstance(heatsink, str) and heatsink.startswith("temperature_fan "):
            limits[heatsink] = fan_starts_at(settings, heatsink.lower())
    for section, conf in settings.items():
        if not section.startswith("heater_fan ") or not isinstance(conf, dict):
            continue
        cooled = conf.get("heater", ["extruder"])
        cooled = [cooled] if isinstance(cooled, str) else list(cooled)
        limit = _number(conf.get("heater_temp"))
        for name in cooled:
            if name in limits and limit is not None:
                limits[name] = min(limits[name], limit)
    return limits


def _field(status: Dict[str, Any], name: str, key: str) -> Any:
    entry = status.get(name)
    return entry.get(key) if isinstance(entry, dict) else None


def check_print(status: Dict[str, Any]) -> None:
    """A _No while a print runs, is paused or waits, by PRINT_OBJECTS."""
    # KAN-13018: there is a gate while a start or a resume waits for a missing
    # part, or for the yes to "Is the plate empty?". A print that waits to start
    # says "printing" already.
    gate = _field(status, "m1_machine", "gate")
    if isinstance(gate, dict) and gate.get("action") != "resume":
        raise _No("print_waiting", "a print start waits")
    state = _field(status, "print_stats", "state")
    active = _field(status, "virtual_sdcard", "is_active")
    if state == "paused" or _field(status, "pause_resume", "is_paused"):
        raise _No("paused", "a print is paused")
    if state == "printing" or active is True:
        raise _No("printing", "a print is running")
    if state not in PRINT_STATES_AT_REST or active is not False:
        raise _No("unknown", f"print state {state!r}, {active!r}")


def caller_kind(web_request: Optional[WebRequest],
                home: policy.HomeNetwork) -> str:
    """Who asks, for the Aux API's rule: `screen` (the printer's own),
    `owner` (an owner's device, which muon-link vouches for), `home` (on one of
    the printer's networks, or with a private address) or `away` (the rest)."""
    if web_request is None:
        return "home"  # Klipper's remote method: a macro, not a person
    principal = policy.resolve_principal(
        web_request.transport, web_request.get_ip_address(),
        web_request.get_current_user(), policy.ENTRY_OPEN, home)
    if principal is None:
        # Through muon-link without its word on who it is, from a public
        # address (a forwarded port), or with no address.
        return "away"
    if principal.kind == "panel":
        return "screen"
    if principal.kind in ("gateway", policy.BLUETOOTH):
        # The claim muon-link sets for the owner's devices alone.
        return "owner" if principal.may_edit_calibration else "away"
    return "home"


class MuonRestart:
    def __init__(self, config: ConfigHelper) -> None:
        self.server: Server = config.get_server()
        self._hold_timer: Optional[asyncio.TimerHandle] = None
        self._look = asyncio.Lock()
        #: Counts the call-offs, so that a look still going on when one
        #: arrives does not hold the printer afterwards.
        self._called_off = 0
        #: Klipper was running when this hold began.
        self._klipper_ran = False
        self.server.register_endpoint(
            HOLD_ENDPOINT, RequestType.POST | RequestType.DELETE,
            self._handle_hold
        )

    # -- the restart --------------------------------------------------------

    async def restart(self, web_request: Optional[WebRequest] = None) -> str:
        """What /machine/reboot does."""
        return await self._ask_aux(
            AUX_RESTART_PATH, await self._who(web_request))

    async def shutdown(
        self, web_request: Optional[WebRequest] = None
    ) -> Optional[str]:
        """What /machine/shutdown does. None: go ahead at once. Somebody at the
        printer's own screen always may."""
        kind = await self._who(web_request)
        if kind != "screen":
            return await self._ask_aux(AUX_SHUTDOWN_PATH, kind)
        if web_request is not None and web_request.get_boolean("ask_first", False):
            reason = await self._under_way()
            if reason is not None:
                raise refusal(reason, 409, QUESTIONS[reason], ask=True)
        return None

    async def _who(self, web_request: Optional[WebRequest]) -> str:
        return caller_kind(web_request, await self._home_network())

    async def _home_network(self) -> policy.HomeNetwork:
        """The printer's networks as they are now, for their public IPv6
        addresses, and every private one."""
        machine = self.server.lookup_component("machine")
        try:
            answer = await machine.addr_cmd.run_with_response(log_complete=False)
            addresses = policy.interface_addresses(json.loads(answer))
        except Exception as err:
            logging.info(f"[muon_restart] cannot read the interfaces: {err}")
            addresses = []
        own = policy.HomeNetwork.from_interface_addresses(addresses)
        return policy.HomeNetwork(own.subnets + PRIVATE_NETWORKS)

    async def _under_way(self) -> Optional[str]:
        """What is worth a question before the screen switches the printer off:
        a print, or something being written. A Klipper that does not answer is
        not: then the switch is what is left."""
        try:
            await self._check_no_print()
        except _No as no:
            if no.reason in ("printing", "paused", "print_waiting"):
                return no.reason
        return await self._is_written()

    async def _check_no_print(self) -> None:
        if not self._klippy.is_connected():
            return
        info = await self._ask("get_klippy_info")
        if info.get("state") != "ready":
            return
        self._check_queue()
        check_print(await self._ask(
            "query_objects", {name: None for name in PRINT_OBJECTS}))

    async def _is_written(self) -> Optional[str]:
        aux = self.server.lookup_component("aux_api_proxy")
        try:
            writing = (await aux.get(AUX_WRITING_PATH))["writing"]
        except (ServerError, KeyError, TypeError) as err:
            logging.info(f"[muon_restart] the Aux API did not answer: {err}")
            writing = None
        if writing is False:
            return None
        return "updating" if writing is True else "unknown"

    async def _ask_aux(self, path: str, kind: str) -> str:
        aux = self.server.lookup_component("aux_api_proxy")
        try:
            await aux.post(f"{path}?caller={kind}", timeout=AUX_TIMEOUT)
        except ServerError as err:
            detail = getattr(err, "aux_detail", None) or {}
            reason, message = detail.get("code"), detail.get("message")
            if isinstance(reason, str) and isinstance(message, str):
                raise refusal(reason, err.status_code, message) from None
            logging.info(f"[muon_restart] the Aux API did not answer: {err}")
            raise refusal("unknown", 503) from None
        return "ok"

    # -- the hold -----------------------------------------------------------

    @property
    def _klippy(self) -> KlippyConnection:
        return self.server.lookup_component("klippy_connection")

    async def _handle_hold(self, web_request: WebRequest) -> Dict[str, Any]:
        # The machine itself only: the Aux API, which asks on loopback.
        if not muon_floor.local_address(web_request.get_ip_address()):
            raise ServerError("This is the printer's own.", 403)
        if web_request.get_request_type() == RequestType.DELETE:
            self._called_off += 1
            self.lift("the restart was called off")
            return {"held": False}
        async with self._look:
            turn = self._called_off
            try:
                if not self._klippy.restart_hold:
                    # Look before touching anything: a no costs nothing.
                    self._klipper_ran = await self.check() in RUNNING
                    self._klippy.stopped_while_held = False
                self._hold()
                why = await self.check()
                if self._klippy.stopped_while_held or (
                    self._klipper_ran and why not in RUNNING
                ):
                    raise _No("stopped", "it was stopped during the hold")
                if turn != self._called_off:
                    raise _No("unknown", "called off during the look")
            except _No as no:
                self.lift(f"no restart: {no}")
                raise refusal(no.reason) from None
            except BaseException:
                self.lift("the look at the printer failed")
                raise
        logging.info(f"[muon_restart] the printer is at rest: {why}")
        return {
            "held": True,
            "seconds": HOLD_SECONDS,
            "klipper_stopped": why not in RUNNING,
            "toolhead_silent": why == TOOLHEAD_SILENT,
        }

    def _hold(self) -> None:
        self._klippy.restart_hold = True
        if self._hold_timer is not None:
            self._hold_timer.cancel()
        self._hold_timer = self.server.get_event_loop().delay_callback(
            HOLD_SECONDS, self.lift, "the restart never came")

    def lift(self, why: str) -> None:
        if self._hold_timer is not None:
            self._hold_timer.cancel()
            self._hold_timer = None
        if self._klippy.restart_hold:
            logging.info(f"[muon_restart] carrying on: {why}")
        self._klippy.restart_hold = False

    # -- is it at rest? -----------------------------------------------------

    async def check(self) -> str:
        """Why the printer may go now, or a _No."""
        # Klipper first: once it has stopped, a command it never finished and
        # a queued print will not go on, and nothing else has to be asked.
        if not self._klippy.is_connected():
            return self._not_connected()
        info = await self._ask("get_klippy_info")
        state = info.get("state")
        if state in KLIPPER_STOPPED:
            return f"Klipper has stopped ({state})"
        if state == "startup":
            raise _No("starting", "Klipper is starting")
        if state != "ready":
            raise _No("unknown", f"Klipper's state is {state!r}")
        self._check_queue()
        if self._klippy.has_pending_command():
            raise _No("moving", "Klipper has not finished a command")
        return await self._check_ready()

    def _check_queue(self) -> None:
        queue: JobQueue = self.server.lookup_component("job_queue")
        if queue.queued_jobs or queue.queue_state not in ("ready", "paused"):
            raise _No("print_waiting", "the job queue is not empty")

    def _not_connected(self) -> str:
        machine = self.server.lookup_component("machine")
        services = machine.get_system_info().get("service_state") or {}
        service = services.get(self._klippy.unit_name) or {}
        if service.get("active_state") in SERVICE_STOPPED:
            return "Klipper is not running"
        raise _No("unknown", "Klipper runs and does not answer")

    async def _ask(self, method: str, *args: Any) -> Dict[str, Any]:
        apis: KlippyAPI = self.server.lookup_component("klippy_apis")
        try:
            answer = await asyncio.wait_for(
                getattr(apis, method)(*args), KLIPPER_TIMEOUT)
        except (ServerError, asyncio.TimeoutError) as err:
            raise _No("unknown", f"no answer from Klipper: {err}") from None
        if not isinstance(answer, dict):
            raise _No("unknown", "Klipper's answer is not understood")
        return answer

    async def _check_ready(self) -> str:
        first = await self._ask(
            "query_objects", {"heaters": None, "configfile": ["settings"]})
        try:
            heaters = list(first["heaters"]["available_heaters"])
            settings = first["configfile"]["settings"]
            limits = cooling_limits(settings, heaters)
        except (KeyError, TypeError, AttributeError):
            raise _No("unknown", "Klipper's answer is not understood") from None
        # One last question, and only its answer is judged.
        objects: Dict[str, Optional[List[str]]] = {
            name: None for name in (
                *PRINT_OBJECTS, "idle_timeout", *heaters, *limits)
        }
        return self._judge(
            await self._ask("query_objects", objects), heaters, limits)

    @staticmethod
    def _judge(status: Dict[str, Any], heaters: List[str],
               limits: Dict[str, float]) -> str:
        check_print(status)
        field = functools.partial(_field, status)
        idle = field("idle_timeout", "state")
        if idle == "Printing":
            raise _No("moving", "Klipper is moving or running a command")
        # "Ready" is enough: a person is asking, and every target is zero.
        if idle not in ("Ready", "Idle"):
            raise _No("unknown", f"idle state {idle!r}")
        for name in heaters:
            target = _number(field(name, "target"))
            if target is None:
                raise _No("unknown", f"the target of {name} cannot be read")
            if target != 0.:
                raise _No("heating", f"{name} is set to {target}")
        conditions = field("m1_machine", "conditions")
        if (isinstance(conditions, dict)
                and conditions.get("toolhead") == "disconnected"):
            taken_off = conditions.get("bed_power") == "toolhead_removed"
            return AT_REST if taken_off else TOOLHEAD_SILENT
        for name, limit in limits.items():
            temp = _temperature(status.get(name))
            if temp >= limit:
                raise _No("cooling", f"{name} is at {temp}, not under {limit}")
        return AT_REST


def load_component(config: ConfigHelper) -> MuonRestart:
    return MuonRestart(config)

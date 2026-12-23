# MUON: restarting the whole printer, never in the middle of something.
# Created by components/aux_api_proxy.py, not a component of its own.
#
#   POST   /machine/reboot            as upstream; this file is what it does
#   POST   /server/muon/restart_hold  the Aux API: stop starting things, and
#                                     say whether the printer may restart now
#   DELETE /server/muon/restart_hold  the Aux API: carry on, no restart
#
# HOW A RESTART HAPPENS
#
# The Aux API restarts the printer, in one place, for every way in (POST
# /system/restart there). It holds its update lock, then asks for the hold
# here. The hold comes first and the look second: from the moment it is on,
# klippy_connection passes nothing to Klipper but reads and the emergency
# stop, so what is read stays true. A second later the Aux API asks again,
# and only that second yes is followed by the restart. A no lifts the hold.
# So does the Aux API's DELETE, and so does time (HOLD_SECONDS), so a restart
# that never comes leaves a printer that works.
#
# What was refused during the hold is not kept: nothing runs late. After the
# restart nothing starts by itself, because the hold is refused while a print
# runs, is paused, waits or is queued, and the job queue is not stored.
#
# WHAT "MAY RESTART NOW" MEANS
#
# A restart takes away the hot end's cooling fan until Klipper is back, a
# minute or two later. So besides "nothing prints, moves or heats", the hot
# end has to be cool: the nozzle under NOZZLE_LIMIT_C, and the heat sink
# under the temperature at which the printer's own configuration starts its
# fan. Anything that cannot be read is a no.
#
# The one exception is Klipper having stopped (shutdown, error, or its
# service not running): the heaters are off then, no temperature can be read,
# and this is when a restart is needed most.
from __future__ import annotations

import asyncio
import logging
import math
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from .. import muon_floor
from ..common import RequestType, WebRequest
from ..utils.exceptions import BodyError, ServerError

if TYPE_CHECKING:
    from ..server import Server
    from .job_queue import JobQueue
    from .klippy_apis import KlippyAPI
    from .klippy_connection import KlippyConnection

HOLD_ENDPOINT = "/server/muon/restart_hold"
#: The Aux API's route. Not mirrored under /server/aux.
AUX_RESTART_PATH = "/system/restart"
#: The Aux API answers after its first look: update state, then the hold. It
#: gives up on every part of that itself, after 32 s at most.
AUX_TIMEOUT = 45.
#: Longer than the Aux API takes to restart or to give up (MuonOS
#: system_restart.py), so that it, and not the clock, normally ends a hold.
HOLD_SECONDS = 90.
#: One question to Klipper. No answer is a no.
KLIPPER_TIMEOUT = 5.

#: Klipper's own default for a fan that cools a heater (heater_fan.py,
#: heater_temp). The M1's configuration has no such section.
NOZZLE_LIMIT_C = 50.

PRINT_STATES_AT_REST = ("standby", "complete", "cancelled", "error")
KLIPPER_STOPPED = ("shutdown", "error")
SERVICE_STOPPED = ("inactive", "failed")

MESSAGES: Dict[str, str] = {
    "printing": "A print is running. Wait for it to finish, or cancel it first.",
    "paused": "A print is paused. Resume or cancel it first.",
    "print_waiting": "A print is waiting to start. Start or cancel it first.",
    "moving": "The printer is busy. Try again when it has stopped.",
    "heating": "A heater is on. Turn it off first.",
    "cooling": "Still cooling, try again in a few minutes.",
    "starting": "The printer is still starting. Try again in a minute.",
    "unknown": "The printer can't tell whether it is safe to restart. "
               "Switch it off and on at the printer.",
    "restarting": "The printer is restarting.",
}


def refusal(reason: str, status: int = 409,
            message: Optional[str] = None) -> BodyError:
    text = message or MESSAGES[reason]
    return BodyError(text, status, {"reason": reason, "message": text})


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


class MuonRestart:
    def __init__(self, server: Server, aux: Any) -> None:
        self.server = server
        self.aux = aux
        self._hold_timer: Optional[asyncio.TimerHandle] = None
        self._look = asyncio.Lock()
        server.register_endpoint(
            HOLD_ENDPOINT, RequestType.POST | RequestType.DELETE,
            self._handle_hold
        )

    # -- the restart --------------------------------------------------------

    async def restart(self) -> str:
        """What /machine/reboot does. The caller's right to it has been
        decided before this runs, where it always was."""
        try:
            await self.aux.post(AUX_RESTART_PATH, timeout=AUX_TIMEOUT)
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
            self.lift("the restart was called off")
            return {"held": False}
        async with self._look:
            self._hold()
            try:
                why = await self.check()
            except _No as no:
                self.lift(f"no restart: {no}")
                raise refusal(no.reason) from None
            except BaseException:
                self.lift("the look at the printer failed")
                raise
        logging.info(f"[muon_restart] the printer may restart: {why}")
        return {"held": True, "seconds": HOLD_SECONDS}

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

    # -- may it restart now? ------------------------------------------------

    async def check(self) -> str:
        """Why the printer may restart now, or a _No."""
        queue: JobQueue = self.server.lookup_component("job_queue")
        if queue.queued_jobs or queue.queue_state not in ("ready", "paused"):
            raise _No("print_waiting", "the job queue is not empty")
        if self._klippy.has_pending_command():
            raise _No("moving", "Klipper has not finished a command")
        if not self._klippy.is_connected():
            return self._not_connected()
        info = await self._ask("get_klippy_info")
        state = info.get("state")
        if state in KLIPPER_STOPPED:
            return f"Klipper is stopped ({state})"
        if state == "startup":
            raise _No("starting", "Klipper is starting")
        if state != "ready":
            raise _No("unknown", f"Klipper's state is {state!r}")
        await self._check_ready()
        return "nothing prints, moves or is hot"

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

    async def _check_ready(self) -> None:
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
                "print_stats", "virtual_sdcard", "idle_timeout",
                "pause_resume", "m1_machine", *heaters, *limits)
        }
        self._judge(await self._ask("query_objects", objects), heaters, limits)

    @staticmethod
    def _judge(status: Dict[str, Any], heaters: List[str],
               limits: Dict[str, float]) -> None:
        def field(name: str, key: str) -> Any:
            entry = status.get(name)
            return entry.get(key) if isinstance(entry, dict) else None

        print_state: Tuple[Any, Any] = (
            field("print_stats", "state"), field("virtual_sdcard", "is_active"))
        gate = field("m1_machine", "gate")
        if isinstance(gate, dict) and gate.get("awaiting_start"):
            raise _No("print_waiting", "a print start waits for a yes")
        if print_state[0] == "paused" or field("pause_resume", "is_paused"):
            raise _No("paused", "a print is paused")
        if print_state[0] == "printing" or print_state[1] is True:
            raise _No("printing", "a print is running")
        if print_state[0] not in PRINT_STATES_AT_REST or print_state[1] is not False:
            raise _No("unknown", f"print state {print_state!r}")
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
        for name, limit in limits.items():
            temp = _temperature(status.get(name))
            if temp >= limit:
                raise _No("cooling", f"{name} is at {temp}, not under {limit}")

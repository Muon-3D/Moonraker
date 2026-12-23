# MUON, KAN-13115 -- both light strips pulse for a moment, so that a person in
# front of several printers sees which one it is.
#
# Light only: no heat and no motion. Klipper's own macros (led.cfg) remember
# the last look, and a look that is already running is one of its led_effects.
# So: lights that were on go back to that remembered look, lights that were
# off go off again. Both ends are timed inside Klipper, so they also happen
# when Moonraker restarts meanwhile. While Klipper is not ready, or busy with
# anything, there is no light: a command sent then would run much later.

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from . import ready

if TYPE_CHECKING:
    from . import MuonSetup

EFFECT = "info"
#: led.cfg's delayed macros: back to the remembered look, and off.
RESUME, OFF = "STOP_CONNECTED", "LED_TIMEOUT_HANDLER"
NEEDED = frozenset((
    f"led_effect {EFFECT}", f"delayed_gcode {RESUME}", f"delayed_gcode {OFF}"))


async def pulse(setup: MuonSetup, seconds: float) -> bool:
    """Whether the lights were started."""
    try:
        return await _pulse(setup, seconds)
    except Exception as exc:
        # Setup goes on without the lights.
        logging.info("muon_setup: no lights: %s", exc)
        return False


async def _pulse(setup: MuonSetup, seconds: float) -> bool:
    kconn = setup.server.lookup_component("klippy_connection", None)
    klippy = setup.server.lookup_component("klippy_apis", None)
    if kconn is None or klippy is None or not kconn.is_ready():
        return False
    op = (setup.doc or {}).get("op") or {}
    if op.get("kind") == "ready_item" or kconn.is_printing():
        return False
    if await ready.print_state(setup) in ready.BUSY_PRINT_STATES:
        return False
    names = await klippy.get_object_list()
    if not NEEDED.issubset(names):
        return False
    effects = [name for name in names if name.startswith("led_effect ")]
    status = await klippy.query_objects(
        dict({name: ["enabled"] for name in effects},
             idle_timeout=["state"]))
    if (status.get("idle_timeout") or {}).get("state") == "Printing":
        # Klipper says this while any command runs, not only a print.
        return False
    lit = any((status.get(name) or {}).get("enabled") for name in effects)
    await klippy.run_gcode(
        f"SET_LED_EFFECT EFFECT={EFFECT} REPLACE=1 FADETIME=0.25\n"
        f"UPDATE_DELAYED_GCODE ID={RESUME if lit else OFF} "
        f"DURATION={seconds:g}")
    return True

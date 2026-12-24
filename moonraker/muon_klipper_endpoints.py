# Which of Klipper's endpoints only read, and which change something
#
# Copyright (C) 2026 Muon3D
#
# This file may be distributed under the terms of the GNU GPLv3 license.
#
# Moonraker offers every endpoint Klipper lists under /printer/.  One that only
# reads answers GET and POST; one that changes something takes POST only.  A
# name that is not in the table counts as one that changes something.
#
# This is about HTTP alone: the websocket, the other JSON-RPC transports and
# Moonraker's own components have no verb and are not looked at.  The stop is
# never refused, by any verb.

from __future__ import annotations

import logging

from .muon_estop_script import is_emergency_stop_script
from .utils import json_wrapper as jsonw

# Annotation imports
from typing import Any, Dict, Set

READ = "read"
CHANGE = "change"

KLIPPER_ENDPOINTS: Dict[str, str] = {
    # klippy/webhooks.py
    "list_endpoints": READ,
    "info": READ,
    "emergency_stop": CHANGE,
    "register_remote_method": CHANGE,
    "objects/list": READ,
    "objects/query": READ,
    "objects/subscribe": READ,
    "gcode/help": READ,
    "gcode/script": CHANGE,
    "gcode/restart": CHANGE,
    "gcode/firmware_restart": CHANGE,
    "gcode/subscribe_output": READ,
    # klippy/extras
    "pause_resume/cancel": CHANGE,
    "pause_resume/pause": CHANGE,
    "pause_resume/resume": CHANGE,
    "m1_machine/confirm_start": CHANGE,
    "muon_lights_out/frame": CHANGE,
    "query_endstops/status": READ,
    "bed_mesh/dump_mesh": READ,
    "motion_report/dump_stepper": READ,
    "motion_report/dump_trapq": READ,
    # These start the sensor or the driver sampling
    "adxl345/dump_adxl345": CHANGE,
    "angle/dump_angle": CHANGE,
    "bmi160/dump_bmi160": CHANGE,
    "icm20948/dump_icm20948": CHANGE,
    "ldc1612/dump_ldc1612": CHANGE,
    "lis2dw/dump_lis2dw": CHANGE,
    "load_cell/dump_force": CHANGE,
    "load_cell_probe/dump_taps": CHANGE,
    "mpu9250/dump_mpu9250": CHANGE,
    "tmc/stallguard_dump": CHANGE,
}

SEND_AS_POST = "Send this as POST"

_unlisted: Set[str] = set()


def note_endpoint(endpoint: str) -> None:
    """Log, once, an endpoint of Klipper's that the table does not name."""
    if endpoint not in KLIPPER_ENDPOINTS and endpoint not in _unlisted:
        _unlisted.add(endpoint)
        logging.info(
            f"Klipper endpoint '{endpoint}' is not listed as one that only "
            "reads: it takes POST only")


def get_allowed(endpoint: str, args: Dict[str, Any]) -> bool:
    """May this Klipper endpoint be asked with a GET (or HEAD)?"""
    # The stop goes through however it is sent
    return KLIPPER_ENDPOINTS.get(endpoint) == READ or is_stop(endpoint, args)


def is_stop(endpoint: str, args: Dict[str, Any]) -> bool:
    """Is this request the emergency stop and nothing else?"""
    if endpoint == "emergency_stop":
        return True
    if endpoint == "gcode/script":
        script = args.get("script")
    elif endpoint == "/api/printer/command":
        commands = args.get("commands") or [args.get("command") or ""]
        if not isinstance(commands, list):
            return False
        if not all(isinstance(c, str) for c in commands):
            return False
        script = "\n".join(commands)
    else:
        return False
    return isinstance(script, str) and is_emergency_stop_script(script)


def is_stop_rpc(body: bytes) -> bool:
    """Is every call in this JSON-RPC request the emergency stop?"""
    try:
        data = jsonw.loads(body)
    except Exception:
        return False
    calls = data if isinstance(data, list) else [data]
    for call in calls:
        if not isinstance(call, dict):
            return False
        method = call.get("method")
        params = call.get("params", {})
        if not isinstance(method, str) or not isinstance(params, dict):
            return False
        if not method.startswith("printer."):
            return False
        if not is_stop(method[len("printer."):].replace(".", "/"), params):
            return False
    return bool(calls)

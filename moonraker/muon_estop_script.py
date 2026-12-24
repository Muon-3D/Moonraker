# Is a G-code script the emergency stop?
#
# Copyright (C) 2026 Muon3D
#
# This file may be distributed under the terms of the GNU GPLv3 license.
#
# THE ONE RULE, the same as muon-link's: every command in the script is M112,
# and there is at least one.  A script with anything else beside it is an
# ordinary script and goes the ordinary way.  Every command and not any:
# Klipper runs a script line by line and gives up at the first error, so an
# M112 after another command may never be reached.
#
# A line is read exactly as the pinned Klipper reads it (47cb4cb4,
# klippy/gcode.py, _process_commands): lines split at newlines only, stripped,
# cut at ";" (and nothing else), upper-cased and split with its args_r; a
# leading "N" word and what follows it are the line number.

from __future__ import annotations

import re

_ARGS = re.compile("([A-Z_]+|[A-Z*])")


def klipper_command(line: str) -> str:
    """The command Klipper would run for one line, "" for none."""
    line = line.strip()
    cpos = line.find(";")
    if cpos >= 0:
        line = line[:cpos]
    parts = _ARGS.split(line.upper())
    if "".join(parts[:2]) == "N":
        command = "".join(parts[3:5]).strip()
    else:
        command = "".join(parts[:3]).strip()
    # cmd_default: these three run with a number or symbol after them
    if " " in command and command.split()[0] in ("M117", "M118", "M23"):
        return command.split()[0]
    return command


def is_emergency_stop_script(script: str) -> bool:
    """True for a script that is the emergency stop and nothing else."""
    commands = [c for c in map(klipper_command, script.split("\n")) if c]
    return bool(commands) and all(c == "M112" for c in commands)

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
# A line is read as Klipper reads it (gcode.py, _process_commands): split at
# newlines only, upper-cased, cut at runs of letters, a leading N line number
# skipped, parameters and a checksum left aside.  Text after ";" or "#" is a
# comment.  A line with no command counts for nothing.

from __future__ import annotations

import re

_WORDS = re.compile(r"([A-Z_]+|[A-Z*/])")
_COMMENT = re.compile(r"[;#]")


def _command(line: str) -> str:
    parts = _WORDS.split(_COMMENT.split(line, 1)[0].strip().upper())
    first = 3 if parts[1:2] == ["N"] else 1
    if len(parts) < first + 2:
        return ""
    return parts[first] + parts[first + 1].strip()


def is_emergency_stop_script(script: str) -> bool:
    """True for a script that is the emergency stop and nothing else."""
    commands = [c for c in map(_command, script.split("\n")) if c]
    return bool(commands) and all(c == "M112" for c in commands)

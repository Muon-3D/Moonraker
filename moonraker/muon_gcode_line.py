# One line of G-code, read the way Klipper reads it.
#
# Copyright (C) 2026 Muon3D
#
# This file may be distributed under the terms of the GNU GPLv3 license.
#
# A port of klippy/gcode.py (Copyright (C) 2016-2025 Kevin O'Connor, GNU
# GPLv3), Muon3D_Klipper at 43f502c7; the line numbers below are of that file.
# Everything here that asks what a line of a script does goes through
# klipper_line, so that it gets the answer Klipper will give.

from __future__ import annotations

import re
import shlex

from typing import Dict, Optional, Tuple

_ARGS = re.compile("([A-Z_]+|[A-Z*])")  # gcode.py:217
# cmd_default finds these in front of free text (gcode.py:403-407)
_FREE_TEXT = ("M117", "M118", "M23")


def klipper_line(line: str) -> Tuple[str, Optional[Dict[str, str]], str]:
    """(command, params, rawparams) of one line of a script (Klipper splits a
    script at newlines only, gcode.py:343).  params is None where Klipper
    refuses the line as malformed."""
    # _process_commands, gcode.py:244-257
    line = origline = line.strip()
    cpos = line.find(";")
    if cpos >= 0:
        line = line[:cpos]
    parts = _ARGS.split(line.upper())
    if "".join(parts[:2]) == "N":
        command = "".join(parts[3:5]).strip()
    else:
        command = "".join(parts[:3]).strip()
    # cmd_default, gcode.py:403-409
    if " " in command and command.split()[0] in _FREE_TEXT:
        command = command.split()[0]
    raw = _raw_parameters(origline, command)
    params: Optional[Dict[str, str]]
    if _is_traditional(command) or " " in command:
        params = {parts[i]: parts[i + 1].strip()
                  for i in range(1, len(parts), 2)}
    else:
        params = _extended_parameters(raw)
    return command, params, raw


def _raw_parameters(origline: str, command: str) -> str:
    # get_raw_command_parameters, gcode.py:49-62
    start, end = len(command), len(origline)
    if origline[:start].upper() != command:
        # a line number in front, maybe a checksum behind
        start += origline.upper().find(command)
        star = origline.rfind("*")
        if star >= 0 and origline[star + 1:].isdigit():
            end = star
    if origline[start:start + 1].isspace():
        start += 1
    return origline[start:end]


def _is_traditional(command: str) -> bool:
    # is_traditional_gcode, gcode.py:141-148: a letter and a number
    try:
        word = command.upper().split()[0]
        float(word[1:])
        return word[0].isupper() and word[1].isdigit()
    except (ValueError, IndexError):
        return False


def _extended_parameters(raw: str) -> Optional[Dict[str, str]]:
    # _get_extended_params, gcode.py:369-384
    lexer = shlex.shlex(raw, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = "#;"
    try:
        return {k.upper(): v for k, v in (a.split("=", 1) for a in lexer)}
    except ValueError:
        return None

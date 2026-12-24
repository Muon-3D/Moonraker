"""KAN-13506: the access check reads G-code lines one way, as Klipper does."""
from __future__ import annotations

import pytest

from moonraker import muon_access_files as files
from moonraker import muon_access_policy as policy
from moonraker.common import RequestType

# (line, Klipper's command): how the pinned Klipper trims a line (KAN-13311)
ROWS = [
    ("M112", "M112"),
    ("\x1cM112", "M112"),
    ("\x1dM112", "M112"),
    ("\x1eM112", "M112"),
    ("\x1fM112", "M112"),
    ("M112\x1f", "M112"),
    ("\x85M112", "M112"),
    ("\xa0M112", "M112"),
    ("\u2028M112", "M112"),
    ("\u3000M112", "M112"),
    ("\ufeffM112", "\ufeffM112"),
    ("\u200bM112", "\u200bM112"),
    ("\tM112", "M112"),
    ("\x0bM112", "M112"),
    ("\x0cM112", "M112"),
    ("\rM112", "M112"),
    ("N10\x1cM112", "M112"),
    ("\x1cN10 M112", "M112"),
    ("M112\x1c; x", "M112"),
    ("\x1cSDCARD_PRINT_FILE FILENAME=x", "SDCARD_PRINT_FILE"),
    ("\x1fM23 x", "M23"),
    ("\x85M24", "M24"),
    ("\ufeffSDCARD_PRINT_FILE FILENAME=x", "\ufeffSDCARD_PRINT_FILE"),
    ("\xa0SDCARD_RESET_FILE", "SDCARD_RESET_FILE"),
    ("\x1cM 112", "M 112"),
    ("M\x1c112", "M\x1c112"),
]


def names(script: str) -> list:
    return [a.name for a in policy.gcode_actions(script)]


@pytest.mark.parametrize("line,command", ROWS)
def test_the_command_is_klippers(line: str, command: str):
    assert policy.gcode_commands(line) == [command]
    assert policy.gcode_commands(f"G4 P1\n{line}\nG4 P1") == [
        "G4", command, "G4"]


@pytest.mark.parametrize("script,action", [
    ("N10#G28", "motion"),
    ("N10#SET_HEATER_TEMPERATURE HEATER=extruder TARGET=200", "heat"),
    ("N10#SDCARD_PRINT_FILE FILENAME=x", "print"),
    ("N M112", "emergency_stop"),
    ("N1.5 M112", "emergency_stop"),
    ("M 112", "console"),
    ("\ufeffM112", "console"),
    ("#G28", "console"),
    ("# a note", "console"),
    ("N", "console"),
    ("N10", "console"),
    (".5", "console"),
    ("", "read"),
    ("; a note\n  \n;G28", "read"),
])
def test_only_a_known_read_is_a_read(script: str, action: str):
    assert names(script) == [action]


@pytest.mark.parametrize("script,found", [
    ("N10#SDCARD_PRINT_FILE FILENAME=x", ["x"]),
    ("N1 SDCARD_PRINT_FILE FILENAME=x", ["x"]),
    ("\x1csdcard_print_file filename=\"a b.gcode\"", ["a b.gcode"]),
    ("M23 x", ["x"]),
    ("N1 M23 x", ["x"]),
    ("N1 M23 /sub/a b.gcode*57", ["sub/a b.gcode"]),
    ("m23 1.gcode", ["1.gcode"]),
    ("G28\n\x1fM23 x\nM24", ["x"]),
    ("; M23 x\nM23", []),
    ('SDCARD_PRINT_FILE FILENAME="x.gcode"', ["x.gcode"]),
    ("SDCARD_PRINT_FILE FILENAME='x.gcode'", ["x.gcode"]),
    ('SDCARD_PRINT_FILE filename="/a;b.gcode" ; c', ["a;b.gcode"]),
    ("N1 SDCARD_PRINT_FILE FILENAME='a b.gcode'*57", ["a b.gcode"]),
    ('SDCARD_PRINT_FILE FILENAME="x.gcode', []),
])
def test_the_files_a_script_names(script: str, found: list):
    assert files.printed_files(script) == found


@pytest.mark.parametrize("args", [
    {"commands": ["N10#G28"]},
    {"commands": [], "command": "G28"},
    {"command": "G28"},
])
def test_the_command_endpoint_is_not_a_read(args: dict):
    actions = policy.classify("/api/printer/command", RequestType.POST, args)
    assert "read" not in [a.name for a in actions]


@pytest.mark.parametrize("line", [
    "SDCARD_PRINT_FILE FILENAME=A.GCODE",
    "SDCARD_PRINT_FILE FILENAME='A.gcode'",
    "M23 A.GCode",
])
def test_a_name_in_another_case_is_the_same_file(line: str):
    scope = files.FileScope(index={"a.gcode": files.Tag("acct:ana", True)})
    assert scope.openable(files.printed_files(line)) == ["a.gcode"]


def test_every_file_a_name_could_open_is_judged():
    tag = files.Tag("acct:ana", True)
    scope = files.FileScope(index={"a.gcode": tag, "A.gcode": tag})
    assert scope.openable(["a.gcode"]) == ["a.gcode"]
    assert sorted(scope.openable(["A.GCODE"])) == ["A.gcode", "a.gcode"]
    assert scope.openable(["A/bob/x"]) == ["A/bob/x", "a/bob/x"]
